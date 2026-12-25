from __future__ import annotations

"""SpiderFoot plug-in module: tool_gobuster."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_gobuster
# Purpose:     SpiderFoot plug-in for using the 'gobuster' tool.
#              Tool: https://github.com/OJ/gobuster
#
# Author:      <van1sh@van1shland.io>
#
# Created:     2025-03-08
# Copyright:   (c) Agostino Panico
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import os.path
import shutil
import subprocess
import tempfile
import uuid
import paramiko
import io

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.url_targets import directory_base
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_gobuster(SpiderFootAsyncPlugin):
    """Identify web paths on target websites using the Gobuster tool."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=True,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='Gobuster',
    )

    meta = {
        "name": "Tools - Gobuster",
        "summary": "Identify web paths on target websites using the Gobuster tool.",
        "toolDetails": {
            "name": "Gobuster",
            "description": "Gobuster is a tool used to brute-force URIs (directories and files) "
            "in web sites, DNS subdomains, Virtual Host names, Open Amazon S3 "
            "buckets, and TFTP servers.",
            "website": "https://github.com/OJ/gobuster",
            "repository": "https://github.com/OJ/gobuster",
        },
        "dataSource": {
            "website": "https://github.com/OJ/gobuster",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/OJ/gobuster"],
            "description": "Directory/file brute-forcing and DNS subdomain enumeration tool.",
        },
    }

    _runs = 0  # directories brute-forced so far this scan (reset in setup)
    _dir_prints = None   # (path, content fingerprint) of directories already brute-forced, across origins

    # Default options
    opts = {
        "gobuster_path": "/tools/bin/gobuster",
        "wordlist": "/tools/wordlists/common.txt",
        "threads": 10,
        "timeout": 30,
        "status_codes": "200,204,301,302,307,401,403",
        "follow_redirects": True,
        "extensions": "php,asp,aspx,jsp,html,htm,js",
        "use_proxy": False,
        "soft_404_detection": True,
        "uniform_response_threshold": 100,
        "max_targets": 25,
        "tls_skip_verify": True,
        "max_runtime": 300,
        "skip_equivalent_directories": True,
        # Remote execution options
        "remote_enabled": False,
        "remote_host": "",
        "remote_user": "",
        "remote_password": "",
        "remote_ssh_key": "",  # (deprecated, for backward compatibility)
        "remote_ssh_key_data": "",  # New: paste private key directly
        "remote_tool_path": "",
        "remote_tool_args": "",
    }

    # Option descriptions
    optdescs = {
        "gobuster_path": "Path to the gobuster binary. If just 'gobuster' then assume it's in the system path.",
        "wordlist": "Path to the wordlist used for brute-forcing.",
        "threads": "Number of concurrent threads (gobuster -t).",
        "timeout": "Timeout in seconds for gobuster requests (gobuster -to).",
        "status_codes": "Comma-separated list of status codes to consider valid (gobuster -s).",
        "follow_redirects": "Follow redirects (gobuster -r)",
        "extensions": "Comma-separated list of file extensions to look for (gobuster -x).",
        "use_proxy": "Use the configured SpiderFoot proxy for scanning.",
        "uniform_response_threshold": "Discard results when this many different paths all come back with the identical status, size and redirect target (a wildcard or a WAF/rate-limit answering every request). 0 disables.",
        "soft_404_detection": "Probe a random nonexistent path first and exclude any hit with the same "
        "content length (gobuster -xl). Without this, a single-page app that serves its index page "
        "for every path (Angular/React/Vue client-side routing) makes EVERY wordlist entry a false "
        "'hit', each spawning its own crawl/probe downstream - confirmed live: a scan that should "
        "take minutes ran for 16+ hours against OWASP Juice Shop.",
        "tls_skip_verify": "Do not verify TLS certificates (gobuster -k). This is a discovery tool and sends no credentials; "
                           "without it every https target with an expired, self-signed or name-mismatched certificate "
                           "(including any scan by IP address) fails with a TLS error and finds nothing.",
        "max_runtime": "Most seconds one directory's brute-force may run before it is stopped and the results found so far are kept.",
        "skip_equivalent_directories": "Skip a directory whose page is identical to one already brute-forced under another "
                                       "origin (the same site reached by http and https, by name and by IP address): the "
                                       "same wordlist would find the same things again.",
        "max_targets": "Maximum number of distinct directories to brute-force per scan. Each URL is reduced to "
        "its directory (query string and file name dropped), so page.jsp?id=1 and page.jsp?id=2 are one target.",
        "remote_enabled": "Enable remote execution via SSH (true/false)",
        "remote_host": "Remote SSH host (IP or hostname)",
        "remote_user": "Remote SSH username",
        "remote_password": "Remote SSH password (optional if using key)",
        "remote_ssh_key": "(Deprecated) Path to SSH private key (use remote_ssh_key_data instead)",
        "remote_ssh_key_data": "Paste your SSH private key here (PEM format, multi-line)",
        "remote_tool_path": "Path to the tool on the remote machine",
        "remote_tool_args": "Extra arguments/config for the tool on the remote machine",
    }

    # Target
    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._runs = 0
        self._dir_prints = self.tempStorage()
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["LINKED_URL_INTERNAL"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["URL_DIRECTORY", "URL_FILE"]

    @staticmethod
    def _parse_output(output: str) -> dict:
        """Parse gobuster dir output into {"results": [{"path", "status"}]}.

        gobuster 3.8 prints one line per hit, e.g.
            admin                (Status: 200) [Size: 43]
            docs                 (Status: 301) [Size: 0] [--> http://host/docs/]
        A redirect to a trailing-slash URL marks a directory. JSON (older/other builds) is
        accepted too.
        """
        try:
            parsed = json.loads(output)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

        results = []
        for line in output.splitlines():
            m = re.match(r"^\s*(\S+)\s+\(Status:\s*(\d+)\)(.*)$", line)
            if not m:
                continue
            path = m.group(1)
            if not path.startswith("/"):
                path = "/" + path
            redirect = re.search(r"\[-->\s*(\S+?)\]", m.group(3))
            if redirect and redirect.group(1).endswith("/") and not path.endswith("/"):
                path += "/"
            size = re.search(r"\[Size:\s*(\d+)\]", m.group(3))
            results.append({
                "path": path,
                "status": int(m.group(2)),
                "size": int(size.group(1)) if size else None,
                "redirect": redirect.group(1) if redirect else None,
            })
        return {"results": results}

    @staticmethod
    def _drop_uniform_responses(results: list[dict], threshold: int) -> tuple[list[dict], int]:
        """Remove results that are one repeated answer rather than distinct findings.

        When the target (or a WAF in front of it) answers every guessed path the same way, for
        example a rate-limit or bot-challenge page, gobuster reports every wordlist entry as a hit.
        If ``threshold`` or more different paths share the same (status, size, redirect target) they
        are that one repeated answer and are dropped. Real directory redirects each point at their
        own path, so they never form such a group. Returns (kept, dropped_count).
        """
        if threshold <= 0 or any(r.get("size") is None for r in results):
            return results, 0
        groups: dict[tuple, int] = {}
        for r in results:
            key = (r.get("status"), r.get("size"), r.get("redirect"))
            groups[key] = groups.get(key, 0) + 1
        uniform = {k for k, n in groups.items() if n >= threshold}
        if not uniform:
            return results, 0
        kept = [r for r in results if (r.get("status"), r.get("size"), r.get("redirect")) not in uniform]
        return kept, len(results) - len(kept)

    def _detect_soft_404(self, target_url: str) -> str | None:
        """Probe a random, near-certainly-nonexistent path and return its content
        length if the response would itself count as a gobuster "hit".

        Returns None (no filtering applied - current behaviour, unchanged) if the
        probe fails, or if the target correctly 404s (or otherwise falls outside
        the configured status_codes) for a path that cannot exist. A single-page
        app's catch-all route serves the same page for any path, so gobuster's
        own -s status-code filter can't tell a real hit from a miss; -xl (exclude
        by content length) can, since the catch-all response is always the same
        size. Confirmed live: without this, every entry in a multi-thousand-line
        wordlist "hits" against OWASP Juice Shop, each spawning its own
        downstream crawl - a scan that should take minutes ran for 16+ hours.
        """
        if not self.opts.get("soft_404_detection", True):
            return None

        probe_path = f"__sf_soft404_probe_{uuid.uuid4().hex}__"
        probe_url = f"{target_url.rstrip('/')}/{probe_path}"
        length = None
        try:
            res = self.fetch_url(probe_url, timeout=self.opts.get("timeout", 30), use_cache=False)
            if res:
                try:
                    status_ok = {int(c) for c in str(self.opts.get("status_codes", "")).split(",") if c.strip()}
                except ValueError:
                    status_ok = set()
                code = res.get("code")
                if code is not None and int(code) in status_ok and res.get("content") is not None:
                    length = len(res["content"])
                    self.debug(
                        f"gobuster: {target_url} returns a {length}-byte response (status {code}) "
                        f"for a path that cannot exist - excluding that length as a false hit"
                    )
        except Exception as e:
            self.debug(f"gobuster: soft-404 probe failed, proceeding without it: {e}")

        return length

    @staticmethod
    def _discard(path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass

    def _equivalent_directory_seen(self, url: str) -> bool:
        """True when ``url``'s page matches the same path already brute-forced under another origin. Never raises."""
        try:
            from urllib.parse import urlsplit
            from spiderfoot.sflib.catchall import content_fingerprint
            res = self.fetch_url(url, timeout=int(self.opts.get("timeout", 30)), use_cache=False, sizeLimit=65536)
            fp = content_fingerprint((res or {}).get("content"))
            if fp is None:
                return False
            key = (urlsplit(url).path or "/", fp)
            if key in self._dir_prints:
                return True
            self._dir_prints[key] = True
            return False
        except Exception:
            return False

    def execute_command(self, cmd: list[str]):
        """Execute an external command safely (no shell) and return the output file path.

        gobuster writes each hit to the output file as it finds it, so a run that hits the wall-clock limit still
        leaves usable results; those are returned instead of being thrown away.
        """
        self.debug(f"Executing gobuster ({len(cmd)} arguments)")
        output_file = tempfile.NamedTemporaryFile(mode="w+", delete=False, suffix=".json")
        output_file.close()

        try:
            full_cmd = cmd + ["-o", output_file.name]
            result = subprocess.run(
                full_cmd,
                stdin=subprocess.DEVNULL, capture_output=True,
                text=True,
                timeout=int(self.opts.get("max_runtime", self.opts.get("timeout", 30) * 10)),  # wall-clock limit
            )
        except subprocess.TimeoutExpired as e:
            self.toolStopped("gobuster", self._site(cmd), e)
            if os.path.getsize(output_file.name) > 0:
                return output_file.name
            self._discard(output_file.name)
            return None
        except Exception as e:
            self.noteToolRun("gobuster", self._site(cmd), str(e))
            self._discard(output_file.name)
            return None

        if result.returncode != 0:
            self._last_wildcard_length = self._wildcard_length(result.stderr)
            if self._last_wildcard_length is None:
                self.noteToolRun("gobuster", self._site(cmd), self.exitText(result.returncode, result.stderr))
            self._discard(output_file.name)
            return None
        self.noteToolRun("gobuster", self._site(cmd))
        return output_file.name

    @staticmethod
    def _site(cmd: list) -> str:
        """The URL of a command line, for the log. Never the whole line: it can hold the headers of a sign-in."""
        return cmd[cmd.index("-u") + 1] if "-u" in cmd else "a target"

    @staticmethod
    def _wildcard_length(stderr: str) -> int | None:
        """The response length gobuster reports when it refuses a site that answers every path, else None.

        gobuster 3.8 stops with "the server returns a status code that matches the provided options for non existing
        urls. <url> => 200 (Length: 1576)" when the soft-404 probe did not catch the catch-all (rc.62: 5 such sites).
        """
        import re
        if "non existing urls" not in (stderr or ""):
            return None
        m = re.search(r"\(Length: (\d+)\)", stderr)
        return int(m.group(1)) if m else None

    def run_remote_tool(self, target_url: str) -> dict | None:
        """Run remote tool."""
        host = self.opts.get("remote_host")
        user = self.opts.get("remote_user")
        password = self.opts.get("remote_password")
        ssh_key_data = self.opts.get("remote_ssh_key_data")
        ssh_key_path = self.opts.get("remote_ssh_key")
        tool_path = self.opts.get("remote_tool_path")
        tool_args = self.opts.get("remote_tool_args", "")
        wordlist = self.opts.get("wordlist")
        threads = self.opts.get("threads", 10)
        status_codes = self.opts.get("status_codes", "200,204,301,302,307,401,403")
        timeout = self.opts.get("timeout", 30)
        extensions = self.opts.get("extensions", "")
        follow_redirects = self.opts.get("follow_redirects", True)
        if not (host and user and tool_path and wordlist):
            self.error("Remote execution enabled but host/user/tool_path/wordlist not set.")
            return None
        cmd = f'{tool_path} dir -q -u "{target_url}" -w "{wordlist}" -t {threads} -s {status_codes} --timeout {timeout}s --no-progress --no-error -b ""'
        # Probed from THIS host, not the remote one - an approximation (the remote host may
        # reach the target by a different path), better than no soft-404 defence at all on the
        # SSH-dispatched run. See _detect_soft_404().
        soft_404_length = self._detect_soft_404(target_url)
        if soft_404_length is not None:
            cmd += f' --exclude-length {soft_404_length}'
        if follow_redirects:
            cmd += ' -r'
        if extensions:
            cmd += f' -x {extensions}'
        if tool_args:
            cmd += f' {tool_args}'
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            pkey = None
            if ssh_key_data:
                try:
                    pkey = paramiko.RSAKey.from_private_key(io.StringIO(ssh_key_data))
                except Exception as e:
                    self.error(f"Failed to parse pasted SSH key: {e}")
                    return None
            if pkey:
                ssh.connect(host, username=user, pkey=pkey, password=password or None, timeout=10)
            elif ssh_key_path:
                ssh.connect(host, username=user, key_filename=ssh_key_path, password=password or None, timeout=10)
            else:
                ssh.connect(host, username=user, password=password or None, timeout=10)
            stdin, stdout, stderr = ssh.exec_command(cmd)
            output = stdout.read().decode()
            err = stderr.read().decode()
            ssh.close()
            if err:
                self.error(f"Remote tool error: {err}")
                return None
            return self._parse_output(output)
        except Exception as e:
            self.error(f"SSH connection or execution failed: {e}")
            return None

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        # Brute-force each directory once: a URL's query string and file name are not a directory, and a crawl finds
        # hundreds of URLs in the same few directories.
        target = directory_base(eventData)
        if target is None or target in self.results:
            return
        self.results[target] = True
        if self._runs >= self.opts["max_targets"]:
            if self._runs == self.opts["max_targets"]:
                self._runs += 1
                self.info(f"gobuster: reached max_targets ({self.opts['max_targets']}); skipping further directories.")
            return
        self._runs += 1
        eventData = target

        # Remote execution support (exclusive)
        if self.opts.get("remote_enabled"):
            results = self.run_remote_tool(eventData)
            if not results:
                return
            # Process the results (same as local)
            for result in results.get("results", []):
                path = result.get("path")
                status = result.get("status")
                if not path:
                    continue
                base_url = eventData.rstrip("/")
                full_url = f"{base_url}{path}"
                event_type = "URL_DIRECTORY" if path.endswith("/") else "URL_FILE"
                evt = SpiderFootEvent(event_type, full_url, self.__name__, event)
                self.notifyListeners(evt)
            return

        gobuster_path = self.opts["gobuster_path"]
        wordlist = self.opts["wordlist"]

        if not gobuster_path:
            self.error(
                "You enabled sfp_tool_gobuster but did not set a path to the tool!"
            )
            self.errorState = True
            return

        if not wordlist:
            self.error(
                "You enabled sfp_tool_gobuster but did not set a wordlist!")
            self.errorState = True
            return

        if (
            not os.path.isfile(gobuster_path) and
            "/" not in gobuster_path and
            "\\" not in gobuster_path
        ):
            resolved = shutil.which(gobuster_path)
            if not resolved:
                self.error(f"Gobuster tool '{gobuster_path}' not found")
                self.errorState = True
                return
            gobuster_path = resolved

        if not os.path.isfile(wordlist):
            self.error(f"Wordlist '{wordlist}' not found")
            self.errorState = True
            return

        if self.opts.get("skip_equivalent_directories", True) and self._equivalent_directory_seen(eventData):
            self.info(f"gobuster: skipping {eventData}: its page is identical to a directory already brute-forced "
                      "under another origin.")
            return

        soft_404_length = self._detect_soft_404(eventData)

        # Build the gobuster command
        cmd = [
            gobuster_path,
            "dir",
            "-q",
            "-u",
            eventData,
            "-w",
            wordlist,
            "-t",
            str(self.opts["threads"]),
            "-s",
            self.opts["status_codes"],
            "--timeout",
            str(self.opts["timeout"]) + "s",
            # gobuster 3.8 has no JSON output mode; the plain-text lines are parsed instead
            "--no-progress",
            "--no-error",
            # 3.8 blacklists 404 by default, which conflicts with an explicit -s allow-list
            "-b",
            "",
        ]

        if soft_404_length is not None:
            cmd.extend(["--exclude-length", str(soft_404_length)])

        if self.opts["follow_redirects"]:
            cmd.append("-r")

        if self.opts.get("tls_skip_verify", True):
            cmd.append("-k")

        if self.opts["extensions"]:
            cmd.extend(["-x", self.opts["extensions"]])

        if self.opts["use_proxy"] and self.sf.opts.get("_socks1type"):
            proxy = f"{self.sf.opts.get('_socks1type')}://{self.sf.opts.get('_socks2addr')}:{self.sf.opts.get('_socks3port')}"
            cmd.extend(["--proxy", proxy])

        self._last_wildcard_length = None
        output_file = self.execute_command(cmd)
        if not output_file and self._last_wildcard_length is not None and "--exclude-length" not in cmd:
            # the site answers every path with the same page: run again, excluding that page's length
            self.info(f"gobuster: {eventData} answers every path with a {self._last_wildcard_length}-byte page;"
                      " running again with that length excluded.")
            output_file = self.execute_command(cmd + ["--exclude-length", str(self._last_wildcard_length)])
            if not output_file and self._last_wildcard_length is not None:
                self.error(f"gobuster: {eventData} answers every path in more than one way; it was not brute-forced.")
        if not output_file:
            return

        try:
            import io
            import sys
            import json
            # Open file robustly for all Python versions and OSes
            if sys.version_info >= (3, 0):
                with open(output_file, "r", encoding="utf-8", errors="replace") as file:
                    output = file.read()
            else:
                with io.open(output_file, "r", encoding="utf-8", errors="replace") as file:
                    output = file.read()

            results = self._parse_output(output)

            # Debug: Log parsed results
            self.debug(f"Parsed gobuster results: {results}")

            found = results.get("results", [])
            found, dropped = self._drop_uniform_responses(found, int(self.opts.get("uniform_response_threshold", 100) or 0))
            if dropped:
                self.info(
                    f"gobuster: discarded {dropped} of {dropped + len(found)} results for {eventData}: "
                    f"{dropped} different paths all returned the identical response (a wildcard, or a "
                    f"WAF/rate limit answering every request), so they are not real findings"
                )

            emitted_any = False
            # Process the results
            for result in found:
                path = result.get("path")
                status = result.get("status")

                if not path:
                    continue

                # Construct the full URL
                base_url = eventData.rstrip("/")
                full_url = f"{base_url}{path}"

                # Determine if it's a directory or a file
                event_type = "URL_DIRECTORY" if path.endswith("/") else "URL_FILE"

                # Create and notify the event
                evt = SpiderFootEvent(
                    event_type, full_url, self.__class__.__name__, event)
                self.notifyListeners(evt)
                emitted_any = True

            # If no events were emitted at all, emit a fallback URL_DIRECTORY event
            if not emitted_any:
                self.debug("No events were emitted: emitting fallback URL_DIRECTORY event.")
                evt = SpiderFootEvent(
                    "URL_DIRECTORY", eventData.rstrip("/") + "/", self.__class__.__name__, event)
                self.notifyListeners(evt)

        except Exception as e:
            self.error(f"Error processing gobuster results: {e}")
        finally:
            # Clean up the temporary file
            try:
                os.unlink(output_file)
            except OSError:
                pass
