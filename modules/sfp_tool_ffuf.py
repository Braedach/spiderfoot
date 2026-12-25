"""SpiderFoot module: ffuf - Fast web fuzzer.

Integrates ffuf for discovering hidden directories, files, virtual hosts,
and parameters on web servers via dictionary-based fuzzing.

Requires: ffuf binary in PATH or configured via ffuf_path option.
Install: go install -v github.com/ffuf/ffuf/v2@latest
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.parse

from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.url_targets import directory_base
from spiderfoot import auth_headers
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

# Names Windows reserves for devices. A request for one (with or without an extension) is answered
# by the operating system, not by the web application.
_WINDOWS_DEVICES = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}


def _is_windows_device_name(url: str) -> bool:
    """True when the last path segment of the URL is a Windows reserved device name."""
    try:
        path = urllib.parse.urlsplit(url).path
    except ValueError:
        return False
    leaf = path.rstrip("/").rsplit("/", 1)[-1].lower()
    return leaf.split(".", 1)[0] in _WINDOWS_DEVICES


class sfp_tool_ffuf(SpiderFootAsyncPlugin):
    """Fast web fuzzing for hidden content discovery via ffuf."""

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
        tool='ffuf',
    )

    meta = {
        "name": "Tool - ffuf",
        "summary": "Fast web fuzzer for directory, file, and parameter discovery.",
        "toolDetails": {
            "binaryName": "ffuf",
            "installUrl": "https://github.com/ffuf/ffuf",
        },
        "dataSource": {
            "website": "https://github.com/ffuf/ffuf",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/ffuf/ffuf"],
            "description": "Fast web fuzzer for directory, file, and parameter discovery.",
        },
    }

    _runs = 0  # runs started so far this scan (reset in setup); the cap counts these, not URLs seen

    opts = {
        "ffuf_path": "",
        "wordlist": "/tools/wordlists/common.txt",
        "threads": 15,
        "rate_limit": 0,
        "timeout": 10,
        "follow_redirects": False,
        "method": "GET",
        "match_codes": "200,204,301,302,307,401,403,405",
        "filter_codes": "",
        "filter_size": "",
        "extensions": "",
        "max_targets": 100,
        "max_subdirs_per_host": 2,
        "catchall_threshold": 300,
        "run_timeout": 600,
        "auto_calibrate": True,
    }

    optdescs = {
        "ffuf_path": "Path to ffuf binary. Leave blank to use PATH.",
        "wordlist": "Path to wordlist file.",
        "threads": "Requests at the same time. Many firewalls drop what comes above 50 connections from one address.",
        "rate_limit": "Rate limit (requests per second, 0=unlimited).",
        "timeout": "HTTP request timeout in seconds.",
        "follow_redirects": "Follow HTTP redirects.",
        "method": "HTTP method.",
        "match_codes": "HTTP status codes to match (comma-separated).",
        "filter_codes": "HTTP status codes to filter out (comma-separated).",
        "filter_size": "Filter responses by size (comma-separated).",
        "extensions": "File extensions to fuzz (e.g. php,asp,html).",
        "max_targets": "Most sites (scheme, host and port) fuzzed at their root. Every site's root is fuzzed before"
        " any sub-folder can use up the run budget; the scan log says when this limit is reached.",
        "max_subdirs_per_host": "Sub-folders fuzzed per site, after its root (0 = roots only).",
        "catchall_threshold": "A run that matches more paths than this is treated as a site that answers every path"
        " (a catch-all page that -ac did not filter): its matches are not kept, and the scan log says so. 0 disables.",
        "run_timeout": "Total run timeout per target in seconds.",
        "auto_calibrate": "Auto-calibrate (ffuf -ac) to filter a site's own false-positive responses "
        "before matching. Without it, a single-page app that serves its index page for any path "
        "(Angular/React/Vue client-side routing) makes EVERY wordlist entry match -mc 200 - confirmed "
        "live against OWASP Juice Shop: 4,740 false hits without -ac, 9 real ones with it.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._runs = 0
        self._subdirs = {}
        self._cap_noted = False

    def _note_cap(self, message: str) -> None:
        """Say once per scan that the site limit was reached."""
        if not getattr(self, "_cap_noted", False):
            self._cap_noted = True
            self.info(message)

    def watchedEvents(self):
        return ["DOMAIN_NAME", "LINKED_URL_INTERNAL"]

    def producedEvents(self):
        return [
            "LINKED_URL_INTERNAL",
            "URL_FORM",
            "HTTP_CODE",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("ffuf_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            for name in ("ffuf", "ffuf.exe"):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    def handleEvent(self, event):
        data = event.data
        if self.errorState:
            return
        # one run per directory: a crawl finds many URLs in the same few directories
        if event.eventType == "DOMAIN_NAME":
            directory = f"https://{data.lower()}/"
        else:
            directory = directory_base(data)
            if directory is None:
                return
        if directory in self.results:
            return
        self.results[directory] = True
        # Roots and sub-folders have separate budgets. One shared, first-come cap let rc.62 spend 33 of its 50 runs
        # on sub-folders of 3 sites, so only 5 of about 70 sites were fuzzed at all, and nothing said so.
        parts = urllib.parse.urlsplit(directory)
        site = f"{parts.scheme}://{parts.netloc}"
        if parts.path in ("", "/"):
            if self._runs >= self.opts["max_targets"]:
                self._note_cap(f"ffuf reached its limit of {self.opts['max_targets']} sites; {site} and any later"
                               " site are not fuzzed (raise max_targets to cover more).")
                return
            self._runs += 1
        else:
            subdirs = self.__dict__.setdefault("_subdirs", {})
            done = subdirs.get(site, 0)
            if done >= self.opts.get("max_subdirs_per_host", 2):
                self.debug(f"ffuf: sub-folder limit reached for {site}; {directory} not fuzzed")
                return
            subdirs[site] = done + 1

        binary = self._find_binary()
        if not binary:
            self.error("ffuf binary not found.")
            self.errorState = True
            return

        wordlist = self.opts["wordlist"]
        if not os.path.isfile(wordlist):
            self.error(f"Wordlist not found: {wordlist}")
            self.errorState = True
            return

        base_url = directory + "FUZZ"

        output_path = tempfile.mktemp(suffix=".json")

        cmd = [
            binary,
            "-u", base_url,
            "-w", wordlist,
            "-t", str(self.opts["threads"]),
            "-timeout", str(self.opts["timeout"]),
            "-maxtime", str(self.opts["run_timeout"]),     # it ends by itself, and so writes what it found
            "-o", output_path,
            "-of", "json",
            "-s",  # silent
        ]

        if self.opts["match_codes"]:
            cmd.extend(["-mc", self.opts["match_codes"]])
        if self.opts.get("auto_calibrate", True):
            cmd.append("-ac")
        if self.opts["filter_codes"]:
            cmd.extend(["-fc", self.opts["filter_codes"]])
        if self.opts["filter_size"]:
            cmd.extend(["-fs", self.opts["filter_size"]])
        if self.opts["rate_limit"] > 0:
            cmd.extend(["-rate", str(self.opts["rate_limit"])])
        if self.opts["follow_redirects"]:
            cmd.append("-r")
        if self.opts["extensions"]:
            cmd.extend(["-e", self.opts["extensions"]])
        if self.opts["method"] != "GET":
            cmd.extend(["-X", self.opts["method"]])

        cmd.extend(auth_headers.flag_args(self.opts, "-H"))  # authenticated test: the target only, never logged
        try:
            try:
                proc = subprocess.run(
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=int(self.opts["run_timeout"]) + 30,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("ffuf", base_url, e)
            if self.toolFailed("ffuf", proc, base_url, output_path):
                return

            if os.path.exists(output_path):
                with open(output_path, "r") as f:
                    try:
                        data_json = json.load(f)
                    except json.JSONDecodeError:
                        return

                results = data_json.get("results", [])
                limit = int(self.opts.get("catchall_threshold", 300) or 0)
                if limit and len(results) > limit:
                    # rc.61 kept 908 such "paths" from one single-page app (/ac, /abuse, /academic ...)
                    self.info(f"ffuf matched {len(results)} paths on {base_url}: the site appears to answer every"
                              " path, so these matches are not kept.")
                    return
                skipped = 0
                for result in results:
                    url = result.get("url", "")
                    status = result.get("status", 0)
                    length = result.get("length", 0)

                    if not url or url in self.results:
                        continue
                    self.results[url] = True
                    if _is_windows_device_name(url):
                        # A Windows-hosted server answers "200, 0 bytes" for the reserved device
                        # names (con, aux, nul, com1...) in EVERY directory. They are not pages.
                        skipped += 1
                        continue

                    evt = SpiderFootEvent(
                        "LINKED_URL_INTERNAL", url, self.__name__, event
                    )
                    self.notifyListeners(evt)

                    code_info = f"{url} [{status}] [Size: {length}]"
                    evt = SpiderFootEvent(
                        "HTTP_CODE", code_info, self.__name__, event
                    )
                    self.notifyListeners(evt)

                self.info(f"ffuf found {len(results) - skipped} paths on {base_url}"
                          + (f" ({skipped} Windows device names ignored)" if skipped else ""))

        except Exception as e:
            self.error(f"ffuf error: {e}")
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
