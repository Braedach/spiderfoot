"""SpiderFoot module: nikto - Web server vulnerability scanner.

Integrates Nikto for comprehensive web server scanning to detect
misconfigurations, outdated software, and known vulnerabilities.

Requires: nikto in PATH (apt install nikto).
"""

from __future__ import annotations

import csv
import os
import re
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from spiderfoot import capacity
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.scan_pace import answering
from spiderfoot.url_targets import TLS_PORTS
from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


SOFT_BUDGET = 0.7   # past this share of total_budget every new run is shortened, so later servers still get tested
HARD_BUDGET = 1.5   # past this share nothing new starts and the servers left are listed
SHORT_RUN = 90      # seconds a run may take once the soft share is passed


# Lines nikto writes into its results file when it could not test the server: a failure, not a finding. They used to be
# stored as VULNERABILITY_GENERAL ("44.228.249.3/: Unable to connect to 44.228.249.3:80."), so a dead host looked like a result.
_ERROR_LINE = re.compile(
    r"^(unable to (connect|ssl-connect|resolve)|no reply from|connection (refused|reset|timed out)|could not (connect|resolve)"
    r"|host (appears|seems) (to be )?(down|unreachable)|name or service not known|network is unreachable|error:)", re.IGNORECASE)


_CVE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def read_row(line: str) -> tuple[str, str, str] | None:
    """(references, path, description) of one line of nikto's CSV file, or None for a line that is not a finding.

    The seven fields are host, address, port, references, method, path and description. Each is in quotes, and a finding
    with several references has commas in that field: split at every comma, the method landed in the place of the path,
    the check for a catch-all page was skipped, and the finding was stored as ``https://hostGET: /path,...``.
    """
    line = line.strip()
    if not line or line.startswith(('"Nikto', '"Host')):
        return None
    try:
        fields = next(csv.reader([line], strict=True))
    except (csv.Error, StopIteration):
        fields = []
    if len(fields) != 7:                # a quote inside a field that nikto did not double
        fields = line.removeprefix('"').removesuffix('"').split('","', 6)
    if len(fields) != 7:
        return None
    return fields[3].strip(), fields[5].strip(), fields[6].strip()


class sfp_tool_nikto(SpiderFootAsyncPlugin):
    """Web server vulnerability scanning via Nikto."""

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
        tool='nikto',
    )

    meta = {
        "name": "Tool - Nikto",
        "summary": "Web server vulnerability scanner for misconfigurations and CVEs.",
        "toolDetails": {
            "binaryName": "nikto",
            "installUrl": "https://github.com/sullo/nikto",
        },
        "dataSource": {
            "website": "https://github.com/sullo/nikto",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/sullo/nikto"],
            "description": "Web server vulnerability scanner.",
        },
    }

    _catchall = None   # per-scan baseline of how each server answers a path that cannot exist
    _runs = 0  # runs started so far this scan (reset in setup); the cap counts these, not URLs seen
    _spent = 0.0  # seconds of nikto time used so far this scan (reset in setup)
    _skipped = ()  # servers not tested because the limit or budget was spent (a list, set in setup)
    _reported = 0  # how many of _skipped finish() has already put in the log
    _unreachable = ()  # servers nikto could not talk to (a list, set in setup)
    _unreached_reported = 0
    _again: dict = {}  # the same servers, each with its event, until finish() has tried them once more (its own dict from setup)
    _done = 0  # runs finished this scan (for the progress line)
    _lock = threading.Lock()  # handleEvent runs in a thread pool: the counters and the seen-set need it (replaced in setup)

    opts = {
        "nikto_path": "",
        "timeout": 300,
        "request_timeout": 10,
        "total_budget": 0,
        "tuning": "",
        "max_targets": 0,
        "port": "",
        "ssl": False,
        "no_ssl": False,
        "plugins": "",
        "catchall_filter": True,
    }

    optdescs = {
        "nikto_path": "Path to nikto. Leave blank to use PATH.",
        "timeout": "Longest nikto may spend on one web server, in seconds (passed to nikto as -maxtime).",
        "request_timeout": "How long nikto waits for one answer from a server, in seconds. Keep this short: a server that never "
                           "answers should cost seconds, not the whole per-server allowance.",
        "total_budget": "Nikto time to spend on one scan, in seconds (0 = no limit, the default: each server is already bounded by timeout). Past 70% of it every run is cut to 90 s so later "
                        "servers are still tested; past 150% nothing new starts and the scan log lists the servers left out.",
        "tuning": "Nikto tuning options (e.g. '1234' for test types, blank=all).",
        "max_targets": "Most web servers to test in one scan (0 = every server the scan finds). Leave at 0: a count limit "
                       "silently drops whichever servers the scan happens to find last, so a repeat scan tests different ones.",
        "port": "Specific port to scan (blank=default 80/443).",
        "ssl": "Force SSL mode.",
        "no_ssl": "Disable SSL.",
        "plugins": "Specific Nikto plugins to run (comma-separated, blank=all).",
        "catchall_filter": "Drop a finding about a path when the server answers that path exactly as it answers a path "
                           "that cannot exist (a catch-all or single-page app). Without this, Nikto reports files such "
                           "as /.htpasswd as exposed on any server that answers every path with 200.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._runs = 0
        self._spent = 0.0
        self._skipped = []
        self._unreachable = []   # servers nikto could not talk to (its error text is not stored as a finding)
        self._unreached_reported = 0
        self._again = {}
        self._reported = 0
        self._done = 0
        self._lock = threading.Lock()
        self._catchall = None

    def watchedEvents(self):
        return ["DOMAIN_NAME", "IP_ADDRESS", "LINKED_URL_INTERNAL"]

    def producedEvents(self):
        return [
            "VULNERABILITY_GENERAL",
            "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_MEDIUM",
            "VULNERABILITY_CVE_LOW",
            "WEBSERVER_BANNER",
            "WEBSERVER_TECHNOLOGY",
            "INTERESTING_FILE",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("nikto_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            for name in ("nikto", "nikto.pl"):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    def _is_catch_all_hit(self, target: str, uri: str) -> bool:
        """True when ``target``+``uri`` is answered like a path that cannot exist. Never raises."""
        try:
            if not uri.startswith("/") or not target.startswith("http"):
                return False
            if self._catchall is None:
                from spiderfoot.sflib.catchall import CatchAllBaseline
                self._catchall = CatchAllBaseline(
                    lambda u: self.fetch_url(u, timeout=15, useragent=self.opts.get("_useragent", "SpiderFoot"),
                                             sizeLimit=4096))
            return self._catchall.is_catch_all(target.rstrip("/") + uri)
        except Exception:
            return False

    @staticmethod
    def _server(data):
        """(key, target) for the web server an event names, or None. One key per scheme, host and port.

        A plain-http address on a TLS port is the https server (see TLS_PORTS), and a default port is left out, so
        ``http://h:443``, ``https://h:443`` and ``https://h`` are one server, tested once.
        """
        if "://" not in data:
            return f"http://{data.lower()}", data      # a bare name or address (DOMAIN_NAME, IP_ADDRESS)
        try:
            parts = urlsplit(data.strip())
            port = parts.port
        except ValueError:
            return None
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return None
        scheme = "https" if parts.scheme == "http" and port in TLS_PORTS else parts.scheme
        host = parts.hostname.lower()
        if ":" in host:
            host = f"[{host}]"
        default = 443 if scheme == "https" else 80
        url = f"{scheme}://{host}" + (f":{port}" if port and port != default else "")
        return url, url

    def _allowance(self):
        """Seconds the next run may take, or None when nothing more may start (call with the lock held)."""
        limit = int(self.opts["max_targets"] or 0)
        if limit and self._runs >= limit:
            return None
        full = float(self.opts["timeout"])
        budget = float(self.opts["total_budget"] or 0)
        if not budget:
            return full
        if self._spent >= budget * HARD_BUDGET:
            return None
        if self._spent >= budget * SOFT_BUDGET:
            return min(full, SHORT_RUN)
        return full

    def _skip(self, target):
        """Record a server that was not tested, and say so now (the first as an error, the rest as notes)."""
        self._skipped = [*self._skipped, target]
        if len(self._skipped) == 1:
            self.error(f"nikto: not testing {target} or any server found after it: the run limit (max_targets "
                       f"{self.opts['max_targets']}) or the time budget (total_budget {self.opts['total_budget']} s, "
                       f"{int(self._spent)} s used) is spent. The full list is in the log when the scan ends.")
        else:
            self.info(f"nikto: not testing {target} (limit or time budget spent)")
        self.noteGap("skipped", f"{len(self._skipped)} web server(s) were not tested, because the limit or the time budget in the "
                     f"module's settings was spent: {self.someOf(self._skipped)}.", "own-limit")

    def progress_text(self):
        """One line for the scan's progress panel."""
        seen = len(self.results or {})
        return f"{self._done} of {seen} servers tested so far" if seen else ""

    def finish(self):
        """Called when the scan wraps up (possibly more than once): try the servers that could not be reached again, now that
        the scan is quiet, and list those left untested."""
        self._try_again()
        with self._lock:
            new = list(self._skipped)[self._reported:]
            self._reported = len(self._skipped)
        if new:
            self.error(f"nikto did not test {len(new)} web server(s): " + ", ".join(new[:50])
                       + (" ..." if len(new) > 50 else ""))
        with self._lock:
            unreached = list(self._unreachable)[self._unreached_reported:]
            self._unreached_reported = len(self._unreachable)
        if unreached:
            self.error(f"nikto could not connect to {len(unreached)} web server(s), so they were not tested: "
                       + ", ".join(unreached[:50]) + (" ..." if len(unreached) > 50 else ""))
            self.noteGap("unreached", f"nikto could not connect to {len(self._unreachable)} web server(s), so they were not "
                         f"tested: {self.someOf(self._unreachable)}.")
        super().finish()

    def _try_again(self):
        """nikto gives a server up when its very first request gets no answer in time."""
        waiting, self._again = self._again, {}
        if not waiting or self.errorState or self.checkForStop():
            return
        places = {}
        for target in waiting:
            parts = urlsplit(target if "://" in target else f"http://{target}")
            port = self.opts["port"] or parts.port or (443 if parts.scheme == "https" else 80)
            places[target] = (parts.hostname or target, (int(port),)) if str(port).isdigit() else (target, (443, 80))
        there = answering(places)
        for target, event in waiting.items():
            with self._lock:
                maxtime = self._allowance() if target in there and not self.checkForStop() else None
            if maxtime is None:
                self._unreachable = [*self._unreachable, target]
                continue
            self.info(f"nikto could not connect to {target} before. It answers now, so it is tested again.")
            self._test(target, event, maxtime, last=True)

    def handleEvent(self, event):
        data = event.data
        if self.errorState:
            return
        # nikto scans a whole web server, so run it once per server rather than once per page
        server = self._server(data)
        if server is None:
            return
        key, target = server
        with self._lock:
            if key in self.results:
                return
            self.results[key] = True
            maxtime = self._allowance()
            if maxtime is None:
                self._skip(target)
                return
            self._runs += 1
        self._test(target, event, maxtime)

    def _test(self, target, event, maxtime, last=False):
        """Run nikto on one server. One that it can not reach is kept for finish(), unless this is the last try."""
        binary = self._find_binary()
        if not binary:
            self.error("nikto not found. Install with: apt install nikto")
            self.errorState = True
            return

        output_path = tempfile.mktemp(suffix=".csv")

        cmd = [binary, "-h", target, "-o", output_path, "-Format", "csv", "-nointeractive"]

        if self.opts["port"]:
            cmd.extend(["-p", self.opts["port"]])
        if self.opts["ssl"]:
            cmd.append("-ssl")
        if self.opts["no_ssl"]:
            cmd.append("-nossl")
        if self.opts["tuning"]:
            cmd.extend(["-Tuning", self.opts["tuning"]])
        if self.opts["plugins"]:
            cmd.extend(["-Plugins", self.opts["plugins"]])
        cmd.extend(["-timeout", str(int(self.opts["request_timeout"]) * (2 if last else 1)), "-maxtime", f"{int(maxtime)}s"])

        started, queued = time.monotonic(), capacity.waited()
        try:
            try:
                proc = capacity.run(self, subprocess.run, 
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=maxtime + 60,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("nikto", target, e)
            if self.toolFailed("nikto", proc, target, output_path):
                return

            # Parse CSV output
            vuln_count = 0
            dropped = 0
            failures = []
            if os.path.exists(output_path):
                with open(output_path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if self.checkForStop():
                            return
                        row = read_row(line)
                        if row is None or not row[2]:
                            continue
                        ref, uri, description = row
                        if _ERROR_LINE.match(description):
                            failures.append(description)
                            continue
                        vuln_count += 1

                        # nikto names a CVE in the text or only among the references
                        named = {c.upper() for c in _CVE.findall(description)}
                        cve_matches = list(dict.fromkeys(c.upper() for c in _CVE.findall(f"{description} {ref}")))
                        only_in_ref = [c for c in cve_matches if c not in named]

                        finding = f"{target}{uri}: {description}" + (f" ({', '.join(only_in_ref)})" if only_in_ref else "")

                        if self.opts["catchall_filter"] and self._is_catch_all_hit(target, uri):
                            dropped += 1
                            continue

                        if cve_matches:
                            evt = SpiderFootEvent(
                                "VULNERABILITY_CVE_MEDIUM", finding, self.__name__, event
                            )
                        elif any(x in description.lower() for x in ("vuln", "exploit", "injection", "xss", "rce")):
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL", finding, self.__name__, event
                            )
                        elif any(x in description.lower() for x in ("interesting", "backup", "config", "admin")):
                            evt = SpiderFootEvent(
                                "INTERESTING_FILE", finding, self.__name__, event
                            )
                        else:
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL", finding, self.__name__, event
                            )
                        self.notifyListeners(evt)

            # Also parse stdout for server info
            for line in (proc.stdout or "").splitlines():
                if "+ Server:" in line:
                    server = line.split("+ Server:", 1)[1].strip()
                    evt = SpiderFootEvent(
                        "WEBSERVER_BANNER", f"{target}: {server}", self.__name__, event
                    )
                    self.notifyListeners(evt)

            if dropped:
                self.info(f"nikto: dropped {dropped} finding(s) for {target} because the server answers those paths "
                          "exactly as it answers a path that cannot exist (a catch-all, not exposed files).")
            if not failures and not vuln_count and re.search(r"^\+ 0 host\(s\) tested", proc.stdout or "", re.MULTILINE):
                failures.append("it tested no host")
            if failures:
                with self._lock:
                    if last:
                        self._unreachable = [*self._unreachable, target]
                    else:
                        self._again[target] = event
                self.info(f"nikto could not test {target}: {failures[0]} (not recorded as a finding)")
            if vuln_count or not failures:
                self.info(f"nikto found {vuln_count - dropped} findings for {target}")

        except Exception as e:
            self.error(f"nikto error: {e}")
        finally:
            with self._lock:
                self._spent += time.monotonic() - started - (capacity.waited() - queued)
                self._done += 1
            try:
                os.unlink(output_path)
            except OSError:
                pass
