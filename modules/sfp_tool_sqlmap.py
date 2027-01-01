"""SpiderFoot module: sqlmap - SQL injection detection.

Runs sqlmap against a URL that has query parameters, and against pages that contain forms (sqlmap's --forms option
finds the form and its method and fields itself, so POST forms such as login and search boxes are tested too), and
reports the injection points it confirms.

DETECTION ONLY. The command line is built here from a fixed list, never from event data or free-form options:
  * level and risk are settings, each 1 to 3 and 1 unless the operator raises them. Risk 2 adds heavy time-based
    payloads and risk 3 adds OR-based ones, which can change data (every row, if the parameter feeds an UPDATE or
    DELETE) and can log in through a form that has a login bypass;
  * stacked queries are never used (that technique can run statements on the database);
  * a form test only sends sqlmap's detection payloads to the form's own fields; no credentials are ever supplied;
  * nothing is extracted: no --dump, --dbs, --passwords, --os-*, --file-* or --sql-* option is ever passed.
It is only meant for the authorised web application test profile, where the scope guard keeps it on the target.

Requires: sqlmap (a pinned release is installed in the active-scanner image at /tools/sqlmap).

Licence note: sqlmap is GPLv2-or-later with extra terms that treat a program which runs sqlmap and parses its output as
a derived work. This module does exactly that, so this file is made available under GPL-2.0-or-later (SPDX below),
not under the MIT licence of the rest of SpiderFoot.
"""

# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from spiderfoot import capacity
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.url_targets import endpoint_key, web_url
from spiderfoot import auth_headers
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

DEFAULT_SQLMAP = "/tools/sqlmap/sqlmap.py"
# boolean-blind, error-based, UNION and time-based. Stacked queries ("S") are deliberately not offered.
ALLOWED_TECHNIQUES = "BEUT"
MAX_LEVEL = 3
MAX_RISK = 3
MAX_EVIDENCE_CHARS = 600

_PARAM_RE = re.compile(r"^Parameter: (?P<param>.+?) \((?P<place>[^)]+)\)\s*$")
_TYPE_RE = re.compile(r"^\s+Type: (?P<v>.+)$")
_TITLE_RE = re.compile(r"^\s+Title: (?P<v>.+)$")
_TARGET_RE = re.compile(r"^#\d+/\d+ (?:GET|POST) (?P<url>\S+)")
_HEURISTIC_RE = re.compile(
    r"heuristic \(basic\) test shows that (?P<place>[A-Za-z()# ]+?) parameter '(?P<param>[^']+)' "
    r"might be (?:SQL )?injectable(?: \(possible DBMS: '(?P<dbms>[^']+)'\))?")
_DBMS_RE = re.compile(r"^back-end DBMS: (?P<v>.+)$", re.MULTILINE)


class sfp_tool_sqlmap(SpiderFootAsyncPlugin):
    """SQL injection detection via sqlmap (detection only)."""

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
        tool='sqlmap.py',
    )

    meta = {
        "name": "Tool - sqlmap",
        "summary": "Detect SQL injection in web parameters (detection only: nothing is extracted).",
        "toolDetails": {
            "binaryName": "sqlmap.py",
            "installUrl": "https://github.com/sqlmapproject/sqlmap",
        },
        "dataSource": {
            "website": "https://sqlmap.org",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/sqlmapproject/sqlmap"],
            "description": "Automatic SQL injection detection tool.",
        },
    }

    _runs = 0  # parameter runs started so far this scan (reset in setup); the cap counts these, not URLs seen
    _form_runs = 0  # form-page runs started so far (own cap, so parameter URLs cannot use up the form budget)

    opts = {
        "sqlmap_path": "",
        "timeout": 300,
        "max_targets": 10,
        "max_form_pages": 15,
        "level": 1,
        "risk": 1,
        "techniques": ALLOWED_TECHNIQUES,
        "request_timeout": 15,
        "test_forms": True,
    }

    optdescs = {
        "sqlmap_path": "Path to sqlmap.py. Leave blank to use the copy in the image (/tools/sqlmap/sqlmap.py).",
        "timeout": (
            "Seconds sqlmap may spend on one target before it is stopped. 300 suits level 1 and risk 1. If you raise "
            "level or risk, raise this too (for example to 1800), or the test is cut off and reported as stopped early."),
        "max_targets": "Maximum number of endpoints to test per scan.",
        "max_form_pages": "Maximum number of pages to check for forms per scan (separate from max_targets).",
        "level": (
            "How widely sqlmap looks: 1, 2 or 3. Keep 1 unless a test needs more.\n"
            "1: address and form parameters.\n"
            "2: also cookies, and more payloads (about 5 times the requests).\n"
            "3: also headers such as User-Agent and Referer (about 30 times the requests)."),
        "risk": (
            "How dangerous the tests may be: 1, 2 or 3. Keep 1 on any live site.\n"
            "1: the least intrusive tests. Can miss a login bypass.\n"
            "2: adds heavy time-based tests, which load and slow the database.\n"
            "3: WARNING, CAN CHANGE OR DELETE DATA on the target. It adds OR-based tests, which match every row: if a "
            "parameter feeds an UPDATE or DELETE, every row can be changed or removed, and sqlmap may get logged in "
            "through a login form. Use it only on a test system you are allowed to damage and can restore."),
        "techniques": "Techniques to use, any of B (boolean), E (error), U (union), T (time). Stacked queries are never used.",
        "request_timeout": "Seconds to wait for each HTTP response.",
        "test_forms": "Also test the forms found on pages (POST and GET forms, including login and search boxes).",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._runs = 0
        self._form_runs = 0

    def watchedEvents(self):
        return ["URL_FORM", "LINKED_URL_INTERNAL"]

    def producedEvents(self):
        return ["VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_GENERAL", "RAW_RIR_DATA"]

    # -- helpers ---------------------------------------------------------------------------------------------------

    def _find_binary(self):
        custom = self.opts.get("sqlmap_path", "")
        for candidate in (custom, DEFAULT_SQLMAP):
            if candidate and os.path.isfile(candidate):
                return candidate
        return None

    _STATIC = (
        ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".map",
        ".pdf", ".xls", ".xlsx", ".doc", ".docx", ".zip", ".gz", ".mp4", ".mp3",
    )

    @classmethod
    def _page_like(cls, parts):
        """A path that can be an HTML page (not a script, image, font or document)."""
        return not parts.path.lower().endswith(cls._STATIC)

    @staticmethod
    def _testable(url):
        """An http(s) URL with at least one named parameter."""
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        return parts.scheme in ("http", "https") and bool(parts.netloc) and "=" in parts.query

    def _techniques(self):
        asked = str(self.opts.get("techniques") or ALLOWED_TECHNIQUES).upper()
        kept = "".join(c for c in ALLOWED_TECHNIQUES if c in asked)
        return kept or ALLOWED_TECHNIQUES

    def _depth(self, name, highest):
        """The level or risk setting, kept inside 1..highest; anything that is not a number counts as 1."""
        try:
            value = int(self.opts.get(name, 1))
        except (TypeError, ValueError):
            value = 1
        return max(1, min(value, highest))

    def _level(self):
        return self._depth("level", MAX_LEVEL)

    def _risk(self):
        return self._depth("risk", MAX_RISK)

    def _command(self, binary, url, outdir, forms=False):
        # A fixed argument list; `url` is only ever the value of -u. No shell is involved.
        cmd = [
            sys.executable, binary,
            "-u", url,
            "--batch",
            "--level", str(self._level()),
            "--risk", str(self._risk()),
            "--technique", self._techniques(),
            "--threads", "1",
            "--timeout", str(int(self.opts.get("request_timeout", 15))),
            "--retries", "1",
            "--disable-coloring",
            "--flush-session",
            "--output-dir", outdir,
        ]
        if forms:
            cmd.append("--forms")                            # sqlmap finds the page's forms and their fields itself
        if self.scope_enforced():
            cmd.append("--ignore-redirects")                 # with --batch it follows a redirect to any host
        if auth_headers.from_opts(self.opts):
            cmd.extend(["--headers", auth_headers.joined(self.opts)])   # authenticated test; never logged
        return cmd

    @staticmethod
    def parse(output):
        """Return ([{param, place, techniques: [(type, title)], url?}], dbms or None) from sqlmap's text output.

        Each result block sits between two ``---`` lines after "sqlmap identified the following injection point(s)".
        A --forms run can print several blocks (one per injectable form); a ``#1/2 POST <url>`` line before a block
        names the form's URL, which is stored as ``url``.
        """
        findings = []
        current = None
        pending_type = None
        target_url = None
        started = False      # saw the header line
        opened = False       # saw the opening ---
        for raw in output.splitlines():
            line = raw.rstrip()
            if not started:
                m = _TARGET_RE.match(line)
                if m:
                    target_url = m.group("url")
                    continue
                if line.startswith("sqlmap identified the following injection point"):
                    started, opened, current, pending_type = True, False, None, None
                continue
            if line.strip() == "---":
                if not opened:
                    opened = True
                    continue
                started = False      # the closing marker ends this block; another may follow
                continue
            m = _PARAM_RE.match(line)
            if m:
                current = {"param": m.group("param"), "place": m.group("place"), "techniques": []}
                if target_url:
                    current["url"] = target_url
                findings.append(current)
                pending_type = None
                continue
            if current is None:
                continue
            m = _TYPE_RE.match(line)
            if m:
                pending_type = m.group("v").strip()
                continue
            m = _TITLE_RE.match(line)
            if m and pending_type is not None:
                current["techniques"].append((pending_type, m.group("v").strip()))
                pending_type = None
        dbms = _DBMS_RE.search(output)
        return findings, (dbms.group("v").strip() if dbms else None)

    @staticmethod
    def parse_leads(output):
        """Parameters sqlmap's quick heuristic flagged as 'might be SQL injectable': [(place, param, dbms or None)].

        A heuristic hit is an SQL error pattern in the response, not a proof; sqlmap's full tests may not confirm it.
        """
        seen, leads = set(), []
        for m in _HEURISTIC_RE.finditer(output):
            key = (m.group("place").strip(), m.group("param"))
            if key not in seen:
                seen.add(key)
                leads.append((key[0], key[1], m.group("dbms")))
        return leads

    # -- event handling --------------------------------------------------------------------------------------------

    def handleEvent(self, event):
        url = web_url(event.data)
        if self.errorState:
            return
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return
        if self._testable(url):
            key = endpoint_key(url, with_param_names=True)
            if key is not None and key not in self.results:
                self.results[key] = True
                self._run(url, event, forms=False)
        # A page's forms are found by sqlmap itself, so any page can be checked, not only URLs that already carry
        # parameters. A login page is usually reached as a plain link (LINKED_URL_INTERNAL), never as a URL_FORM.
        if self.opts.get("test_forms", True) and self._page_like(parts):
            fkey = "forms:" + parts.netloc + parts.path
            if fkey not in self.results:
                self.results[fkey] = True
                self._run(url, event, forms=True)

    def _run(self, url, event, forms):
        if self.errorState:
            return
        if forms:
            if self._form_runs >= self.opts["max_form_pages"]:
                self.leftOut("page(s) not checked for forms", url, self.opts["max_form_pages"], "max_form_pages")
                return
            self._form_runs += 1
        else:
            if self._runs >= self.opts["max_targets"]:
                self.leftOut("endpoint(s) not tested", url, self.opts["max_targets"], "max_targets")
                return
            self._runs += 1

        binary = self._find_binary()
        if not binary:
            self.error("sqlmap not found. It is installed at /tools/sqlmap in the active-scanner image.")
            self.errorState = True
            return

        with tempfile.TemporaryDirectory(prefix="sf-sqlmap-") as outdir:
            try:
                proc = capacity.run(self, subprocess.run, 
                    self._command(binary, self.followed_url(url)[0], outdir, forms=forms), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=int(self.opts["timeout"]) + 30,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("sqlmap", url, e)
            except Exception as e:  # noqa: BLE001 - report and go on with the scan
                self.noteToolRun("sqlmap", url, str(e))
                return

        output = proc.stdout or ""
        # Its exit code is not 0 for ordinary results too. The line with the start time is there whenever it got to work.
        if self.toolFailed("sqlmap", proc, url, found="starting @" in output):
            return
        findings, dbms = self.parse(output)
        confirmed = {(f["place"], f["param"]) for f in findings}
        leads = [x for x in self.parse_leads(output) if (x[0], x[1]) not in confirmed]
        # An unconfirmed lead is worth a pentester's time: the response showed an SQL error pattern, but the safe
        # detection settings could not prove an injection. Reported as a general finding, not a critical one.
        for place, param, lead_dbms in leads:
            if self.checkForStop():
                return
            text = (f"Possible SQL injection (unconfirmed): {place} parameter '{param}' at {url}\n"
                    "sqlmap's quick heuristic test saw an SQL error pattern, but its detection tests at level "
                    f"{self._level()}, risk {self._risk()} could not confirm an injection. Check this parameter by hand."
                    + (f"\nLikely back-end DBMS: {lead_dbms}" if lead_dbms else ""))
            self.notifyListeners(SpiderFootEvent("VULNERABILITY_GENERAL", text, self.__name__, event))
        if leads:
            self.info(f"sqlmap flagged {len(leads)} possible (unconfirmed) injectable parameter(s) in {url}")
        if not findings:
            if not leads:
                self.info(f"sqlmap found no SQL injection in {url}")
            return

        for f in findings:
            if self.checkForStop():
                return
            kinds = "; ".join(f"{t} ({title})" for t, title in f["techniques"]) or "injectable"
            where = f.get("url") or url
            text = f"SQL injection in {f['place']} parameter '{f['param']}' at {where}\nTechniques: {kinds}"
            if dbms:
                text += f"\nBack-end DBMS: {dbms}"
            self.notifyListeners(SpiderFootEvent("VULNERABILITY_CVE_CRITICAL", text, self.__name__, event))
            self.notifyListeners(SpiderFootEvent(
                "RAW_RIR_DATA", f"sqlmap: {text}"[:MAX_EVIDENCE_CHARS], self.__name__, event))
        self.info(f"sqlmap confirmed {len(findings)} injectable parameter(s) in {url}")
