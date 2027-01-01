"""SpiderFoot module: ffuf - Fast web fuzzer.

Integrates ffuf for discovering hidden directories, files, virtual hosts,
and parameters on web servers via dictionary-based fuzzing.

Requires: ffuf binary in PATH or configured via ffuf_path option.
Install: go install -v github.com/ffuf/ffuf/v2@latest
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

from spiderfoot import capacity, refused_paths, target_rate
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.url_targets import directory_base
from spiderfoot import auth_headers
from spiderfoot.sflib.network import getSession
from spiderfoot.sflib.proxy import proxies_for_url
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


_REDIRECTS = {301, 302, 303, 307, 308}
_PAGE_BYTES = 262144


def _steady_print(first: str, second: str) -> str | None:
    """Fingerprint of what two answers of one page have in common, so that what changes on every visit (a sign-in
    token, a nonce) does not make two copies of a site look different. None when there is nothing to go by, or when
    more than a little of the page changes."""
    one, two = (re.split(r"""[\s"'<>=]+""", text) for text in (first, second))
    steady = [word for word in one if word in set(two)]
    changed = max(len(one), len(two)) - len(steady)
    if not any(steady) or changed > max(4, len(one) // 20):
        return None
    return hashlib.sha1(" ".join(steady).encode("utf-8", "replace"), usedforsecurity=False).hexdigest()


class _AuditReader:
    """Reads ffuf's audit log while it runs, for the status of every request: its filters can not hide a refusal there.

    A named pipe, so that nothing is written to disk: the log holds every answer in full, and the headers of a sign-in.
    """

    def __init__(self) -> None:
        self.asked = 0
        self.answered: set[str] = set()
        self.refused: set[str] = set()
        self.wait = 0.0
        self.seconds = 0.0
        self.path = ""
        self._folder = tempfile.mkdtemp(prefix="sf-ffuf-")
        if not hasattr(os, "mkfifo"):
            return
        self.path = os.path.join(self._folder, "audit")
        os.mkfifo(self.path, 0o600)
        reader = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK)
        self._writer = os.open(self.path, os.O_WRONLY)      # held until ffuf has ended, so the reader sees no early end
        os.set_blocking(reader, True)
        self._thread = threading.Thread(target=self._read, args=(reader,), daemon=True)
        self._thread.start()

    def _read(self, reader: int) -> None:
        with os.fdopen(reader, "rb") as pipe:
            for line in pipe:
                try:
                    self._line(line)
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue

    def _line(self, line: bytes) -> None:
        if line.startswith(b'{"Type":"*ffuf.Request"'):
            self.asked += 1
            return
        if not line.startswith(b'{"Type":"*ffuf.Response"'):
            return
        data = json.loads(line)["Data"]
        word = base64.b64decode(data["Request"]["Input"]["FUZZ"]).decode("utf-8", "replace")
        headers = {k.lower(): v for k, v in (data.get("Headers") or {}).items()}
        retry = (headers.get("retry-after") or [""])[0]
        if data["StatusCode"] == 429 or (data["StatusCode"] == 503 and retry):
            self.refused.add(word)
            if retry.isdigit():
                self.wait = max(self.wait, float(retry))
        else:
            self.answered.add(word)

    def close(self) -> None:
        if self.path:
            os.close(self._writer)
            self._thread.join(timeout=60)
            os.unlink(self.path)
        os.rmdir(self._folder)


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

    _refused = None     # refused_paths.RefusedPaths of this scan
    _runs = 0  # runs started so far this scan (reset in setup); the cap counts these, not URLs seen
    _sites = None       # {scheme://host:port: what its front page and a missing page look like, or None}
    _copied = None      # {(what a site looks like, path): the words that matched there, None for "every path"}
    _complete = False   # every path of the last folder got an answer, or it answers every path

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
        "retry_seconds": 900,
        "retry_total_seconds": 7200,
        "skip_copies": True,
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
        "retry_seconds": "Most extra seconds for one folder to ask again, more slowly, for paths the server refused"
        " (HTTP 429, or 503 with Retry-After) or did not answer. 0 asks only once. What stays unchecked is named.",
        "retry_total_seconds": "The same, for all folders of one scan together.",
        "skip_copies": "Do not ask the whole list twice for one site: a plain http folder that only forwards to https"
        " is fuzzed over https, and a site with the same address, port, front page and missing page as one already"
        " fuzzed is only asked for the paths found there. A path that exists on one copy alone is then missed.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._runs = 0
        self._subdirs = {}
        self._cap_noted = False
        self._refused = refused_paths.RefusedPaths()
        self._sites = {}
        self._copied = {}
        self._copied_host = {}      # copy key -> the host name of the site that was fuzzed in full
        self._not_in_full = []      # folders of other host names that were taken for copies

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
        secure = self._forwarded_to(directory)
        if secure:
            self.info(f"ffuf: {directory} only forwards to https; {secure} is fuzzed instead.")
            if secure in self.results:
                return
            directory = self.results[secure] = secure
        # Roots and sub-folders have separate budgets. One shared, first-come cap let rc.62 spend 33 of its 50 runs
        # on sub-folders of 3 sites, so only 5 of about 70 sites were fuzzed at all, and nothing said so.
        parts = urllib.parse.urlsplit(directory)
        site = f"{parts.scheme}://{parts.netloc}"
        looks = self._looks_like(site)
        key = (looks, parts.path or "/") if looks else None
        copy = key is not None and key in self._copied
        if copy:
            words = self._copied[key]
            if self.__dict__.get("_copied_host", {}).get(key) != parts.hostname:
                self._note_copy(directory)
            if not words:
                why = "answers every path" if words is None else "had no matches"
                self.info(f"ffuf: {directory} is a copy of a folder already fuzzed, which {why}; not fuzzed again.")
                return
        elif not self._within_budget(directory, site, parts.path):
            return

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
        confirm = ""
        try:
            if copy:
                handle, confirm = tempfile.mkstemp(prefix="sf-words-", suffix=".txt")
                with os.fdopen(handle, "w", encoding="utf-8") as out:
                    out.write("\n".join(words) + "\n")
                self.info(f"ffuf: {directory} is a copy of a folder already fuzzed; asking only for the"
                          f" {len(words)} paths found there.")
            results = self._fuzz(binary, base_url, confirm or wordlist)
            if results is None:
                return

            limit = int(self.opts.get("catchall_threshold", 300) or 0)
            if limit and len(results) > limit:
                if key and not copy:
                    self._copied[key] = None
                    self.__dict__.setdefault("_copied_host", {})[key] = parts.hostname
                # rc.61 kept 908 such "paths" from one single-page app (/ac, /abuse, /academic ...)
                self.info(f"ffuf matched {len(results)} paths on {base_url}: the site appears to answer every"
                          " path, so these matches are not kept.")
                return
            if key and not copy and self._complete:
                found = [r.get("url", "") for r in results]
                self._copied[key] = [url[len(directory):] for url in found if url.startswith(directory)]
                self.__dict__.setdefault("_copied_host", {})[key] = parts.hostname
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
            if confirm:
                os.unlink(confirm)

    def _within_budget(self, directory: str, site: str, path: str) -> bool:
        """True when this folder may be fuzzed, which counts it against the limit of sites or of sub-folders."""
        if path in ("", "/"):
            if self._runs >= self.opts["max_targets"]:
                self._note_cap(f"ffuf reached its limit of {self.opts['max_targets']} sites; {site} and any later"
                               " site are not fuzzed (raise max_targets to cover more).")
                return False
            self._runs += 1
            return True
        subdirs = self.__dict__.setdefault("_subdirs", {})
        done = subdirs.get(site, 0)
        if done >= self.opts.get("max_subdirs_per_host", 2):
            self.debug(f"ffuf: sub-folder limit reached for {site}; {directory} not fuzzed")
            return False
        subdirs[site] = done + 1
        return True

    def _may_compare(self) -> bool:
        # with a sign-in, a plain fetch does not see what ffuf sees, so nothing can be said about copies
        return bool(self.opts.get("skip_copies", True)) and not auth_headers.flag_args(self.opts, "-H")

    def _get(self, url: str) -> tuple[int, str, str] | None:
        """(status, Location, body) of one request that follows no redirect, or None when there was no usable answer."""
        if self._scope_egress_blocked(url):
            return None
        proxies, problem = proxies_for_url(url, self.sf.opts)
        if problem:
            return None
        try:
            with getSession().get(url, timeout=int(self.opts["timeout"]), proxies=proxies, allow_redirects=False,
                                  stream=True, headers={"User-Agent": "SpiderFoot"},
                                  verify=False) as answer:  # nosec B501 - as ffuf itself, which checks no certificate
                body = bytearray()
                for chunk in answer.iter_content(65536):
                    body.extend(chunk)
                    if len(body) >= _PAGE_BYTES:
                        break
                if answer.status_code in (429, 503):
                    return None
                return answer.status_code, answer.headers.get("Location", ""), body.decode("utf-8", "replace")
        except Exception as e:
            self.debug(f"ffuf: could not fetch {url}: {e}")
            return None

    def _page(self, url: str) -> tuple[int, str, str] | None:
        """(status, path, body) of a page, following redirects only while they stay on the same site: nothing outside
        it is asked. A redirect that leaves the site is returned as it is."""
        for _ in range(5):
            answer = self._get(url)
            if answer is None:
                return None
            status, location, body = answer
            here = urllib.parse.urlsplit(url)
            there = urllib.parse.urlsplit(urllib.parse.urljoin(url, location))
            if status not in _REDIRECTS or not location or (there.scheme, there.netloc) != (here.scheme, here.netloc):
                return status, here.path, body
            url = there.geturl()
        return None

    def _forwarded_to(self, directory: str) -> str | None:
        """The https folder, when plain http does nothing but forward there: paths that can not exist are each sent to
        the same path over https. None otherwise, and whenever that can not be told."""
        parts = urllib.parse.urlsplit(directory)
        if parts.scheme != "http" or parts.port not in (None, 80) or not self._may_compare():
            return None
        secure = f"https://{parts.hostname}{parts.path or '/'}"
        for end in ("", ".php", "/x"):
            missing = uuid.uuid4().hex[:16] + end
            answer = self._get(directory + missing)
            if answer is None or answer[0] not in _REDIRECTS:
                return None
            if answer[1].replace(":443/", "/", 1) != secure + missing:
                return None
        return secure

    def _looks_like(self, site: str) -> tuple | None:
        """What tells that two sites are copies of each other: address, scheme, port, front page and how a missing page
        is answered. None when the front page is not an ordinary page, or nothing can be told."""
        if not self._may_compare():
            return None
        if self._sites is None:
            self._sites, self._copied = {}, {}
        if site not in self._sites:
            self._sites[site] = self._look(site)
        return self._sites[site]

    def _look(self, site: str) -> tuple | None:
        parts = urllib.parse.urlsplit(site)

        def shape(*ends: str) -> tuple | None:
            pages = [self._page(f"{site}/{end}") for end in ends]
            if None in pages:
                return None
            # the name asked for, and the path that was made up, are not part of what the site is
            texts = [page[2].replace(parts.hostname or "", "") for page in pages]
            texts = [text.replace(end, "") if end else text for text, end in zip(texts, ends, strict=True)]
            status, path = pages[0][0], pages[0][1].replace(ends[0], "") if ends[0] else pages[0][1]
            printed = _steady_print(*texts)
            return (status, path, printed) if printed else None

        front = shape("", "")
        if not front or front[0] != 200:
            return None
        gone = shape(uuid.uuid4().hex[:16], uuid.uuid4().hex[:16])
        if not gone:
            return None
        return tuple(target_rate.addresses([site])), parts.scheme, parts.port, front, gone

    def _share(self, url: str, want: float = 0):
        """A share of the request ceiling for one run of ffuf, given back when the run ends."""
        return target_rate.share([url], self.opts.get("_targetrate"), want, self.checkForStop,
                                 lambda: self.info(f"ffuf: waiting for a share of the request ceiling for {url}"),
                                 alone=True)

    def _note_copy(self, directory: str) -> None:
        """List a folder of another host name that was taken for a copy, as not checked in full."""
        left = self.__dict__.setdefault("_not_in_full", [])
        if directory not in left:
            left.append(directory)
        self.noteGap("copies", f"ffuf did not fuzz {len(left)} folder(s) in full because they looked like copies of another"
                     f" host name's site (skip_copies): {self.someOf(left, 10)}. Only the paths found on the first site were"
                     " asked for, or none when it had none.", "own-limit")

    def runs_left(self) -> int:
        most = int(self.opts["max_targets"]) * (1 + int(self.opts.get("max_subdirs_per_host", 2)))
        return max(0, most - self._runs - sum(self.__dict__.get("_subdirs", {}).values()))

    def _fuzz(self, binary: str, base_url: str, wordlist: str) -> list | None:
        """Run ffuf on one folder, in runs of about a minute so that each takes the pace of the moment. None when
        there is nothing to report. It ends early once more paths matched than are kept (catchall_threshold)."""
        self._complete = False
        if self._refused is None:
            self._refused = refused_paths.RefusedPaths()
        extensions = self.opts["extensions"]
        try:
            paths = refused_paths.candidates(wordlist, extensions)
        except OSError as e:      # ffuf will say so itself; refused paths can not be followed up without the list
            self.debug(f"ffuf: cannot read the wordlist {wordlist}: {e}")
            paths = []
        listed = bool(paths)
        paths = paths or [wordlist]     # nothing to divide: one run with the list as it is
        spare = max(0.0, min(float(self.opts.get("retry_seconds", 0) or 0),
                             float(self.opts.get("retry_total_seconds", 0) or 0) - self._refused.seconds_used))
        pace = refused_paths.pace_of(base_url)
        own = float(self.opts["rate_limit"] or 0)
        usual = int(self.opts["run_timeout"])
        least = float(self.opts.get("_targetrate") or 0) * target_rate.LEAST
        least = min(least, own) if least and own else least
        whole = max(usual, int(1.5 * len(paths) / least)) if least else usual      # one pass at the smallest usual share

        def base(refused: int) -> int:      # a site that limits requests gets no more than the usual and the retry time
            return usual if refused or pace or target_rate.is_lowered(base_url) else whole

        results: list = []
        done_any, broken = False, False
        limit = int(self.opts.get("catchall_threshold", 300) or 0)

        def every_path() -> bool:      # matches only add up, so these will not be kept whatever comes next
            return bool(limit) and len(results) > limit

        def one_run(left: list, rate: float | None, seconds: int):
            nonlocal done_any, broken
            want = min(rate, own) if rate and own else (rate or own)
            part = ""
            # only what this run sends is reserved, so a slow site leaves the ceiling to the others
            with self._share(base_url, want) as granted:
                at = float(granted or want) or None
                batch = left[:refused_paths.fits(len(left), at)]
                try:
                    if batch == paths:
                        words, ends = wordlist, extensions
                    else:
                        handle, part = tempfile.mkstemp(prefix="sf-words-", suffix=".txt")
                        with os.fdopen(handle, "w", encoding="utf-8") as out:
                            out.write("\n".join(batch) + "\n")
                        words, ends = part, ""
                    run = self._run_once(binary, base_url, words, ends, at or 0, seconds)
                finally:
                    if part:
                        os.unlink(part)
            if run is None:
                broken = True
                return None
            done_any = True
            found, audit = run
            results.extend(found)
            if not audit.asked or not listed:
                return len(batch), [], 0, 0.0, at      # nothing to tell from: ffuf did not send a request
            still = [path for path in batch if path not in audit.answered]
            refused = len(audit.refused)
            if refused and not rate:
                self.info(f"ffuf: {base_url} refused {refused} requests (too many requests).")
                if not refused_paths.bulk_answered(len(batch), refused):
                    self.targetRefused(base_url)
            return len(batch), still, refused, audit.wait, at

        left, refused, used = refused_paths.work_through(
            paths, one_run, lambda refused: base(refused) + spare, rate=pace, url=base_url, ceiling=self.opts.get("_targetrate"), retry=spare > 0,
            stopped=lambda: every_path() or self.checkForStop())
        if every_path():
            if left:
                self.info(f"ffuf: {base_url} answers every path; not asking for the other {len(left)}.")
            left = []
        self._complete = not broken and not left and not self.checkForStop()
        self._refused.seconds_used += min(spare, max(0.0, used - base(refused)))
        if broken and not done_any:
            return None
        self._refused.note(self, "ffuf", base_url, left, refused)
        return results

    def _run_once(self, binary: str, base_url: str, wordlist: str, extensions: str, rate: float,
                  seconds: int) -> tuple[list, _AuditReader] | None:
        """One ffuf run: what it matched, and what became of every request. None when ffuf failed."""
        handle, output_path = tempfile.mkstemp(suffix=".json")
        os.close(handle)
        audit = _AuditReader()
        cmd = [
            binary,
            "-u", base_url,
            "-w", wordlist,
            "-t", str(self.opts["threads"]),
            "-timeout", str(self.opts["timeout"]),
            "-maxtime", str(seconds),     # it ends by itself, and so writes what it found
            "-o", output_path,
            "-of", "json",
            "-s",  # silent
        ]
        if audit.path:
            cmd.extend(["-audit-log", audit.path])

        if self.opts["match_codes"]:
            cmd.extend(["-mc", self.opts["match_codes"]])
        if self.opts.get("auto_calibrate", True):
            cmd.append("-ac")
        if self.opts["filter_codes"]:
            cmd.extend(["-fc", self.opts["filter_codes"]])
        if self.opts["filter_size"]:
            cmd.extend(["-fs", self.opts["filter_size"]])
        if rate and rate > 0:
            cmd.extend(["-rate", str(max(1, int(rate)))])
        if self.opts["follow_redirects"]:
            cmd.append("-r")
        if extensions:     # ffuf appends these as they stand: without the dot "php" asks for "adminphp"
            cmd.extend(["-e", ",".join("." + e.strip().lstrip(".") for e in extensions.split(",") if e.strip())])
        if self.opts["method"] != "GET":
            cmd.extend(["-X", self.opts["method"]])

        cmd.extend(auth_headers.flag_args(self.opts, "-H"))  # authenticated test: the target only, never logged
        started, queued = time.monotonic(), capacity.waited()
        try:
            try:
                proc = capacity.run(self, subprocess.run, 
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=seconds + 30,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("ffuf", base_url, e)
            finally:
                audit.seconds = time.monotonic() - started - (capacity.waited() - queued)
                audit.close()
            if self.toolFailed("ffuf", proc, base_url, output_path):
                return None
            try:
                with open(output_path, "r") as f:
                    found = json.load(f).get("results", [])
            except (OSError, json.JSONDecodeError):
                found = []
            return [r for r in found if r.get("status") != 429], audit
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
