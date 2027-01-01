"""SpiderFoot module: katana - Next-gen web crawler.

Integrates ProjectDiscovery's katana for crawling web applications using
standard and headless browser modes with automatic form-filling.

Requires: katana binary in PATH or configured via katana_path option.
Install: go install -v github.com/projectdiscovery/katana/cmd/katana@latest
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from urllib.parse import urljoin, urlparse

from spiderfoot import capacity, target_rate
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.url_targets import web_url
from spiderfoot import SpiderFootEvent
from spiderfoot import auth_headers
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

# The second, slow crawl of the sites that refused part of the first one
SLOW_RATE = 5               # requests per second at most, because the spider reads refused pages at the same time. katana also
                            # waits up to 30 seconds after each refusal
SLOW_SECONDS = 900          # the same as the spider spends on refused pages at the end of a scan
REFUSED = 429

class sfp_tool_katana(SpiderFootAsyncPlugin):
    """Next-gen web crawling via ProjectDiscovery katana."""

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
        tool='katana',
    )

    meta = {
        "name": "Tool - katana",
        "summary": "Next-generation web crawler with headless browser support.",
        "toolDetails": {
            "binaryName": "katana",
            "installUrl": "https://github.com/projectdiscovery/katana",
        },
        "dataSource": {
            "website": "https://github.com/projectdiscovery/katana",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/projectdiscovery/katana"],
            "description": "Next-generation web crawler with headless browser support by ProjectDiscovery.",
        },
    }

    opts = {
        "katana_path": "",
        "depth": 3,
        "js_crawl": True,
        "headless": False,
        "concurrent": 10,
        "parallelism": 10,
        "timeout": 10,
        "rate_limit": 150,
        "scope_filter": "",
        "extension_filter": "png,jpg,gif,svg,ico,woff,woff2,ttf,eot,css,mp4,mp3",
        "max_results": 5000,
        "run_timeout": 600,
        "max_seed_urls": 25,
        "max_host_seeds": 60,
        "spa_headless": True,
        "spa_max_runs": 10,
        "spa_timeout": 240,
    }

    optdescs = {
        "katana_path": "Path to katana binary. Leave blank to use PATH.",
        "depth": "Maximum crawl depth.",
        "js_crawl": "Enable JavaScript file endpoint extraction.",
        "headless": "Use headless browser for JavaScript-heavy sites.",
        "concurrent": "Number of concurrent requests.",
        "parallelism": "Number of parallel crawlers.",
        "timeout": "Request timeout in seconds.",
        "rate_limit": "Maximum requests per second.",
        "scope_filter": "Regex to limit crawl scope (blank=target domain only).",
        "extension_filter": "File extensions to exclude (comma-separated).",
        "max_results": "Maximum endpoints to return.",
        "run_timeout": "Total run timeout in seconds.",
        "max_host_seeds": "Maximum number of hosts whose front page is crawled in addition to the max_seed_urls path crawls. A new host always gets its own crawl, so an application host is not crowded out by the many pages of a blog.",
        "spa_headless": "After a normal crawl of a host front page that returns scripts but almost no pages (a single-page app), run one headless-browser pass that captures the API calls the app makes.",
        "spa_max_runs": "Maximum headless single-page-app passes per scan.",
        "spa_timeout": "Seconds one headless pass may take.",
        "max_seed_urls": "Maximum number of discovered URLs (beyond the target itself) to start a crawl from, one per host and top-level path. Each crawl already follows links to the configured depth, so crawling from every discovered URL repeats the same pages.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self._moved = set()
        self.errorState = False
        self.results = self.tempStorage()
        self.seedKeys = set()
        self.seedCount = 0
        self.hostSeeds = set()
        self.spaRuns = 0
        self._refused = {}          # start address -> (event, domain) of a crawl in which pages were refused
        self._unread = {}           # pages that were refused in the slow crawl too

    def finish(self):
        """The scan is quiet now: crawl the sites that refused pages once more, slowly."""
        again, self._refused = self._refused, {}
        binary = self._find_binary()
        if again and binary and not self.errorState and not self.checkForStop():
            self._crawl_slowly(binary, again)
        super().finish()

    def _is_static_asset(self, url: str) -> bool:
        """True for a URL that points at an image, stylesheet, font or media file: nothing to crawl."""
        ext = os.path.splitext(urlparse(url).path)[1].lstrip(".").lower()
        skip = {e.strip().lower() for e in str(self.opts.get("extension_filter", "")).split(",") if e.strip()}
        return bool(ext) and ext in skip

    @staticmethod
    def _seed_key(url: str) -> str:
        """One crawl per host and top-level path: deeper URLs are reached by the crawl itself."""
        parsed = urlparse(url)
        first = parsed.path.strip("/").split("/")[0] if parsed.path.strip("/") else ""
        return f"{parsed.netloc.lower()}/{first}"

    def _should_crawl_from(self, event) -> bool:
        """Decide whether this event starts a new katana crawl."""
        if event.eventType != "LINKED_URL_INTERNAL":
            return True  # the target domain itself
        if event.module == self.__name__:
            return False  # our own output; the crawl that found it already followed it
        if self._is_static_asset(event.data):
            return False
        url = web_url(event.data)
        key = self._seed_key(url)
        if key in self.seedKeys:
            return False
        host = urlparse(url).netloc.lower()
        if self.seedCount >= int(self.opts.get("max_seed_urls", 25)):
            # the path cap is spent, but a host not crawled yet still gets one crawl (separate, larger limit)
            if host in self.hostSeeds:
                self.leftOut("address(es) not used to start a crawl", url, self.opts.get("max_seed_urls", 25),
                             "max_seed_urls")
                return False
            if len(self.hostSeeds) >= int(self.opts.get("max_host_seeds", 60)):
                self.leftOut("host(s) not crawled", host, self.opts.get("max_host_seeds", 60), "max_host_seeds")
                return False
            self.hostSeeds.add(host)
            self.seedKeys.add(key)
            return True
        self.hostSeeds.add(host)
        self.seedKeys.add(key)
        self.seedCount += 1
        return True

    def runs_left(self) -> int:
        return (max(0, int(self.opts.get("max_seed_urls", 25)) - self.seedCount)
                + max(0, int(self.opts.get("max_host_seeds", 60)) - len(self.hostSeeds)))

    def watchedEvents(self):
        return ["DOMAIN_NAME", "LINKED_URL_INTERNAL"]

    def producedEvents(self):
        return [
            "LINKED_URL_INTERNAL",
            "LINKED_URL_EXTERNAL",
            "URL_JAVASCRIPT",
            "URL_FORM",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("katana_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            for name in ("katana", "katana.exe"):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    def handleEvent(self, event):
        data = web_url(event.data)
        if self.errorState:
            return
        if data in self.results:
            return
        self.results[data] = True

        if not self._should_crawl_from(event):
            self.debug(f"katana: not starting a crawl from {data}")
            return

        binary = self._find_binary()
        if not binary:
            self.error("katana binary not found.")
            self.errorState = True
            return

        target = data if data.startswith("http") else f"https://{data}"
        domain = data.lower() if not data.startswith("http") else ""

        count, urls = self._crawl(binary, target, event, domain, headless=bool(self.opts["headless"]))
        self.info(f"katana found {count} endpoints from {target}")

        # A single-page app (Angular, React, Vue...) builds its API calls at run time, so a normal crawl only sees the
        # JavaScript bundles. One headless pass with XHR capture finds the API paths the browser actually calls.
        if (not self.opts["headless"] and self.opts.get("spa_headless", True)
                and self.spaRuns < int(self.opts.get("spa_max_runs", 10)) and self._looks_like_spa(target, urls)):
            self.spaRuns += 1
            n2, _ = self._crawl(binary, target, event, domain, headless=True, spa=True)
            self.info(f"katana headless pass found {n2} further endpoints from {target} (looks like a single-page app)")

    @staticmethod
    def _looks_like_spa(target: str, urls) -> bool:
        """A start page on its own host whose crawl returned scripts but almost no pages: the content is rendered by JS."""
        parsed = urlparse(target)
        if parsed.path.strip("/"):
            return False  # only the host's front page is judged
        scripts = 0
        pages = 0
        for u in urls:
            up = urlparse(u)
            if up.netloc.lower() != parsed.netloc.lower():
                continue
            path = up.path.lower()
            if path.endswith(".js") or path.endswith(".mjs"):
                scripts += 1
            elif path.rstrip("/") and os.path.splitext(path)[1] in ("", ".html", ".htm"):
                pages += 1
        return scripts >= 3 and pages <= 2

    _moved = None       # redirect targets already crawled this scan (set up on first use)

    def _note_refusal(self, target, event, domain):
        """A crawl met "too many requests". Which pages it lost can not be told: katana drops an answer whose text it has
        seen before, so of all refusals with the same text it reports only the first."""
        if target in self._refused:
            return
        self._refused[target] = (event, domain)
        self.targetRefused(target)
        self.info(f"katana: {target} refused pages (HTTP {REFUSED}), so the links on them are missing. It is crawled again more "
                  "slowly at the end of the scan.")
        self.noteGap("refused", f"{len(self._refused)} site(s) refused part of katana's crawl (HTTP {REFUSED}), so links are missing: "
                     f"{self.someOf(self._refused)}.", "rate-limited")

    def _crawl_slowly(self, binary, again):
        """One slow crawl from all of the start addresses, so that a page they share is read once. Adds what is new."""
        self.info(f"katana: crawling {len(again)} site(s) again at {SLOW_RATE} requests a second, because they refused pages before")
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("\n".join(again) + "\n")
        problems = (getattr(self, "_tools_stopped", 0), getattr(self, "_tool_failures", 0))
        try:
            count, urls = self._crawl(binary, f.name, None, "", slow=again)
        finally:
            os.unlink(f.name)
        self.info(f"katana's slow crawl found {count} further endpoints")
        gap = unfinished = ""
        if self._unread:
            gap = (f"{len(self._unread)} page(s) refused katana (HTTP {REFUSED}), also in a second, slow crawl, so the links on them are "
                   f"missing: {self.someOf(self._unread)}.")
        if not urls or problems != (getattr(self, "_tools_stopped", 0), getattr(self, "_tool_failures", 0)):
            unfinished = (f"{len(again)} site(s) refused part of katana's crawl (HTTP {REFUSED}), and the second, slow crawl was not finished, so "
                          f"links may be missing: {self.someOf(again)}.")
        if gap or unfinished:
            self.error("katana: " + " ".join(filter(None, (gap, unfinished))))
        self.noteGap("refused", gap, "rate-limited")
        if unfinished:
            self.noteGap("unfinished", unfinished, "rate-limited")

    @staticmethod
    def _started_from(url, again):
        """The (event, domain) of the crawl that a page of the slow crawl belongs to: the one on its host with the longest
        path in common, else any."""
        host, path = urlparse(url).netloc.lower(), urlparse(url).path
        here = [start for start in again if urlparse(start).netloc.lower() == host]
        fitting = [start for start in here if path.startswith(urlparse(start).path.rstrip("/"))]
        return again[max(fitting, key=len) if fitting else (here or list(again))[0]]

    def _crawl(self, binary, target, event, domain, headless=False, spa=False, slow=None, starts=None, hops=0):
        """Run katana once and emit what it finds. Returns (new endpoint count, every URL it printed).

        ``slow`` is for the second crawl: the start addresses with their events, ``target`` then being a file with them.
        """
        output_path = tempfile.mktemp(suffix=".jsonl")
        guarded = self.scope_enforced()
        if guarded and headless and not starts:        # the browser follows by itself, so the start is followed here first
            address, refused = self.followed_url(target)
            if refused:
                self.info(f"katana: no headless crawl of {target}: it forwards to {refused}, which is outside the scan scope")
                return 0, []
            target = address
        moved: list = []        # where redirects point that katana was told not to follow
        texts: set = set()      # the pages of this run, to leave out copies as katana itself would
        cmd = [
            binary,
            "-u", target,
            "-d", str(2 if spa else self.opts["depth"]),
            "-c", str(2 if slow else self.opts["concurrent"]),
            "-p", str(1 if slow else self.opts["parallelism"]),
            "-timeout", str(15 if spa else self.opts["timeout"]),
            "-rl", str(min(SLOW_RATE, int(self.opts["rate_limit"] or SLOW_RATE)) if slow else self.opts["rate_limit"]),
            "-jsonl",
            "-o", output_path,
            "-silent",
        ]
        if slow:
            # Report every answer, also one with a text seen before: only then does katana show each refusal, and only then
            # does it slow down for it. Without the page texts, which are not needed here.
            cmd.extend(["-disable-unique-filter", "-omit-raw", "-omit-body"])
        if guarded:
            cmd.append("-dr")       # katana follows a redirect to any host; the ones in scope are crawled after this run
            # Every redirect has much the same text, and katana reports only the first answer with a text. So it is told
            # to report them all, and the copies of other answers are left out here.
            if not slow:
                cmd.append("-disable-unique-filter")
        if self.opts["js_crawl"]:
            cmd.append("-jc")
        if headless:
            cmd.extend(["-headless", "-no-sandbox"])      # the scanner container runs as a non-sandboxed user
        if spa:
            cmd.append("-xhr")                            # also report the XHR/fetch calls the page makes
        if self.opts["extension_filter"]:
            cmd.extend(["-ef", self.opts["extension_filter"]])
        if self.opts["scope_filter"]:
            cmd.extend(["-fs", self.opts["scope_filter"]])

        cmd.extend(auth_headers.flag_args(self.opts, "-H"))  # authenticated test: the target only, never logged
        count = 0
        urls = []
        try:
            try:
                seconds = SLOW_SECONDS if slow else int(self.opts.get("spa_timeout", 240)) if spa else self.opts["run_timeout"]
                at = cmd.index("-rl") + 1
                want = float(cmd[at] or 0)
                with target_rate.share(slow or starts or [target], self.opts.get("_targetrate"), want, self.checkForStop,
                                       lambda: self.info("katana: waiting for a share of the request ceiling")) as granted:
                    if granted:
                        cmd[at] = str(granted)
                        seconds = target_rate.stretched(seconds, want or self.opts["rate_limit"], granted)
                    proc = capacity.run(self, subprocess.run, 
                        cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=seconds,
                    )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("katana", self.someOf(slow or starts) if slow or starts else target, e)
            if self.toolFailed("katana", proc, self.someOf(slow or starts) if slow or starts else target, output_path):
                return count, urls

            if os.path.exists(output_path):
                with open(output_path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            result = json.loads(line)
                            url = result.get("request", {}).get("endpoint", "")
                            if (result.get("response") or {}).get("status_code") == REFUSED:
                                if slow:
                                    self._unread[url] = True
                                else:
                                    self._note_refusal(url if starts else target, event, domain)
                            elif result.get("response"):
                                self._unread.pop(url, None)
                        except json.JSONDecodeError:
                            url = line if line.startswith("http") else ""
                        if not url:
                            continue
                        if guarded:
                            record = result if line.startswith("{") else {}
                            self._note_moved(record, url, moved)
                            if not slow and self._is_copy(record, texts):
                                continue
                        urls.append(url)
                        if url in self.results:
                            continue
                        if count >= self.opts["max_results"]:
                            self.leftOut("found address(es) not reported", url, self.opts["max_results"], "max_results")
                            continue
                        self.results[url] = True
                        count += 1
                        if slow:
                            event, domain = self._started_from(url, slow)

                        url_lower = url.lower()
                        if url_lower.endswith(".js") or "/js/" in url_lower:
                            evt_type = "URL_JAVASCRIPT"
                        elif "?" in url:
                            evt_type = "URL_FORM"
                        elif domain and domain in url_lower:
                            evt_type = "LINKED_URL_INTERNAL"
                        else:
                            evt_type = "LINKED_URL_EXTERNAL"

                        self.notifyListeners(SpiderFootEvent(evt_type, url, self.__name__, event))
        except Exception as e:
            self.error(f"katana error: {e}")
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
        if moved and hops < 3 and not self.checkForStop():
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
                f.write("\n".join(moved) + "\n")
            try:
                more, found = self._crawl(binary, f.name, event, domain, headless=headless, spa=spa, slow=None,
                                          starts=moved, hops=hops + 1)
                count, urls = count + more, urls + found
            finally:
                os.unlink(f.name)
        return count, urls

    @staticmethod
    def _is_copy(result: dict, texts: set) -> bool:
        """True for an answer whose text this run has reported before."""
        response = result.get("response") or {}
        body = response.get("body")
        if not body or 300 <= int(response.get("status_code") or 0) < 400:
            return False
        printed = hash(body)
        if printed in texts:
            return True
        texts.add(printed)
        return False

    def _note_moved(self, result: dict, url: str, moved: list) -> None:
        """Keep where an in-scope redirect points, to crawl it next. Each address once in a scan."""
        response = result.get("response") or {}
        if not 300 <= int(response.get("status_code") or 0) < 400:
            return
        headers = {str(k).lower(): v for k, v in (response.get("headers") or {}).items()}
        location = headers.get("location")
        if not location:
            return
        there = urljoin(url, str(location)).split("#")[0]
        if self._moved is None:
            self._moved = set()
        if there in self._moved or there == url or self._scope_egress_blocked(there):
            return
        self._moved.add(there)
        moved.append(there)
