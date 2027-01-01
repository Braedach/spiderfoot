"""SpiderFoot module: arjun - HTTP parameter discovery.

Integrates Arjun for finding hidden HTTP parameters in web applications
by fuzzing GET/POST parameters.

Requires: arjun (pip install arjun).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

from spiderfoot import capacity
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.url_targets import endpoint_key, web_url
from spiderfoot import auth_headers
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


STATIC_SUFFIXES = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".map",
    ".pdf", ".xls", ".xlsx", ".doc", ".docx", ".zip", ".gz", ".mp4", ".mp3",
)

# Which addresses are not worth one of arjun's limited runs. A Full Footprint of one home network handed it about 2,660
# addresses, and under 600 were pages of their own: the rest were a proxy's admin pages on an extra port of every host name,
# an app's build files, translated documentation and broken links.
# A script page keeps its place wherever it lies; so does an address that already carries parameters.
PAGE_SUFFIXES = (".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".do", ".action")
BUILD_FOLDERS = re.compile(r"/(?:_app/immutable|_next/static|static/(?:js|css|media))/[^/]", re.I)
# assets, images and the like also name application routes (/api/assets/search, /api/assets/export.json): only static
# files in them (these, and STATIC_SUFFIXES anywhere) and hidden folders are left out there. A dot alone says nothing.
ASSET_FILES = re.compile(r"/(?:assets|fonts|images|img)/(?:\.|.*\.(?:mjs|cjs|scss|less|wasm|webmanifest|avif|bmp|tiff?|"
                         r"eot|otf|webm|ogg|wav|m4a|mov|swf)$)", re.I)
BROKEN_PATH = re.compile(r"%url%|\$\{|%7b|%7d|%3c|[{}<>]|https?:", re.I)
TRANSLATED_DOCS = re.compile(r"^/docs/(?:ar|ca|cs|da|de|el|es|fi|fr|he|hu|id|it|ja|ko|nl|no|pl|pt|ro|ru|sv|th|tr|uk|vi|zh)"
                             r"(?:[-_][a-z]{2})?(?=/|$)", re.I)
# Tokens that differ between two copies of one page (a CSRF token, a nonce, a session id)
TOKENS = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
# A front page shorter than this says too little ("Unauthorized") to call two hosts the same application
LEAST_PAGE = 500

# Names that arjun reports on almost any page of a catch-all server (a single-page app answers every path with its front
# page, and the wordlist contains PHP's superglobal name): never a real parameter.
NOISE_PARAMS = {"GLOBALS"}
# The same parameter set reported for this many different paths of one host is a catch-all answer, not a finding.
REPEAT_LIMIT = 3
# What arjun 2.2.7 prints when it stops without testing the page, always with exit code 0 or a stack trace. The first is a
# fault in arjun itself, on a page that answers HTTP 400, 413, 418, 429 or 503 (our image patches it); the second follows
# when the page gives no answer at all.
GAVE_UP = {
    "'dict' object has no attribute 'status_code'": "crashed on a page that answers with an error (a fault in arjun 2.2.7)",
    "'str' object has no attribute 'status_code'": "got no answer from the page",
    "Target has a rate limit in place": "was turned away by a request limit",
    "Target has rate limiting in place": "was refused a connection",
    "Target is unable to process requests": "was told that the service is not available (HTTP 503)",
    "Connection timed out, unable to increase": "got no answer in time",
    "due to errors": "could not test the page",
}


class sfp_tool_arjun(SpiderFootAsyncPlugin):
    """HTTP parameter discovery via Arjun."""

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
        tool='arjun',
    )

    meta = {
        "name": "Tool - Arjun",
        "summary": "Discover hidden HTTP parameters in web applications.",
        "toolDetails": {
            "binaryName": "arjun",
            "installUrl": "https://github.com/s0md3v/Arjun",
        },
        "dataSource": {
            "website": "https://github.com/s0md3v/Arjun",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/s0md3v/Arjun"],
            "description": "HTTP parameter discovery tool.",
        },
    }


    opts = {
        "arjun_path": "",
        "threads": 5,
        "timeout": 15,
        "method": "GET",
        "wordlist": "",
        "stable": False,
        "max_targets": 250,
        "max_targets_per_host": 50,
        "run_timeout": 300,
    }

    optdescs = {
        "arjun_path": "Path to arjun binary. Leave blank to use PATH.",
        "threads": "Number of concurrent threads.",
        "timeout": "Request timeout in seconds.",
        "method": "HTTP method (GET, POST, JSON, XML).",
        "wordlist": "Custom wordlist path (blank=built-in).",
        "stable": "Use arjun's stable mode. It waits 6-12 seconds between requests, so one URL takes about 15 minutes and normally exceeds run_timeout. Leave off unless the target blocks fast scanning.",
        "max_targets": "Maximum number of URLs to test.",
        "max_targets_per_host": "Maximum number of URLs to test on one host name (0 = no limit), so that one site cannot use up the total.",
        "run_timeout": "Total run timeout per URL in seconds.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._targets_used = 0
        self._set_paths = {}
        self._skipped = {}          # why an address was not given to arjun -> how many
        self._skipped_said = {}
        self._front_pages = {}      # host:port -> (port, fingerprint of its front page), or None
        self._tested = {}           # (port, fingerprint, page) -> the host arjun was given that page on
        self._host_used = {}

    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL", "URL_FORM"]

    def producedEvents(self):
        return ["URL_FORM", "RAW_RIR_DATA"]

    def _find_binary(self):
        custom = self.opts.get("arjun_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            for name in ("arjun", "arjun.exe"):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        # Check pip venv
        venv_path = "/opt/venv/bin/arjun"
        if os.path.isfile(venv_path):
            return venv_path
        return None

    def _skip(self, why: str) -> None:
        """Count an address arjun is not given; the first of each kind is said at once, the totals when the scan ends."""
        self._skipped[why] = self._skipped.get(why, 0) + 1
        if self._skipped[why] == 1:
            self.info(f"arjun: leaving out addresses ({why}); the number is logged when the scan ends.")

    def _front_page(self, parts) -> tuple | None:
        """The port and front page of an address on an extra port; None when there is nothing to compare."""
        if parts.port is None:
            return None
        netloc = parts.netloc.lower()
        if netloc not in self._front_pages:
            res = self.fetch_url(f"{parts.scheme}://{netloc}/", timeout=self.opts.get("_fetchtimeout", 15),
                                 useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
            content = str(res.get("content") or "")
            if len(content) < LEAST_PAGE:
                return None             # no front page to compare: the address is tested
            mark = hashlib.sha256(TOKENS.sub("~", content).encode("utf-8", "replace")).hexdigest()
            self._front_pages[netloc] = (parts.port, mark)
        return self._front_pages[netloc]

    def _past_host_limit(self, host: str) -> bool:
        limit = int(self.opts.get("max_targets_per_host") or 0)
        if not limit or getattr(self, "_late", False):       # asked again after a passing failure: counted before
            return False
        self._host_used[host] = self._host_used.get(host, 0) + 1
        if self._host_used[host] <= limit:
            return False
        left = {h: n - limit for h, n in self._host_used.items() if n > limit}
        self.noteGap("host-limit", f"{sum(left.values())} target(s) on {len(left)} host(s) were not given to arjun: its "
                     f"limit of {limit} per host (max_targets_per_host) was reached.", "own-limit")
        return True

    def finish(self) -> None:
        """Say how many addresses were left out, by reason. Called more than once; logged only when it is new."""
        if self._skipped and self._skipped != self._skipped_said:
            self._skipped_said = dict(self._skipped)
            self.info("arjun left out " + "; ".join(f"{n} ({why})" for why, n in sorted(self._skipped.items())) + ".")

    def handleEvent(self, event):
        data = event.data
        if self.errorState:
            return
        if not data.startswith("http"):
            return
        data = web_url(data)
        if urlsplit(data).path.lower().endswith(STATIC_SUFFIXES):
            return  # scripts, styles, images and documents take no parameters
        # parameter discovery is per endpoint: page.jsp?id=1 and page.jsp?id=2 are the same endpoint
        if endpoint_key(data) is None:
            return
        parts = urlsplit(data)
        path = parts.path.rstrip("/") or "/"
        page = TRANSLATED_DOCS.sub("/docs/*", path)
        key = f"{parts.netloc.lower()}{page}"             # http and https, and a trailing slash, are one page
        if key in self.results:
            if page != path:
                self._skip("translated documentation page")
            return
        # Only an address that is really given to arjun (or is broken whatever its query) is remembered. One that was left
        # out as a build file or a copy of another host is not, because /images/view?id=1 or /search?q=1 may follow it and
        # is still tested. A left-out address is counted once: its own mark is kept apart from the remembered ones.
        if BROKEN_PATH.search(parts.path):
            self.results[key] = True
            self._skip("broken address")
            return
        if not parts.query and (BUILD_FOLDERS.search(parts.path) or ASSET_FILES.search(path)) and not path.lower().endswith(PAGE_SUFFIXES):
            if f"left:{key}" not in self.results:
                self.results[f"left:{key}"] = True
                self._skip("build or asset file")
            return
        # A copy: this page was already given to arjun on another host that shows the same front page on the same port
        # (a proxy's admin page, say). A matching front page alone is not enough, since two applications can share a
        # sign-in page. An address with parameters, or ending like a script, is always tested.
        front = self._front_page(parts)
        alike = None if front is None else (*front, page)
        if (self._tested.get(alike, parts.hostname) != parts.hostname
                and not (parts.query or path.lower().endswith(PAGE_SUFFIXES))):
            if f"left:{key}" not in self.results:
                self.results[f"left:{key}"] = True
                self._skip("same application on the same port of another host")
            return
        self.results[key] = True
        if self._past_host_limit(parts.hostname):
            return
        if self.pastTargetLimit("arjun", self.opts["max_targets"], data):
            return
        if alike is not None:
            self._tested.setdefault(alike, parts.hostname)      # only a page arjun is really given

        binary = self._find_binary()
        if not binary:
            self.error("arjun binary not found. Install with: pip install arjun")
            self.errorState = True
            return

        output_path = tempfile.mktemp(suffix=".json")
        guarded = self.scope_enforced()     # arjun would follow a redirect to any host
        if guarded:
            data = self.followed_url(data)[0]

        cmd = [
            binary,
            "-u", data,
            "-t", str(self.opts["threads"]),
            "-T", str(self.opts["timeout"]),
            "-m", self.opts["method"],
            "-oJ", output_path,
        ]

        if self.opts["wordlist"] and os.path.isfile(self.opts["wordlist"]):
            cmd.extend(["-w", self.opts["wordlist"]])
        if self.opts["stable"]:
            cmd.append("--stable")
        if guarded:
            cmd.append("--disable-redirects")

        if auth_headers.from_opts(self.opts):
            cmd.extend(["--headers", auth_headers.joined(self.opts)])  # authenticated test, never logged
        try:
            proc = capacity.run(self, subprocess.run, 
                cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=self.toolTime(self.opts["run_timeout"]),
            )
            if "doesn't seem to be a webpage" in (proc.stdout or ""):
                self.debug(f"arjun: {data} is not a page, so it has no parameters to look for")
                self.noteToolRun("arjun", data)
                return
            said = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            gave_up = next((why for sign, why in GAVE_UP.items() if sign in said), "")
            if gave_up and not os.path.exists(output_path):
                if not self.toolAgain("arjun", data, gave_up):
                    self.noteToolRun("arjun", data, f"it {gave_up}, so the page was not checked for parameters")
                return
            if self.toolFailed("arjun", proc, data, output_path):
                return

            if os.path.exists(output_path):
                with open(output_path, "r") as f:
                    try:
                        results = json.load(f)
                    except json.JSONDecodeError:
                        return

                # arjun outputs {url: [params]}
                for url, params in results.items():
                    # arjun 2.x writes {url: {"params": [...], "method": ..., "headers": ...}}; older versions {url: [...]}
                    if isinstance(params, dict):
                        params = params.get("params")
                    if isinstance(params, list):
                        params = [p for p in params if p not in NOISE_PARAMS]
                    if isinstance(params, list) and params:
                        sig = (urlsplit(url).netloc, tuple(sorted(params)))
                        paths = self._set_paths.setdefault(sig, set())
                        paths.add(urlsplit(url).path)
                        if len(paths) >= REPEAT_LIMIT:
                            self.info(f"arjun: the same parameters {params} were reported for {len(paths)} paths of "
                                      f"{sig[0]}; treating them as a catch-all answer and not reporting them")
                            continue
                        param_str = "&".join(f"{p}=FUZZ" for p in params)
                        separator = "&" if "?" in url else "?"
                        fuzzed_url = f"{url}{separator}{param_str}"

                        evt = SpiderFootEvent(
                            "URL_FORM", fuzzed_url, self.__name__, event
                        )
                        self.notifyListeners(evt)

                        summary = {
                            "tool": "arjun",
                            "url": url,
                            "method": self.opts["method"],
                            "parameters": params,
                        }
                        raw = json.dumps(summary, indent=2)
                        evt = SpiderFootEvent(
                            "RAW_RIR_DATA", raw, self.__name__, event
                        )
                        self.notifyListeners(evt)

                        self.info(f"arjun found {len(params)} params on {url}: {', '.join(params)}")

        except subprocess.TimeoutExpired as e:
            self.toolStopped("arjun", data, e, again=True)
        except Exception as e:
            self.error(f"arjun error: {e}")
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
