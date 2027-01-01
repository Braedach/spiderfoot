"""SpiderFoot module: arjun - HTTP parameter discovery.

Integrates Arjun for finding hidden HTTP parameters in web applications
by fuzzing GET/POST parameters.

Requires: arjun (pip install arjun).
"""

from __future__ import annotations

import json
import os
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
        "max_targets": 150,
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
        "run_timeout": "Total run timeout per URL in seconds.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._targets_used = 0
        self._set_paths = {}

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
        key = endpoint_key(data)
        if key is None or key in self.results:
            return
        self.results[key] = True
        if self.pastTargetLimit("arjun", self.opts["max_targets"], data):
            return

        binary = self._find_binary()
        if not binary:
            self.error("arjun binary not found. Install with: pip install arjun")
            self.errorState = True
            return

        output_path = tempfile.mktemp(suffix=".json")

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
