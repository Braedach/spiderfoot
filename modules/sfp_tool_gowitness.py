"""SpiderFoot module: gowitness - Web page screenshotting.

Integrates gowitness for capturing screenshots of discovered web pages,
providing visual confirmation of web application state.

Requires: gowitness binary in PATH or configured via gowitness_path option.
Install: go install -v github.com/sensepost/gowitness@latest
Note: Requires chromium/chrome for headless screenshotting.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

from spiderfoot import capacity
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.url_targets import web_url
from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_gowitness(SpiderFootAsyncPlugin):
    """Web page screenshotting via gowitness."""

    module_type = ModuleType(
        category=Category.CONTENT_ANALYSIS,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='gowitness',
    )

    meta = {
        "name": "Tool - gowitness",
        "summary": "Capture web page screenshots for visual analysis.",
        "toolDetails": {
            "binaryName": "gowitness",
            "installUrl": "https://github.com/sensepost/gowitness",
        },
        "dataSource": {
            "website": "https://github.com/sensepost/gowitness",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/sensepost/gowitness"],
            "description": "Web screenshot tool for visual analysis of discovered hosts.",
        },
    }

    opts = {
        "gowitness_path": "",
        "chrome_path": "",
        "timeout": 15,
        "resolution": "1440,900",
        "delay": 2,
        "max_targets": 250,
        "run_timeout": 60,
        "screenshot_dir": "",
    }

    optdescs = {
        "gowitness_path": "Path to gowitness binary. Leave blank to use PATH.",
        "chrome_path": "Path to chromium/chrome binary. Leave blank to auto-detect.",
        "timeout": "Page load timeout in seconds.",
        "resolution": "Screenshot resolution (width,height).",
        "delay": "Delay in seconds after page load before screenshot.",
        "max_targets": "Maximum pages to screenshot.",
        "run_timeout": "Timeout per screenshot in seconds.",
        "screenshot_dir": "Folder to keep the pictures in, as the scan worker sees it (mount one into the worker "
        "container). Blank keeps no pictures: only the page's address, title, status and technologies are recorded.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._unopened = []

    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL", "DOMAIN_NAME"]

    def producedEvents(self):
        return ["RAW_RIR_DATA"]

    def _find_binary(self):
        custom = self.opts.get("gowitness_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            for name in ("gowitness", "gowitness.exe"):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    def _find_chrome(self):
        for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
            for p in os.environ.get("PATH", "").split(os.pathsep):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    @staticmethod
    def _read_report(path):
        """The one page record gowitness wrote, or None."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.loads(f.readline())
        except (OSError, ValueError):
            return None

    def _keep(self, output_dir, file_name):
        """Copy the picture to the folder the user chose. Returns its path, or None when it is not kept."""
        folder = str(self.opts.get("screenshot_dir") or "").strip()
        picture = os.path.join(output_dir, os.path.basename(file_name or ""))
        if not folder or not os.path.isfile(picture):
            return None
        try:
            scan_id = getattr(self, "__scanId__", "") or "scan"
            folder = os.path.join(folder, str(scan_id))
            os.makedirs(folder, exist_ok=True)
            return shutil.copy(picture, os.path.join(folder, os.path.basename(picture)))
        except OSError as e:
            self.error(f"gowitness: could not keep the screenshot in {folder}: {e}")
            return None

    def handleEvent(self, event):
        data = web_url(event.data)
        if self.errorState:
            return
        if data in self.results:
            return
        self.results[data] = True

        if self.pastTargetLimit("gowitness", self.opts["max_targets"], data):
            return

        binary = self._find_binary()
        if not binary:
            self.error("gowitness binary not found.")
            self.errorState = True
            return

        target = data if data.startswith("http") else f"https://{data}"
        if self.scope_enforced():       # Chrome follows a redirect to any host, so it is followed here first
            target, refused = self.followed_url(target)
            if refused:
                self.info(f"gowitness: no picture of {target}: it forwards to {refused}, which is outside the scan scope")
                return
        output_dir = tempfile.mkdtemp(prefix="gowitness_")

        report_path = os.path.join(output_dir, "report.jsonl")

        res = self.opts["resolution"].split(",")
        width = res[0] if len(res) > 0 else "1440"
        height = res[1] if len(res) > 1 else "900"

        # gowitness v3 command line (v2's `single <url> --resolution-x ... --disable-logging` no longer exists).
        cmd = [
            binary,
            "scan", "single",
            "-u", target,
            "--screenshot-path", output_dir,
            "--screenshot-format", "png",
            "--timeout", str(self.opts["timeout"]),
            "--delay", str(self.opts["delay"]),
            "--chrome-window-x", width,
            "--chrome-window-y", height,
            "--write-jsonl",
            "--write-jsonl-file", report_path,
            "--quiet",
        ]

        # Without --chrome-path gowitness tries to DOWNLOAD a Chrome, which a locked-down
        # scanner container can neither reach nor write.
        chrome = self.opts["chrome_path"] or self._find_chrome()
        if chrome:
            cmd.extend(["--chrome-path", chrome])

        try:
            env = os.environ.copy()
            # Chrome writes its profile under $HOME; the worker's HOME is read-only.
            env["HOME"] = output_dir
            env["CHROMIUM_FLAGS"] = "--no-sandbox --disable-gpu --disable-dev-shm-usage"

            proc = capacity.run(self, subprocess.run, 
                cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=self.toolTime(self.opts["run_timeout"]),
                env=env,
            )

            if self.toolFailed("gowitness", proc, target, report_path):
                return

            page = self._read_report(report_path)
            if not page or page.get("failed"):
                reason = (page or {}).get("failed_reason") or (proc.stderr or "").strip()[-200:]
                reason = reason or "nothing recorded (the page does not answer, or Chrome did not start)"
                self.info(f"gowitness could not open {target}: {reason}")
                self._unopened.append(target)
                self.noteGap("pages", f"{len(self._unopened)} page(s) could not be opened, so nothing was recorded for them: "
                             f"{self.someOf(self._unopened)}.")
                return

            summary = {
                "tool": "gowitness",
                "url": target,
                "final_url": page.get("final_url", ""),
                "status_code": page.get("response_code"),
                "title": page.get("title", ""),
                "technologies": sorted({t.get("value", "") for t in page.get("technologies") or []} - {""}),
                "perception_hash": page.get("perception_hash", ""),   # equal for pages that look the same
                "screenshot": self._keep(output_dir, page.get("file_name", "")),
            }
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", json.dumps(summary, indent=2), self.__name__, event
            )
            self.notifyListeners(evt)
            self.info(f"gowitness opened {target}: " + (f"screenshot kept as {summary['screenshot']}"
                      if summary["screenshot"] else "details recorded, picture not kept (screenshot_dir is not set)"))

        except subprocess.TimeoutExpired as e:
            self.toolStopped("gowitness", target, e, again=True)
        except Exception as e:
            self.error(f"gowitness error: {e}")
        finally:
            try:
                shutil.rmtree(output_dir, ignore_errors=True)
            except OSError:
                pass
