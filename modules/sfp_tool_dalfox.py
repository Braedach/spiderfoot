"""SpiderFoot module: dalfox - XSS parameter scanner.

Integrates Dalfox for reflected/stored XSS vulnerability detection
on URLs with parameters.

Requires: dalfox in PATH (go install github.com/hahwul/dalfox/v2@latest).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile

from spiderfoot import capacity
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.url_targets import endpoint_key, web_url
from spiderfoot import auth_headers
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_dalfox(SpiderFootAsyncPlugin):
    """XSS vulnerability detection via Dalfox."""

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
        tool='dalfox',
    )

    meta = {
        "name": "Tool - Dalfox",
        "summary": "Detect reflected and stored XSS vulnerabilities in web parameters.",
        "toolDetails": {
            "binaryName": "dalfox",
            "installUrl": "https://github.com/hahwul/dalfox",
        },
        "dataSource": {
            "website": "https://github.com/hahwul/dalfox",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/hahwul/dalfox"],
            "description": "XSS vulnerability scanner and parameter analysis tool.",
        },
    }


    opts = {
        "dalfox_path": "",
        "timeout": 120,
        "max_targets": 50,
        "follow_redirect": True,
        "worker": 10,
        "blind_xss_url": "",
        "custom_payload": "",
        "only_discovery": False,
        "silence": True,
    }

    optdescs = {
        "dalfox_path": "Path to dalfox binary. Leave blank to use PATH.",
        "timeout": "Timeout in seconds per target.",
        "max_targets": "Maximum number of URLs to scan.",
        "follow_redirect": "Follow HTTP redirects.",
        "worker": "Number of concurrent workers.",
        "blind_xss_url": "Blind XSS callback URL (e.g. your Burp collaborator).",
        "custom_payload": "Path to custom XSS payload file.",
        "only_discovery": "Only discover parameters, don't test for XSS.",
        "silence": "Suppress banner output.",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._targets_used = 0

    def watchedEvents(self):
        return ["URL_FORM", "LINKED_URL_INTERNAL"]

    def producedEvents(self):
        return [
            "VULNERABILITY_GENERAL",
            "VULNERABILITY_HIGH",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("dalfox_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            candidate = os.path.join(p, "dalfox")
            if os.path.isfile(candidate):
                return candidate
        for fallback in ("/usr/local/bin/dalfox", "/usr/bin/dalfox", "/opt/venv/bin/dalfox"):
            if os.path.isfile(fallback):
                return fallback
        return None

    def _has_params(self, url):
        """Only scan URLs that have query parameters."""
        return "?" in url and "=" in url

    def handleEvent(self, event):
        data = event.data
        if self.errorState:
            return
        # Only scan URLs with parameters
        if not self._has_params(data):
            return
        data = web_url(data)
        # one run per endpoint and parameter-name set: ?id=1 and ?id=2 are the same test
        key = endpoint_key(data, with_param_names=True)
        if key is None or key in self.results:
            return
        self.results[key] = True
        if self.pastTargetLimit("dalfox", self.opts["max_targets"], data):
            return

        binary = self._find_binary()
        if not binary:
            self.error("dalfox not found. Install a v3 release from https://github.com/hahwul/dalfox/releases")
            self.errorState = True
            return

        output_path = tempfile.mktemp(suffix=".json")

        guarded = self.scope_enforced()
        address = self.followed_url(data)[0] if guarded else data
        cmd = [
            binary, "url", address,
            "-o", output_path,
            "--format", "jsonl",
            "--workers", str(self.opts["worker"]),
            "--timeout", str(self.opts["timeout"]),
        ]

        if self.opts["follow_redirect"] and not guarded:
            cmd.append("--follow-redirects")
        if self.opts["blind_xss_url"]:
            cmd.extend(["--blind", self.opts["blind_xss_url"]])
        if self.opts["custom_payload"]:
            cmd.extend(["--custom-payload", self.opts["custom_payload"]])
        if self.opts["only_discovery"]:
            cmd.append("--only-discovery")
        if self.opts["silence"]:
            cmd.append("--silence")

        cmd.extend(auth_headers.flag_args(self.opts, "-H"))  # authenticated test: the target only, never logged
        try:
            try:
                proc = capacity.run(self, subprocess.run, 
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=self.opts["timeout"] + 30,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("dalfox", data, e)
            if self.toolFailed("dalfox", proc, data, output_path):
                return

            vuln_count = 0
            if os.path.exists(output_path):
                with open(output_path, "r") as f:
                    content = f.read().strip()

                if content:
                    # Dalfox v3 --format jsonl: one JSON object per line. The first line
                    # is a {"meta": ...} summary, the rest are findings. (--format json is
                    # ONE document, {"findings": [...], "meta": ...}, which a line parser misses.)
                    for line in content.splitlines():
                        if self.checkForStop():
                            return
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            result = json.loads(line)
                        except json.JSONDecodeError:
                            continue

                        if not isinstance(result, dict) or "meta" in result:
                            continue

                        vuln_type = result.get("type", "")
                        poc_url = result.get("data", result.get("proof_of_concept", result.get("poc", "")))
                        param = result.get("param", "")
                        inject_type = result.get("inject_type", "")
                        severity = result.get("severity", "").lower()

                        finding = f"XSS ({inject_type}) in parameter '{param}' at {data}"
                        if poc_url:
                            finding += f"\nPoC: {poc_url}"

                        # Reflected/stored XSS is high severity. It is not a CVE, so not a VULNERABILITY_CVE_* type.
                        if vuln_type in ("V", "verified") or severity == "high":
                            evt = SpiderFootEvent(
                                "VULNERABILITY_HIGH",
                                finding,
                                self.__name__,
                                event,
                            )
                        else:
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL",
                                finding,
                                self.__name__,
                                event,
                            )
                        self.notifyListeners(evt)
                        vuln_count += 1

            # Also parse stdout for any POC lines
            if proc.stdout:
                for line in proc.stdout.splitlines():
                    if "[POC]" in line or "[V]" in line:
                        clean = line.strip()
                        evt = SpiderFootEvent(
                            "RAW_RIR_DATA",
                            f"Dalfox finding: {clean}",
                            self.__name__,
                            event,
                        )
                        self.notifyListeners(evt)

            self.info(f"dalfox found {vuln_count} XSS issues for {data}")

        except Exception as e:
            self.error(f"dalfox error: {e}")
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
