"""SpiderFoot module: tlsx - TLS certificate analyser.

Integrates ProjectDiscovery's tlsx for fast TLS certificate
grabbing, version detection, and cipher enumeration.

Requires: tlsx in PATH (go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile

from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_tlsx(SpiderFootAsyncPlugin):
    """TLS certificate analysis via tlsx."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='tlsx',
    )

    meta = {
        "name": "Tool - tlsx",
        "summary": "Fast TLS certificate grabbing, version and cipher analysis.",
        "toolDetails": {
            "binaryName": "tlsx",
            "installUrl": "https://github.com/projectdiscovery/tlsx",
        },
        "dataSource": {
            "website": "https://github.com/projectdiscovery/tlsx",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/projectdiscovery/tlsx"],
            "description": "Fast TLS certificate grabber by ProjectDiscovery.",
        },
    }

    opts = {
        "tlsx_path": "",
        "timeout": 60,
        "max_targets": 100,
        "port": "443",
        "scan_mode": "auto",
        "min_version": "",
        "max_version": "",
    }

    optdescs = {
        "tlsx_path": "Path to tlsx. Leave blank to use PATH.",
        "timeout": "Connection timeout in seconds.",
        "max_targets": "Maximum number of hosts to scan.",
        "port": "Default port for TLS connection (can be overridden by TCP_PORT_OPEN).",
        "scan_mode": "Scan mode: 'auto', 'ctls', 'ztls'.",
        "min_version": "Minimum TLS version to test (e.g. 'tls10').",
        "max_version": "Maximum TLS version to test (e.g. 'tls13').",
    }

    results = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()

    def watchedEvents(self):
        return ["INTERNET_NAME", "IP_ADDRESS", "TCP_PORT_OPEN"]

    def producedEvents(self):
        return [
            "SSL_CERTIFICATE_RAW",
            "SSL_CERTIFICATE_ISSUED",
            "SSL_CERTIFICATE_ISSUER",
            "SSL_CERTIFICATE_EXPIRED",
            "SSL_CERTIFICATE_EXPIRING",
            "VULNERABILITY_GENERAL",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("tlsx_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            candidate = os.path.join(p, "tlsx")
            if os.path.isfile(candidate):
                return candidate
        for fallback in ("/usr/local/bin/tlsx", "/usr/bin/tlsx"):
            if os.path.isfile(fallback):
                return fallback
        return None

    def _parse_target(self, event):
        """Extract host:port from event data."""
        data = event.data
        if event.eventType == "TCP_PORT_OPEN":
            # Format: host:port
            return data
        # For hostname/IP, use default port
        return f"{data}:{self.opts['port']}"

    def handleEvent(self, event):
        target = self._parse_target(event)
        if self.errorState:
            return

        # For TCP_PORT_OPEN, only scan TLS-likely ports
        if event.eventType == "TCP_PORT_OPEN":
            port = target.rsplit(":", 1)[-1] if ":" in target else ""
            tls_ports = {"443", "8443", "993", "995", "465", "636", "989", "990", "5061", "6697"}
            if port and port not in tls_ports:
                return

        if target in self.results:
            return
        self.results[target] = True

        if self.pastTargetLimit("tlsx", self.opts["max_targets"], target):
            return

        binary = self._find_binary()
        if not binary:
            self.error("tlsx not found. Install: go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest")
            self.errorState = True
            return

        output_path = tempfile.mktemp(suffix=".json")

        cmd = [
            binary,
            "-u", target,
            "-json",
            "-o", output_path,
            "-silent",
            "-timeout", str(self.opts["timeout"]),
            # tlsx since v1.4: -ce is cipher ENUMERATION and -ci takes an argument (the old
            # "-ce -ci -ve" swallowed -ve as -ci's value and produced no output at all).
            "-cert",    # certificate (PEM) in the JSON
            "-tv",      # negotiated TLS version
            "-cipher",  # negotiated cipher
            # (-san/-cn/-so are display-only modes tlsx refuses to combine with other probes;
            # the JSON already carries subject_cn / subject_an / issuer_*)
            "-ex", "-ss", "-mm",    # expired / self-signed / mismatched flags
            # No -ve (version enumeration): nothing here reads it, and with this module's
            # 60 s connection timeout each unsupported version waits the full 60 s, so one
            # host took two minutes and was killed by the 90 s run limit, losing all output.
        ]

        if self.opts["scan_mode"] != "auto":
            cmd.extend(["-sm", self.opts["scan_mode"]])
        if self.opts["min_version"]:
            cmd.extend(["-min-version", self.opts["min_version"]])
        if self.opts["max_version"]:
            cmd.extend(["-max-version", self.opts["max_version"]])

        try:
            try:
                proc = subprocess.run(
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=self.opts["timeout"] + 30,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("tlsx", target, e)
            if self.toolFailed("tlsx", proc, target, output_path):
                return

            if os.path.exists(output_path):
                with open(output_path, "r") as f:
                    for line in f:
                        if self.checkForStop():
                            return

                        line = line.strip()
                        if not line:
                            continue
                        try:
                            result = json.loads(line)
                        except json.JSONDecodeError:
                            continue

                        host = result.get("host", target)
                        tls_version = result.get("tls_version", "")
                        cipher = result.get("cipher", "")
                        cert = result.get("certificate", "")
                        subject_cn = result.get("subject_cn", "")
                        subject_an = result.get("subject_an", [])
                        issuer_cn = result.get("issuer_cn", "")
                        issuer_org = result.get("issuer_org", "")
                        not_before = result.get("not_before", "")
                        not_after = result.get("not_after", "")
                        expired = result.get("expired", False)
                        self_signed = result.get("self_signed", False)
                        mismatched = result.get("mismatched", False)
                        jarm = result.get("jarm", "")
                        ja3s = result.get("ja3s", "")

                        # Certificate subject
                        if subject_cn:
                            names = [subject_cn] + (subject_an or [])
                            for name in names:
                                evt = SpiderFootEvent(
                                    "SSL_CERTIFICATE_ISSUED",
                                    name,
                                    self.__name__,
                                    event,
                                )
                                self.notifyListeners(evt)

                        # Certificate issuer
                        if issuer_cn:
                            issuer_str = issuer_cn
                            if issuer_org:
                                issuer_str = f"{issuer_cn} ({issuer_org})"
                            evt = SpiderFootEvent(
                                "SSL_CERTIFICATE_ISSUER",
                                issuer_str,
                                self.__name__,
                                event,
                            )
                            self.notifyListeners(evt)

                        # Expired certificate
                        if expired:
                            evt = SpiderFootEvent(
                                "SSL_CERTIFICATE_EXPIRED",
                                f"{host}: Certificate expired (not_after: {not_after})",
                                self.__name__,
                                event,
                            )
                            self.notifyListeners(evt)

                        # Weak TLS version
                        if tls_version and tls_version in ("tls10", "tls11", "ssl30"):
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL",
                                f"{host}: Weak TLS version {tls_version}",
                                self.__name__,
                                event,
                            )
                            self.notifyListeners(evt)

                        # Self-signed certificate
                        if self_signed:
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL",
                                f"{host}: Self-signed certificate",
                                self.__name__,
                                event,
                            )
                            self.notifyListeners(evt)

                        # Mismatched certificate
                        if mismatched:
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL",
                                f"{host}: Certificate hostname mismatch",
                                self.__name__,
                                event,
                            )
                            self.notifyListeners(evt)

                        # Full TLS details as raw data
                        details = [f"Host: {host}"]
                        if tls_version:
                            details.append(f"TLS Version: {tls_version}")
                        if cipher:
                            details.append(f"Cipher: {cipher}")
                        if jarm:
                            details.append(f"JARM: {jarm}")
                        if ja3s:
                            details.append(f"JA3S: {ja3s}")
                        if not_before:
                            details.append(f"Valid From: {not_before}")
                        if not_after:
                            details.append(f"Valid Until: {not_after}")

                        evt = SpiderFootEvent(
                            "RAW_RIR_DATA",
                            "\n".join(details),
                            self.__name__,
                            event,
                        )
                        self.notifyListeners(evt)

        except Exception as e:
            self.error(f"tlsx error: {e}")
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
