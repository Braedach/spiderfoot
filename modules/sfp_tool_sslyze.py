"""SpiderFoot module: sslyze - Deep SSL/TLS analysis.

Integrates SSLyze for comprehensive SSL/TLS configuration analysis
including cipher suites, protocol support, and known vulnerabilities.

Requires: sslyze in PATH (pip install sslyze).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile

from spiderfoot import capacity
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed
from spiderfoot.scan_pace import CLOSED, port_states


# sslyze's flag, the start of its key in the JSON result, and the name to show
TLS_VERSIONS = (
    ("sslv2", "ssl_2_0", "SSL 2.0"),
    ("sslv3", "ssl_3_0", "SSL 3.0"),
    ("tlsv1", "tls_1_0", "TLS 1.0"),
    ("tlsv1_1", "tls_1_1", "TLS 1.1"),
    ("tlsv1_2", "tls_1_2", "TLS 1.2"),
    ("tlsv1_3", "tls_1_3", "TLS 1.3"),
)
WEAK_VERSIONS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")

# The key of a check in the JSON result, sslyze's flag for it and the name to show
CHECKS = {
    "certificate_info": ("certinfo", "certificate"),
    "heartbleed": ("heartbleed", "Heartbleed"),
    "openssl_ccs_injection": ("openssl_ccs", "OpenSSL CCS injection"),
    "robot": ("robot", "ROBOT"),
    **{f"{key}_cipher_suites": (flag, label) for flag, key, label in TLS_VERSIONS},
}
# Asking again does not change this answer: the server wants a certificate from the visitor
CLIENT_CERTIFICATE = "CLIENT_CERTIFICATE_NEEDED"


class sfp_tool_sslyze(SpiderFootAsyncPlugin):
    """Deep SSL/TLS analysis via SSLyze."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='sslyze',
    )

    meta = {
        "name": "Tool - SSLyze",
        "summary": "Comprehensive SSL/TLS configuration and vulnerability analysis.",
        "toolDetails": {
            "binaryName": "sslyze",
            "installUrl": "https://github.com/nabla-c0d3/sslyze",
        },
        "dataSource": {
            "website": "https://github.com/nabla-c0d3/sslyze",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/nabla-c0d3/sslyze"],
            "description": "Comprehensive SSL/TLS configuration analyzer.",
        },
    }

    opts = {
        "sslyze_path": "",
        "timeout": 120,
        "max_targets": 30,
        "port": "443",
        "heartbleed": True,
        "openssl_ccs": True,
        "robot": True,
        "certinfo": True,
    }

    optdescs = {
        "sslyze_path": "Path to sslyze. Leave blank to use PATH.",
        "timeout": "Timeout in seconds per target.",
        "max_targets": "Maximum number of hosts to scan.",
        "port": "Default port for TLS connection.",
        "heartbleed": "Check for Heartbleed vulnerability.",
        "openssl_ccs": "Check for OpenSSL CCS injection.",
        "robot": "Check for ROBOT vulnerability.",
        "certinfo": "Extract full certificate information.",
    }

    results = None
    NO_CONNECTION = "no connection"

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        # What gave no answer: target -> (event, checks to run again, or None when there was no connection at all)
        self._run_again = {}
        self._no_connection = []        # targets never tested
        self._missed_checks = {}            # target -> the checks that never finished

    def watchedEvents(self):
        return ["INTERNET_NAME", "IP_ADDRESS"]

    def producedEvents(self):
        return [
            "SSL_CERTIFICATE_RAW",
            "SSL_CERTIFICATE_ISSUED",
            "SSL_CERTIFICATE_ISSUER",
            "SSL_CERTIFICATE_EXPIRED",
            "SSL_CERTIFICATE_EXPIRING",
            "VULNERABILITY_GENERAL",
            "VULNERABILITY_CVE_HIGH",
            "VULNERABILITY_CVE_CRITICAL",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("sslyze_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            candidate = os.path.join(p, "sslyze")
            if os.path.isfile(candidate):
                return candidate
        for fallback in ("/opt/venv/bin/sslyze", "/usr/local/bin/sslyze", "/usr/bin/sslyze"):
            if os.path.isfile(fallback):
                return fallback
        return None

    def handleEvent(self, event):
        data = event.data
        if self.errorState:
            return
        if data in self.results:
            return
        self.results[data] = True

        if self.pastTargetLimit("sslyze", self.opts["max_targets"], data):
            return

        if not self._find_binary():
            self.error("sslyze not found. Install: pip install sslyze")
            self.errorState = True
            return

        wanted = [key for key, (flag, _) in CHECKS.items() if flag.startswith(("ssl", "tls")) or self.opts[flag]]
        answer = self._test(data, event, wanted)
        if answer is None:
            return
        if answer == self.NO_CONNECTION:
            self._run_again[data] = (event, None)
            return
        again = [key for key, reason in answer.items() if reason != CLIENT_CERTIFICATE]
        if len(again) < len(answer):
            self._missed_checks[data] = [key for key in answer if key not in again]
        if again:
            self._run_again[data] = (event, again)

    def finish(self) -> None:
        """The scan is quiet now: run what gave no answer once more, and say what was never checked.

        A server that is busy with the other tools, or a firewall that limits new connections, can lose one check
        and leave the others, or look like a server without TLS.
        """
        waiting, self._run_again = self._run_again, {}
        if waiting and not self.errorState and not self.checkForStop():
            port = int(self.opts["port"])
            states = port_states((target, port) for target, (_, checks) in waiting.items() if checks is None)
            for target, (event, checks) in waiting.items():
                if checks is None and states[(target, port)] == CLOSED:
                    self.debug(f"{target} has nothing on port {port}, so there is no TLS to test")
                    continue
                wanted = checks or [key for key, (flag, _) in CHECKS.items()
                                    if flag.startswith(("ssl", "tls")) or self.opts[flag]]
                answer = None if self.checkForStop() else self._test(target, event, wanted)
                if checks is None and (answer is None or answer == self.NO_CONNECTION):
                    self._no_connection.append(target)
                    continue
                failed = wanted if answer is None or answer == self.NO_CONNECTION else list(answer)
                if failed:
                    self._missed_checks.setdefault(target, []).extend(failed)
        elif waiting:
            # Not run again (the scan is stopping): still say what was never checked
            for target, (_, checks) in waiting.items():
                if checks is None:
                    self._no_connection.append(target)
                else:
                    self._missed_checks.setdefault(target, []).extend(checks)
        self._report_gaps()
        super().finish()

    def _report_gaps(self) -> None:
        if self._no_connection:
            gap = (f"{len(self._no_connection)} server(s) gave no TLS connection on port {self.opts['port']}, also not at "
                   f"the end of the scan, so their TLS was not tested: {self.someOf(self._no_connection, 20)}.")
            self.error("sslyze: " + gap)
            self.noteGap("connect", gap)
        if self._missed_checks:
            listed = [f"{target} ({', '.join(CHECKS[key][1] for key in keys)})" for target, keys in self._missed_checks.items()]
            gap = (f"On {len(listed)} server(s) some checks did not finish, so they say nothing about these: "
                   f"{self.someOf(listed, 20)}. A server that drops connections or asks for a client certificate does this.")
            self.error("sslyze: " + gap)
            self.noteGap("checks", gap)

    def _test(self, data: str, event: SpiderFootEvent, wanted: list) -> dict | str | None:
        """Run the wanted checks on one server and report what they find.

        Returns the checks that failed with sslyze's reason, NO_CONNECTION, or None when the run gave nothing at all
        (the reason is in the log).
        """
        binary = self._find_binary()
        target = f"{data}:{self.opts['port']}"
        output_path = tempfile.mktemp(suffix=".json")

        cmd = [
            binary,
            target,
            "--json_out", output_path,
            "--quiet",
        ]

        # One flag for each check, each TLS version included: without them sslyze leaves it out
        cmd.extend(f"--{CHECKS[key][0]}" for key in wanted)

        try:
            proc = capacity.run(self, subprocess.run, 
                cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=self.toolTime(self.opts["timeout"] + 30),
            )
            if self.toolFailed("sslyze", proc, data, output_path):
                return None

            try:
                with open(output_path, "r") as f:
                    report = json.load(f)
            except (OSError, ValueError) as e:
                self.noteToolRun("sslyze", data, f"gave no readable result ({e})")
                return None

            servers = report.get("server_scan_results") or []
            if not any(server.get("scan_result") for server in servers):
                self.debug(f"sslyze could not connect to {target}")
                return self.NO_CONNECTION
            failed = {}

            for server_result in servers:
                if self.checkForStop():
                    return None

                # scan_result is null (not missing) when sslyze could not connect to the server
                scan_result = server_result.get("scan_result") or {}
                for key in wanted:
                    attempt = scan_result.get(key) or {}
                    if attempt.get("status") == "ERROR":
                        failed[key] = str(attempt.get("error_reason") or "")
                        self.info(f"sslyze: the {CHECKS[key][1]} check did not finish on {data} ({failed[key]})")

                def check(name):
                    # A check that was not run, or that failed, is there with a null result
                    return (scan_result.get(name) or {}).get("result") or {}

                # Certificate info
                certinfo = check("certificate_info")
                if certinfo:
                    deployments = certinfo.get("certificate_deployments", [])
                    for deployment in deployments:
                        chain = deployment.get("received_certificate_chain", [])
                        if chain:
                            leaf = chain[0]
                            subject = leaf.get("subject", {}).get("rfc4514_string", "")
                            issuer = leaf.get("issuer", {}).get("rfc4514_string", "")
                            not_after = leaf.get("not_valid_after", "")
                            not_before = leaf.get("not_valid_before", "")

                            if subject:
                                # Extract CN
                                cn = ""
                                for part in subject.split(","):
                                    if part.strip().startswith("CN="):
                                        cn = part.strip()[3:]
                                        break
                                if cn:
                                    evt = SpiderFootEvent(
                                        "SSL_CERTIFICATE_ISSUED", cn, self.__name__, event
                                    )
                                    self.notifyListeners(evt)

                            if issuer:
                                evt = SpiderFootEvent(
                                    "SSL_CERTIFICATE_ISSUER", issuer, self.__name__, event
                                )
                                self.notifyListeners(evt)

                        # Check leaf cert trust
                        leaf_trust = deployment.get("leaf_certificate_is_ev", False)
                        verified = deployment.get("verified_certificate_chain", None)

                        if not verified:
                            evt = SpiderFootEvent(
                                "VULNERABILITY_GENERAL",
                                f"{data}: Certificate chain not trusted",
                                self.__name__,
                                event,
                            )
                            self.notifyListeners(evt)

                # Heartbleed
                heartbleed = check("heartbleed")
                if heartbleed.get("is_vulnerable_to_heartbleed"):
                    evt = SpiderFootEvent(
                        "VULNERABILITY_CVE_CRITICAL",
                        f"{data}: Vulnerable to Heartbleed (CVE-2014-0160)",
                        self.__name__,
                        event,
                    )
                    self.notifyListeners(evt)

                # OpenSSL CCS
                ccs = check("openssl_ccs_injection")
                if ccs.get("is_vulnerable_to_ccs_injection"):
                    evt = SpiderFootEvent(
                        "VULNERABILITY_CVE_HIGH",
                        f"{data}: Vulnerable to OpenSSL CCS Injection (CVE-2014-0224)",
                        self.__name__,
                        event,
                    )
                    self.notifyListeners(evt)

                # ROBOT
                robot = check("robot")
                robot_result = robot.get("robot_result", "")
                # The other two results are NOT_VULNERABLE_NO_ORACLE and NOT_VULNERABLE_RSA_NOT_SUPPORTED
                if str(robot_result).upper().startswith("VULNERABLE"):
                    evt = SpiderFootEvent(
                        "VULNERABILITY_CVE_HIGH",
                        f"{data}: Vulnerable to ROBOT attack ({robot_result})",
                        self.__name__,
                        event,
                    )
                    self.notifyListeners(evt)

                # Protocol versions
                tls_versions = []
                for _, key, label in TLS_VERSIONS:
                    accepted = check(f"{key}_cipher_suites").get("accepted_cipher_suites") or []
                    if not accepted:
                        continue
                    tls_versions.append(f"{label}: {len(accepted)} ciphers")
                    if label in WEAK_VERSIONS:
                        evt = SpiderFootEvent(
                            "VULNERABILITY_GENERAL",
                            f"{data}: Accepts weak protocol {label} ({len(accepted)} cipher suites)",
                            self.__name__,
                            event,
                        )
                        self.notifyListeners(evt)

                if tls_versions:
                    evt = SpiderFootEvent(
                        "RAW_RIR_DATA",
                        f"SSLyze scan for {data}:\n" + "\n".join(tls_versions),
                        self.__name__,
                        event,
                    )
                    self.notifyListeners(evt)

            return failed

        except subprocess.TimeoutExpired as e:
            self.toolStopped("sslyze", data, e, again=True)
        except Exception as e:
            self.noteToolRun("sslyze", data, str(e))
        finally:
            try:
                os.unlink(output_path)
            except OSError:
                pass
        return None
