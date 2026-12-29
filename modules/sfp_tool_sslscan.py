"""SpiderFoot module: sslscan - SSL cipher and protocol scanner.

Integrates sslscan for quick SSL/TLS cipher suite enumeration
and certificate details.

Requires: sslscan in PATH (apt install sslscan).
"""

from __future__ import annotations

import os
import re
import subprocess
import time

from spiderfoot import capacity
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.scan_pace import answering
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

# A protocol or cipher the server accepts: only then did sslscan get an answer worth reading
ANSWERED = re.compile(r"^\s*(?:(?:SSLv[23]|TLSv1\.[0-3])\s+enabled|(?:Accepted|Preferred)\s)", re.MULTILINE)


class sfp_tool_sslscan(SpiderFootAsyncPlugin):
    """SSL cipher enumeration via sslscan."""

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
        tool='sslscan',
    )

    meta = {
        "name": "Tool - sslscan",
        "summary": "Enumerate SSL/TLS cipher suites and detect weak configurations.",
        "toolDetails": {
            "binaryName": "sslscan",
            "installUrl": "https://github.com/rbsec/sslscan",
        },
        "dataSource": {
            "website": "https://github.com/rbsec/sslscan",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/rbsec/sslscan"],
            "description": "SSL/TLS cipher suite enumeration tool.",
        },
    }

    opts = {
        "sslscan_path": "",
        "timeout": 180,
        "max_targets": 50,
        "port": "443",
        "show_ciphers": True,
        "no_colour": True,
    }

    optdescs = {
        "sslscan_path": "Path to sslscan. Leave blank to use PATH.",
        "timeout": "Timeout in seconds per target. A host that needs longer is tested again at the end of the scan, with twice the time.",
        "max_targets": "Maximum number of hosts to scan.",
        "port": "Default port for TLS connection.",
        "show_ciphers": "Show cipher suite details.",
        "no_colour": "Disable colour output for parsing.",
    }

    results = None

    CONNECT_SECONDS = 15        # for a connection to open
    ANSWER_SECONDS = 10         # and for each answer of the server
    _unfinished: dict = {}      # host -> (event, output so far), for finish() (its own dict from setup)

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._unfinished = {}

    def watchedEvents(self):
        return ["INTERNET_NAME", "IP_ADDRESS"]

    def producedEvents(self):
        return [
            "SSL_CERTIFICATE_RAW",
            "SSL_CERTIFICATE_ISSUED",
            "SSL_CERTIFICATE_ISSUER",
            "VULNERABILITY_GENERAL",
            "RAW_RIR_DATA",
        ]

    def _find_binary(self):
        custom = self.opts.get("sslscan_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            candidate = os.path.join(p, "sslscan")
            if os.path.isfile(candidate):
                return candidate
        for fallback in ("/usr/local/bin/sslscan", "/usr/bin/sslscan"):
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

        if self.pastTargetLimit("sslscan", self.opts["max_targets"], data):
            return

        binary = self._find_binary()
        if not binary:
            self.error("sslscan not found. Install: apt install sslscan")
            self.errorState = True
            return

        self._scan(binary, event, int(self.opts["timeout"]))

    def finish(self):
        """The scan is quiet now: test the hosts that gave no complete answer once more, with twice the time.

        A host that accepts no connection either is left at that. What a stopped run had printed is reported when the
        second one gives nothing better.
        """
        waiting, self._unfinished = self._unfinished, {}
        if self.errorState or not waiting:
            return
        port = int(self.opts["port"])
        there = [] if self.checkForStop() else answering({host: (host, (port,)) for host in waiting})
        binary = self._find_binary()
        for host, (event, output) in waiting.items():
            if host in there and not self.checkForStop():
                self._scan(binary, event, int(self.opts["timeout"]) * 2, before=output)
            elif ANSWERED.search(output):
                self._report(host, output, event)

    def _scan(self, binary, event, timeout, before=None):
        """Run sslscan on one host. ``before`` is None the first time; then it is what the stopped run had printed."""
        data = event.data
        first = before is None
        patience = 1 if first else 2
        cmd = [binary, "--no-colour",
               # sslscan makes about 90 connections one after the other, and by itself waits 75 s for each to open. The parts
               # left out are not read below.
               f"--connect-timeout={self.CONNECT_SECONDS * patience}", f"--timeout={self.ANSWER_SECONDS * patience}",
               "--no-groups", "--no-fallback", "--no-renegotiation",
               f"{data}:{self.opts['port']}"]
        started, queued = time.monotonic(), capacity.waited()
        try:
            try:
                proc = capacity.run(self, subprocess.run, cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired as e:
                if first:
                    self._again_later(event, f"did not finish in {timeout} seconds", e.output)
                    return
                proc = self.toolStopped("sslscan", data, e)

            output = proc.stdout or ""
            trouble = re.search(r"ERROR: (Could not .*)", f"{proc.stderr or ''}\n{output}")
            if self.toolFailed("sslscan", proc, data, found=output or trouble):
                return
            if trouble:
                if first and "timed out" in trouble.group(1).lower():
                    self._again_later(event, "got no connection in time")
                else:
                    self.info(f"sslscan: {trouble.group(1).strip()}")
                output = ""
            elif not ANSWERED.search(output):
                # A server that accepts connections and then says nothing looks like one with every protocol switched off
                if proc.returncode is None:
                    output = ""
                elif time.monotonic() - started - (capacity.waited() - queued) >= self.ANSWER_SECONDS * patience:
                    if first:
                        self._again_later(event, "got no answer")
                    else:
                        self.noteToolRun("sslscan", data, "the server accepts connections but does not answer")
                    output = ""
            if not output and before and ANSWERED.search(before):
                output = before
            if output:
                self._report(data, output, event)
        except Exception as e:
            self.error(f"sslscan error: {e}")

    def _again_later(self, event, why, output=None):
        """Keep a host for finish(), with what a stopped run had printed."""
        output = output.decode("utf-8", "replace") if isinstance(output, bytes) else output or ""
        self._unfinished[event.data] = (event, output)
        self.info(f"sslscan {why} on {event.data}. It is tried again at the end of the scan.")

    def _report(self, data, output, event):
        """Read what sslscan printed and report it."""
        try:
            weak_ciphers = []
            strong_ciphers = []
            protocols = []
            subject = ""
            issuer = ""
            vulns = []

            for line in output.splitlines():
                if self.checkForStop():
                    return
                line = line.strip()

                # Parse cipher suites
                # Format: "Accepted  TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384"
                cipher_match = re.match(
                    r'(Accepted|Preferred)\s+(SSLv[23]|TLSv1\.[0-3])\s+(\d+)\s+bits\s+(\S+)',
                    line,
                )
                if cipher_match:
                    status = cipher_match.group(1)
                    proto = cipher_match.group(2)
                    bits = int(cipher_match.group(3))
                    cipher_name = cipher_match.group(4)

                    cipher_info = f"{proto} {bits}bit {cipher_name}"

                    # Flag weak configurations
                    if proto in ("SSLv2", "SSLv3", "TLSv1.0"):
                        weak_ciphers.append(cipher_info)
                    elif bits < 128:
                        weak_ciphers.append(cipher_info)
                    elif "NULL" in cipher_name or "EXPORT" in cipher_name or "RC4" in cipher_name:
                        weak_ciphers.append(cipher_info)
                    else:
                        strong_ciphers.append(cipher_info)

                # Parse protocol support
                proto_match = re.match(r'(SSLv[23]|TLSv1\.[0-3])\s+(enabled|disabled)', line)
                if proto_match:
                    proto_name = proto_match.group(1)
                    proto_status = proto_match.group(2)
                    protocols.append(f"{proto_name}: {proto_status}")

                # Parse certificate subject
                if line.startswith("Subject:"):
                    subject = line.split("Subject:", 1)[1].strip()
                elif line.startswith("Issuer:"):
                    issuer = line.split("Issuer:", 1)[1].strip()

                # Check for known issues
                # "TLSv1.2 vulnerable to heartbleed" or "TLSv1.2 not vulnerable to heartbleed", one line for each version
                if re.search(r"(?<!not )vulnerable to heartbleed", line, re.IGNORECASE) and "Heartbleed" not in vulns:
                    vulns.append("Heartbleed")
                if "compression" in line.lower() and "enabled" in line.lower():
                    vulns.append("TLS Compression enabled (CRIME)")

            # Emit certificate details
            if subject:
                # sslscan 2 prints the common name alone ("Subject:  www.example.com"), older ones "/CN=www.example.com"
                cn_match = re.search(r'CN=([^\s/,]+)', subject) or re.match(r'([^\s=/,]+)$', subject)
                if cn_match:
                    evt = SpiderFootEvent(
                        "SSL_CERTIFICATE_ISSUED", cn_match.group(1), self.__name__, event
                    )
                    self.notifyListeners(evt)

            if issuer:
                evt = SpiderFootEvent(
                    "SSL_CERTIFICATE_ISSUER", issuer, self.__name__, event
                )
                self.notifyListeners(evt)

            # Emit vulnerabilities for weak ciphers
            if weak_ciphers:
                evt = SpiderFootEvent(
                    "VULNERABILITY_GENERAL",
                    f"{data}: {len(weak_ciphers)} weak cipher(s) accepted:\n" + "\n".join(weak_ciphers[:10]),
                    self.__name__,
                    event,
                )
                self.notifyListeners(evt)

            # Emit known vulnerabilities
            for vuln in vulns:
                evt = SpiderFootEvent(
                    "VULNERABILITY_GENERAL",
                    f"{data}: {vuln}",
                    self.__name__,
                    event,
                )
                self.notifyListeners(evt)

            # Full raw output as data
            summary_lines = protocols + [
                f"Strong ciphers: {len(strong_ciphers)}",
                f"Weak ciphers: {len(weak_ciphers)}",
            ]
            if subject:
                summary_lines.append(f"Subject: {subject}")
            if issuer:
                summary_lines.append(f"Issuer: {issuer}")

            evt = SpiderFootEvent(
                "RAW_RIR_DATA",
                f"sslscan results for {data}:\n" + "\n".join(summary_lines),
                self.__name__,
                event,
            )
            self.notifyListeners(evt)

        except Exception as e:
            self.error(f"sslscan error: {e}")
