"""SpiderFoot module: massdns - High-performance DNS stub resolver.

Integrates massdns for extremely fast bulk DNS resolution. Useful for
resolving large lists of subdomains discovered by other modules.

Requires: massdns binary in PATH or configured via massdns_path option.
Install: git clone https://github.com/blechschmidt/massdns && cd massdns && make
"""

from __future__ import annotations

import os
import subprocess
import tempfile

from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_massdns(SpiderFootAsyncPlugin):
    """High-performance bulk DNS resolution via massdns."""

    SF_DNS_CONCURRENT = 100  # lookups in flight when massdns asks the stack's sf-dns

    module_type = ModuleType(
        category=Category.DNS,
        contacts={Contact.DNS, Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='massdns',
    )

    meta = {
        "name": "Tool - massdns",
        "summary": "High-performance bulk DNS resolution using massdns.",
        "toolDetails": {
            "binaryName": "massdns",
            "installUrl": "https://github.com/blechschmidt/massdns",
        },
        "dataSource": {
            "website": "https://github.com/blechschmidt/massdns",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/blechschmidt/massdns"],
            "description": "High-performance DNS stub resolver for bulk lookups.",
        },
    }

    opts = {
        "massdns_path": "",
        "resolvers_file": "/tools/wordlists/resolvers.txt",
        "concurrent": 1000,
        "record_type": "A",
        "max_hosts": 10000,
    }

    optdescs = {
        "massdns_path": "Path to massdns binary. Leave blank to use PATH.",
        "resolvers_file": "Path to DNS resolvers list file.",
        "concurrent": "Number of concurrent lookups.",
        "record_type": "DNS record type to resolve (A, AAAA, CNAME, etc.).",
        "max_hosts": "Maximum number of hosts to resolve per run.",
    }

    results = None
    _batch = None

    def setup(self, sfc, userOpts=None):
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._batch = []

    def watchedEvents(self):
        return ["INTERNET_NAME_UNRESOLVED"]

    def producedEvents(self):
        return ["IP_ADDRESS", "IPV6_ADDRESS", "INTERNET_NAME"]

    def _find_binary(self):
        custom = self.opts.get("massdns_path", "")
        if custom and os.path.isfile(custom):
            return custom
        for p in os.environ.get("PATH", "").split(os.pathsep):
            for name in ("massdns", "massdns.exe"):
                candidate = os.path.join(p, name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    def handleEvent(self, event):
        data = event.data
        if self.errorState:
            return
        if data in self.results:
            return
        self.results[data] = True

        if self.pastTargetLimit("massdns", self.opts["max_hosts"], data, "max_hosts"):
            return

        binary = self._find_binary()
        if not binary:
            self.error("massdns binary not found.")
            self.errorState = True
            return

        resolvers = self.opts["resolvers_file"]
        if not os.path.isfile(resolvers):
            self.error(f"Resolvers file not found: {resolvers}")
            self.errorState = True
            return

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as inf:
            inf.write(data + "\n")
            input_path = inf.name
        output_path = input_path + ".out"

        # In the stack, ask sf-dns (rc.64, docs/design/dns.md) instead of the public resolvers list: those are asked over plain
        # port 53, which a gateway can intercept and answer with its own (LAN) records. sf-dns is one server, so the
        # number of lookups in flight is capped.
        concurrent = int(self.opts["concurrent"])
        resolvers_path = None
        sf_dns = os.environ.get("SF_DNS_SERVICE", "").strip()
        if sf_dns:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".resolvers", delete=False) as rf:
                rf.write(sf_dns + "\n")
                resolvers = resolvers_path = rf.name
            concurrent = min(concurrent, self.SF_DNS_CONCURRENT)

        cmd = [
            binary,
            "-r", resolvers,
            "-t", self.opts["record_type"],
            "-o", "S",  # simple output: name type value
            "-w", output_path,
            "-s", str(concurrent),
            "--quiet",
            input_path,
        ]

        try:
            try:
                proc = subprocess.run(
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120,
                )
            except subprocess.TimeoutExpired as e:
                proc = self.toolStopped("massdns", data, e)
            if self.toolFailed("massdns", proc, data, output_path):
                return

            if os.path.exists(output_path):
                with open(output_path, "r") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) < 3:
                            continue
                        _name, rtype, value = parts[0].rstrip("."), parts[1], parts[2].rstrip(".")

                        if rtype == "A" and value not in self.results:
                            self.results[value] = True
                            evt = SpiderFootEvent(
                                "IP_ADDRESS", value, self.__name__, event
                            )
                            self.notifyListeners(evt)

                            # Promote the unresolved name to resolved
                            evt = SpiderFootEvent(
                                "INTERNET_NAME", data, self.__name__, event
                            )
                            self.notifyListeners(evt)

                        elif rtype == "AAAA" and value not in self.results:
                            self.results[value] = True
                            evt = SpiderFootEvent(
                                "IPV6_ADDRESS", value, self.__name__, event
                            )
                            self.notifyListeners(evt)

        except Exception as e:
            self.error(f"massdns error: {e}")
        finally:
            for p in (input_path, output_path, resolvers_path):
                if not p:
                    continue
                try:
                    os.unlink(p)
                except OSError:
                    pass
