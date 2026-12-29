from __future__ import annotations

"""SpiderFoot plug-in module: Nmap port scanner integration.

Runs Nmap against discovered IP addresses and hostnames to detect
open ports, service versions, and OS fingerprints.

Nmap must be installed on the system (or available in Docker).
Requires root/sudo for SYN scans and OS detection; falls back
to TCP connect scan for unprivileged users.

Event flow:
  IN:  IP_ADDRESS, INTERNET_NAME, DOMAIN_NAME, NETBLOCK_OWNER
  OUT: TCP_PORT_OPEN, TCP_PORT_OPEN_BANNER, UDP_PORT_OPEN,
       OPERATING_SYSTEM, RAW_RIR_DATA, WEBSERVER_BANNER
"""

import json
import os
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from spiderfoot import capacity
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.scan_pace import GENTLE_RATE, rate_for
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


# NSE scripts that only read what a service volunteers or answers to a harmless probe: no login attempts, no exploits,
# no denial of service, no fuzzing. Used by the `service_checks` option (the network service test profile).
SAFE_SERVICE_SCRIPTS = (
    "ssh2-enum-algos", "ssh-hostkey", "ssh-auth-methods",          # SSH: algorithms, host keys, offered auth methods
    "ftp-anon", "ftp-syst",                                        # FTP: anonymous access allowed? server type
    "smb-protocols", "smb2-security-mode", "smb-os-discovery",     # SMB: dialects, signing, OS banner
    "smtp-commands", "imap-capabilities", "pop3-capabilities",     # mail services: advertised capabilities
    "rdp-enum-encryption", "vnc-info", "telnet-encryption",        # remote access: encryption, protocol
    "mysql-info", "ms-sql-info", "redis-info", "mongodb-info",     # databases: version and exposure
    "ldap-rootdse", "dns-recursion", "http-methods", "snmp-info",  # directory, open resolver, HTTP verbs, SNMP
)
# Script categories and name fragments that are never passed through, whatever `script_scan` says.
_BLOCKED_SCRIPT_CATEGORIES = frozenset({"brute", "dos", "exploit", "fuzzer", "intrusive", "vuln", "malware", "all"})
_BLOCKED_SCRIPT_FRAGMENTS = ("brute", "dos", "exploit", "fuzz", "slowloris", "vuln", "crack", "backdoor")
_SCRIPT_TOKEN = re.compile(r"^[A-Za-z0-9_.\-]+$")


def safe_script_arg(spec: str, service_checks: bool = False) -> str:
    """The --script value to use: allowed names and categories only, plus the curated list when asked.

    Anything that is not a plain name or category (boolean expressions, paths, wildcards) is dropped, as are the
    categories and names that could guess logins, exploit, fuzz or knock a service over.
    """
    kept = []
    for token in str(spec or "").split(","):
        token = token.strip()
        low = token.lower()
        if not token or not _SCRIPT_TOKEN.match(token):
            continue
        if low in _BLOCKED_SCRIPT_CATEGORIES or any(f in low for f in _BLOCKED_SCRIPT_FRAGMENTS):
            continue
        kept.append(token)
    if service_checks:
        kept.extend(x for x in SAFE_SERVICE_SCRIPTS if x not in kept)
    return ",".join(kept)


class sfp_nmap(SpiderFootAsyncPlugin):
    """Nmap — network exploration and port scanning."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.DNS, Contact.TARGET},
        reach=Reach.ANY,
        invasive=True,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='Nmap',
    )

    meta = {
        'name': "Nmap Port Scanner",
        'summary': "Run Nmap scans against discovered hosts to identify open ports, running services, and OS fingerprints.",
        'toolDetails': {
            'name': "Nmap",
            'description': "Network exploration tool and security/port scanner.",
            'website': 'https://nmap.org/',
            'repository': 'https://github.com/nmap/nmap',
        },
        'dataSource': {
            'website': "https://nmap.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://nmap.org/book/man.html",
                "https://nmap.org/nsedoc/",
            ],
            'favIcon': "https://nmap.org/favicon.ico",
            'logo': "https://nmap.org/images/sitelogo.png",
            'description': "Nmap is a free and open source utility for network "
            "discovery and security auditing, supporting port scanning, service "
            "detection, OS fingerprinting, and NSE script scanning.",
        },
    }

    opts = {
        'nmap_path': 'nmap',
        'scan_type': 'default',       # default, syn, connect, udp, comprehensive
        'port_range': '-F',           # -F (fast/top 100), or custom like 1-1000
        'service_detection': True,
        'os_detection': False,
        'script_scan': '',            # NSE scripts by name or category; brute, dos, exploit, fuzzer, intrusive and vuln are refused
        'service_checks': False,      # run the curated read-only service scripts (SAFE_SERVICE_SCRIPTS)
        'timing': 'T3',              # T0-T5
        'max_retries': 2,
        'max_rate': GENTLE_RATE,      # probes per second for one host; more when the port range needs it
        'host_timeout': 300,          # seconds per host
        'max_scan_duration': 600,     # total timeout
        'scan_netblocks': False,
        'max_netblock': 24,           # /24 minimum
        'netblock_scan_duration': 3600,  # one run over a whole range (an internal scan's target)
    }

    optdescs = {
        'nmap_path': "Path to the nmap binary.",
        'scan_type': "Scan type: 'default' (SYN when raw sockets are allowed, else connect), 'syn' (stealth), 'connect', 'udp', 'comprehensive'. SYN, UDP and OS detection need raw sockets: root, or NMAP_PRIVILEGED=1 with CAP_NET_RAW as in the active worker; without them nmap falls back to a connect scan.",
        'port_range': "Port range: '-F' (fast/top 100), '--top-ports 1000', or '1-65535'.",
        'service_detection': "Enable service/version detection (-sV).",
        'os_detection': "Enable OS detection (-O, needs raw sockets like SYN).",
        'script_scan': "NSE scripts or categories to run (e.g. 'default', 'safe', 'ssh-hostkey'). Empty = none. Login guessing, exploit, fuzzing, denial-of-service, intrusive and vuln scripts are refused.",
        'service_checks': "Also run a fixed list of read-only service checks (SSH, FTP, SMB, mail, remote access, databases, LDAP, DNS, HTTP, SNMP). No logins are tried.",
        'timing': "Timing template: T0 (paranoid) to T5 (insane). Default T3.",
        'max_retries': "Max probe retries per port.",
        'max_rate': "Most port probes per second when one host is scanned (0 = no limit). A firewall that limits new connections drops what comes faster, and those ports look closed. A long port range is sent as fast as it needs to be done in time.",
        'host_timeout': "Timeout per host in seconds.",
        'max_scan_duration': "Total Nmap invocation timeout in seconds.",
        'scan_netblocks': "Scan every netblock the scan finds (careful!). The private range an internal scan targets is always scanned.",
        'netblock_scan_duration': "Total time in seconds for one run over a whole netblock.",
        'max_netblock': "Minimum CIDR prefix to scan (24 = /24, 16 = /16).",
    }

    results = None
    errorState = False
    _nmap_checked = False
    _nmap_available = False
    _is_root = False

    def setup(self, sfc, userOpts=None):
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._nmap_checked = False
        self._nmap_available = False
        self._is_root = self._raw_sockets_allowed()

    def watchedEvents(self):
        # NETBLOCK_OWNER always: the private range an internal scan targets is scanned even with scan_netblocks off
        return ["IP_ADDRESS", "INTERNET_NAME", "DOMAIN_NAME", "NETBLOCK_OWNER"]

    def producedEvents(self):
        return [
            "IP_ADDRESS",          # the live hosts of a scanned netblock, so the other modules follow on them
            "TCP_PORT_OPEN",
            "TCP_PORT_OPEN_BANNER",
            "UDP_PORT_OPEN",
            "OPERATING_SYSTEM",
            "RAW_RIR_DATA",
            "WEBSERVER_BANNER",
        ]

    def _check_nmap(self) -> bool:
        """Verify nmap is installed."""
        if self._nmap_checked:
            return self._nmap_available

        self._nmap_checked = True
        nmap_path = self.opts.get('nmap_path', 'nmap')
        try:
            result = subprocess.run(
                [nmap_path, '--version'],
                capture_output=True, text=True, timeout=60,
            )
            if result.returncode == 0:
                version_line = result.stdout.split('\n')[0]
                self.info(f"Nmap available: {version_line}")
                self._nmap_available = True
            else:
                self.error("Nmap returned an error")
                self._nmap_available = False
        except FileNotFoundError:
            self.error(f"Nmap not found at '{nmap_path}'. Install from https://nmap.org/")
            self._nmap_available = False
        except subprocess.TimeoutExpired:
            self.error("Nmap version check timed out")
            self._nmap_available = False

        return self._nmap_available

    # Host discovery for a netblock run (no -Pn: most of a range is empty). These probes work without raw sockets too
    # (as TCP connects); the scan type, timing and scripts are the same as for a single address.
    DISCOVERY_PORTS = "21,22,23,25,53,80,110,135,139,143,443,445,548,631,993,3389,5000,5900,8000,8080,8443,9100"

    def _is_internal_range(self, netblock: str) -> bool:
        """True when ``netblock`` is (inside) the private range this scan targets: an internal scan's own network."""
        try:
            from netaddr import IPNetwork
            from spiderfoot.scan.scope_policy import is_internal_target
            target = self.getTarget()
            if target.targetType not in ("NETBLOCK_OWNER", "NETBLOCKV6_OWNER"):
                return False
            if not is_internal_target(target.targetType, target.targetValue):
                return False
            return IPNetwork(netblock) in IPNetwork(target.targetValue)
        except Exception:
            return False

    @staticmethod
    def _raw_sockets_allowed() -> bool:
        """True when nmap may use raw sockets: SYN (stealth), UDP and OS detection.

        Root, or NMAP_PRIVILEGED set: the active worker runs as uid 1000 with CAP_NET_RAW (nmap carries it as a file
        capability) and NMAP_PRIVILEGED=1, which tells nmap to trust it. Before rc.64 only root counted, so in the worker
        every SYN, UDP and OS-detection choice silently became a TCP connect scan (-sT) or was dropped; a SYN scan as
        uid 1000 was verified in the production worker on 2026-12-04.
        """
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            return True
        return os.environ.get('NMAP_PRIVILEGED', '').strip().lower() not in ('', '0', 'false', 'no')

    @staticmethod
    def _network_and_broadcast(cidr: str) -> list[str]:
        """The network and broadcast addresses of an IPv4 block of /30 or larger; none for /31, /32 or IPv6."""
        import ipaddress
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return []
        if net.version != 4 or net.prefixlen > 30:
            return []
        return [str(net.network_address), str(net.broadcast_address)]

    def _build_nmap_cmd(self, target: str, netblock: bool = False) -> list[str]:
        """Build nmap command-line arguments."""
        nmap_path = self.opts.get('nmap_path', 'nmap')
        cmd = [nmap_path]

        # Scan type
        scan_type = self.opts.get('scan_type', 'default')
        if scan_type == 'syn' and self._is_root:
            cmd.append('-sS')
        elif scan_type == 'udp' and self._is_root:
            cmd.append('-sU')
        elif scan_type == 'comprehensive' and self._is_root:
            cmd.extend(['-sS', '-sU'])
        elif scan_type == 'connect' or not self._is_root:
            cmd.append('-sT')
        else:
            # Default: SYN if root, connect if not
            cmd.append('-sS' if self._is_root else '-sT')

        # Port range
        port_range = self.opts.get('port_range', '-F')
        if port_range.startswith('-'):
            # '-F' is one argument; '--top-ports 1000' is two and must be split or nmap rejects it
            cmd.extend(port_range.split())
        else:
            cmd.extend(['-p', port_range])

        # Service detection
        if self.opts.get('service_detection', True):
            cmd.append('-sV')

        # OS detection
        if self.opts.get('os_detection', False) and self._is_root:
            cmd.append('-O')

        # NSE scripts
        scripts = safe_script_arg(self.opts.get('script_scan', ''), bool(self.opts.get('service_checks', False)))
        if scripts:
            cmd.extend(['--script', scripts])

        # Timing
        timing = self.opts.get('timing', 'T3')
        cmd.append(f'-{timing}')

        # Retries
        max_retries = self.opts.get('max_retries', 2)
        cmd.extend(['--max-retries', str(max_retries)])

        # Pace. Not for a netblock: its probes go to many hosts, and nmap slows down for each by itself.
        max_rate = int(self.opts.get('max_rate', 0) or 0)
        if max_rate and not netblock:
            seconds = float(self.toolTime(self.opts.get('host_timeout', 300)))
            cmd.extend(['--max-rate', str(rate_for(max_rate, port_range, 1 + int(max_retries), seconds))])

        # Host timeout
        host_timeout = int(self.toolTime(self.opts.get('host_timeout', 300)))
        cmd.extend(['--host-timeout', f'{host_timeout}s'])

        # XML output
        cmd.extend(['-oX', '-'])  # stdout XML

        if netblock:
            # find the live hosts first; a netblock is mostly empty addresses
            cmd.extend([f'-PS{self.DISCOVERY_PORTS}', '-PA80,443'])
            # the network and broadcast addresses are not hosts: a device that answers for every address (a gateway
            # intercepting DNS) made them look live, and the other tools then probed them and timed out
            not_hosts = self._network_and_broadcast(target)
            if not_hosts:
                cmd.extend(['--exclude', ','.join(not_hosts)])
        else:
            # No ping (we already know host is up)
            cmd.append('-Pn')

        # Target
        cmd.append(target)

        return cmd

    def _parse_nmap_xml(self, xml_output: str) -> list[dict]:
        """Parse Nmap XML output into structured findings."""
        findings = []
        if not xml_output:
            return findings
        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError as e:
            self.error(f"Failed to parse Nmap XML: {e}")
            return findings

        for host in root.findall('.//host'):
            host_status = host.find('status')
            if host_status is not None and host_status.get('state') != 'up':
                continue

            if host.get('timedout') == 'true':
                self._host_unfinished = True

            # Get host address
            addr_elem = host.find('address')
            host_addr = addr_elem.get('addr', '') if addr_elem is not None else ''
            # The address nmap actually scanned (given a name, it picks one address; the others are not scanned).
            if host_addr:
                self._note_run(host_addr)
                findings.append({'type': 'host', 'host': host_addr})

            # OS detection
            os_elem = host.find('.//osmatch')
            if os_elem is not None:
                os_name = os_elem.get('name', '')
                os_accuracy = os_elem.get('accuracy', '')
                if os_name:
                    findings.append({
                        'type': 'os',
                        'host': host_addr,
                        'os': os_name,
                        'accuracy': os_accuracy,
                    })

            # Ports
            for port in host.findall('.//port'):
                state_elem = port.find('state')
                if state_elem is None:
                    continue

                port_state = state_elem.get('state', '')
                if port_state != 'open':
                    continue

                protocol = port.get('protocol', 'tcp')
                portid = port.get('portid', '')

                service_elem = port.find('service')
                service_name = ''
                service_product = ''
                service_version = ''
                service_extra = ''

                if service_elem is not None:
                    service_name = service_elem.get('name', '')
                    service_product = service_elem.get('product', '')
                    service_version = service_elem.get('version', '')
                    service_extra = service_elem.get('extrainfo', '')

                service_banner = ' '.join(filter(None, [
                    service_product, service_version, service_extra
                ])).strip()

                if host_addr:
                    self._addr_state(host_addr)["ports"].add(f"{protocol}/{portid}")
                findings.append({
                    'type': 'port',
                    'host': host_addr,
                    'protocol': protocol,
                    'port': portid,
                    'state': port_state,
                    'service': service_name,
                    'banner': service_banner,
                })

                # Script output
                for script in port.findall('script'):
                    script_id = script.get('id', '')
                    script_output = script.get('output', '')
                    if script_output:
                        findings.append({
                            'type': 'script',
                            'host': host_addr,
                            'port': portid,
                            'protocol': protocol,
                            'script': script_id,
                            'output': script_output[:2000],
                        })

        return findings

    @staticmethod
    def _closed_xml(text: str) -> str:
        """The XML of a run that was stopped, cut off after its last finished host ("" when there is none)."""
        end = text.rfind("</host>")
        return text[:end + len("</host>")] + "</nmaprun>" if end >= 0 else ""

    def _run_nmap(self, target: str, netblock: bool = False) -> list[dict]:
        """Run Nmap against a target (an address, a name, or a whole netblock) and return findings."""
        cmd = self._build_nmap_cmd(target, netblock=netblock)
        max_duration = self.opts.get('netblock_scan_duration' if netblock else 'max_scan_duration', 600)

        try:
            self.info(f"Running Nmap scan against {target}")
            proc = capacity.run(self, subprocess.run, 
                cmd,
                capture_output=True,
                text=True,
                timeout=self.toolTime(max_duration),
            )

            if proc.returncode != 0 and not proc.stdout:
                self.noteToolRun("Nmap", target, self.exitText(proc.returncode, proc.stderr))
                return []

            self.noteToolRun("Nmap", target)
            self._host_unfinished = False
            found = self._parse_nmap_xml(proc.stdout)
            if self._host_unfinished:           # nmap itself gave up on a slow host (--host-timeout)
                self.toolStopped("Nmap", target, subprocess.TimeoutExpired(
                    cmd, self.toolTime(int(self.opts.get('host_timeout', 300)))), again=True)
            return found

        except subprocess.TimeoutExpired as e:
            # nmap writes a host when it is done with it: a range is kept in part, a single host is done again
            found = self._parse_nmap_xml(self._closed_xml(self.toolStopped("Nmap", target, e, again=True).stdout))
            if found:
                self.info(f"Keeping what nmap had finished of {target}: {len(found)} detail(s).")
            return found
        except Exception as e:
            self.noteToolRun("Nmap", target, str(e))

        return []

    def _addresses(self, name: str) -> list:
        """The IPv4 addresses ``name`` resolves to now (empty when it does not resolve). nmap runs without -6."""
        try:
            return sorted(set(self.sf.resolveHost(name) or []))
        except Exception:
            return []

    # An address is done after this many runs, or sooner once a run found at least MIN_PORTS_DONE open ports.
    MAX_RUNS_PER_ADDRESS = 2
    MIN_PORTS_DONE = 2

    def _addr_state(self, addr: str) -> dict:
        """Runs made against ``addr`` and the ports they found (kept in the scan's own results store)."""
        store = self.results if isinstance(self.results, dict) else self.__dict__.setdefault("_nmap_addr", {})
        key = f"addr:{addr}"
        if not isinstance(store.get(key), dict):
            store[key] = {"runs": 0, "ports": set(), "emitted": set()}
        return store[key]

    def _note_run(self, addr: str) -> None:
        self._addr_state(addr)["runs"] += 1

    def _address_done(self, addr: str) -> bool:
        """True when ``addr`` needs no further run.

        One run per address was not enough: the first run starts seconds into a scan, while masscan and naabu probe the
        same host, and on rc.63 it found only 1 of 4 open ports on testfire (rc.62's later runs on the IP and www found
        all 4). So an address that showed fewer than MIN_PORTS_DONE open ports gets one more run when a later event
        points at it; MAX_RUNS_PER_ADDRESS caps it (rc.61 ran 22 times on one server).
        """
        key = f"addr:{addr}"
        st = self.results.get(key) if isinstance(self.results, dict) else None
        if not isinstance(st, dict) or st["runs"] == 0:
            return False
        return st["runs"] >= self.MAX_RUNS_PER_ADDRESS or len(st["ports"]) >= self.MIN_PORTS_DONE

    def handleEvent(self, event):
        """Handle incoming events by running Nmap scans."""
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        if not self._check_nmap():
            self.errorState = True
            return

        # Dedup
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already scanned.")
            return
        self.results[eventData] = True

        # An address is port-scanned once: rc.61 scanned one server 22 times, once for each name pointing at it, for
        # the same 3 open ports. Only addresses nmap reported scanning are recorded (_parse_nmap_xml), so a run that
        # failed or timed out, or an address of a name that nmap did not pick, is still scanned when it comes up.
        # Results are reported by address, so a skipped duplicate loses nothing. Scan type, timing and scripts are
        # unchanged: fewer duplicate runs means fewer probes, which suits the slow and stealthy settings too.
        if eventName in ("INTERNET_NAME", "DOMAIN_NAME"):
            addrs = self._addresses(eventData)
            if addrs and all(self._address_done(a) for a in addrs):
                self.debug(f"Skipping {eventData}: its addresses {', '.join(addrs)} were already scanned.")
                return
        elif eventName == "IP_ADDRESS" and self._address_done(eventData):
            self.debug(f"Skipping {eventData}: already scanned through a name that resolves to it.")
            return

        netblock = eventName == 'NETBLOCK_OWNER'
        if netblock:
            if not (self.opts.get('scan_netblocks', False) or self._is_internal_range(eventData)):
                return
            from netaddr import IPNetwork
            net_size = IPNetwork(eventData).prefixlen
            if net_size < self.opts.get('max_netblock', 24):
                self.info(f"Network {eventData} is larger than /{self.opts.get('max_netblock', 24)} (the max_netblock "
                          "option): not scanned")
                return

        if self.checkForStop():
            return

        # Run scan
        findings = self._run_nmap(eventData, netblock=netblock)

        if netblock:
            # each live host: one finished run (the netblock run covered it), and an IP_ADDRESS for the other modules
            hosts = sorted({f['host'] for f in findings if f.get('type') == 'host' and f.get('host')})
            self.info(f"Nmap found {len(hosts)} live host(s) in {eventData}")
            for host in hosts:
                self._addr_state(host)["runs"] = self.MAX_RUNS_PER_ADDRESS
                self.notifyListeners(SpiderFootEvent("IP_ADDRESS", host, self.__name__, event))

        # Emit raw data
        if findings:
            raw_event = SpiderFootEvent(
                "RAW_RIR_DATA",
                json.dumps(findings, indent=2),
                self.__name__, event
            )
            self.notifyListeners(raw_event)

        for finding in findings:
            if self.checkForStop():
                return

            ftype = finding.get('type', '')

            if ftype == 'port':
                protocol = finding.get('protocol', 'tcp')
                port = finding.get('port', '')
                service = finding.get('service', '')
                banner = finding.get('banner', '')
                host = finding.get('host', eventData)

                port_info = f"{host}:{port}/{protocol}"
                if service:
                    port_info += f" ({service})"

                if host and port:
                    emitted = self._addr_state(host)["emitted"]
                    if f"{protocol}/{port}" in emitted:
                        continue  # already reported by an earlier run on this address
                    emitted.add(f"{protocol}/{port}")

                if protocol == 'tcp':
                    evt = SpiderFootEvent(
                        "TCP_PORT_OPEN", port_info, self.__name__, event
                    )
                    self.notifyListeners(evt)

                    if banner:
                        banner_info = f"{host}:{port} - {banner}"
                        evt = SpiderFootEvent(
                            "TCP_PORT_OPEN_BANNER", banner_info, self.__name__, event
                        )
                        self.notifyListeners(evt)

                        # Web server detection
                        if service in ('http', 'https', 'http-proxy', 'http-alt'):
                            evt = SpiderFootEvent(
                                "WEBSERVER_BANNER", banner, self.__name__, event
                            )
                            self.notifyListeners(evt)

                elif protocol == 'udp':
                    evt = SpiderFootEvent(
                        "UDP_PORT_OPEN", port_info, self.__name__, event
                    )
                    self.notifyListeners(evt)

            elif ftype == 'os':
                os_name = finding.get('os', '')
                accuracy = finding.get('accuracy', '')
                host = finding.get('host', eventData)
                os_info = f"{os_name} ({accuracy}% confidence) [{host}]"
                evt = SpiderFootEvent(
                    "OPERATING_SYSTEM", os_info, self.__name__, event
                )
                self.notifyListeners(evt)
