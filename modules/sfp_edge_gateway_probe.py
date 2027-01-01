"""SpiderFoot module: ACTIVE check of open web ports for edge gateway login pages, then targeted Nuclei.

For a target you are authorised to test. Each open port on the list (by default the ports these gateways' web portals
use: HTTPS on 443, 4433, 4443, 4444, 8443, 9443, 10443, 11443 and plain HTTP on 80, 8000
and 8080) gets one request for each login page, until one matches (a page several devices share, such as the root,
is fetched once):

    FortiGate SSL VPN   /remote/login
    Cisco ASA / FTD     /+CSCOE+/logon.html
    Cisco IOS XE        /webui/
    MikroTik RouterOS   /webfig/
    Ivanti Connect Secure  /dana-na/auth/url_default/welcome.cgi
    Ivanti EPMM         /mifs/user/login.jsp
    Palo Alto GlobalProtect  /global-protect/login.esp
    Citrix NetScaler    /logon/LogonPoint/tmindex.html
    SonicWall SMA       /cgi-bin/welcome
    Barracuda           /cgi-mod/index.cgi, /default/showLogon.do (SSL VPN)
    Check Point         /sslvpn/Login/Login, /login.html (SSL Network Extender)
    Sophos Firewall     /webconsole/webpages/login.jsp, /userportal/webpages/myaccount/login.jsp
    WatchGuard Firebox  /sslvpn_logon.shtml
    F5 BIG-IP           /tmui/login.jsp, /my.policy (APM)
    Juniper J-Web, Zyxel firewalls, Array Networks AG   /
    Ubiquiti UniFi / EdgeOS / airOS   /

A page that matches is reported as a web technology ("Fortinet FortiGate SSL VPN"), which Edge Gateway Exposure turns
into the device and its list of exploited flaws. Then, when "Run Nuclei" is on and nuclei is installed, nuclei runs on
that port with only the templates tagged for that vendor (fortinet, cisco, mikrotik, ivanti, paloalto, citrix,
sonicwall, barracuda, checkpoint, sophos, watchguard, f5, juniper, zyxel, array-networks, ubiquiti). Templates tagged
dos, fuzz, intrusive or default-login are never run: this module detects, it does not try passwords or attack.

The module never logs in, and it contacts only the host and port named in the event (the scope guard holds active
modules to the target).

Event flow:
  IN:  TCP_PORT_OPEN
  OUT: WEBSERVER_TECHNOLOGY, VULNERABILITY_CVE_CRITICAL, VULNERABILITY_CVE_HIGH, VULNERABILITY_CVE_MEDIUM,
       VULNERABILITY_CVE_LOW, VULNERABILITY_GENERAL, RAW_RIR_DATA
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

_I = re.IGNORECASE

# family: (login path or paths, what the page or its headers show, technology reported, nuclei tags)
PAGES = {
    "fortigate": ("/remote/login?lang=en",
                  re.compile(r"ftnt-fortinet|fgt_lang|/remote/logincheck|SVPN(?:TMP)?COOKIE|/sslvpn/|forticlient", _I),
                  "Fortinet FortiGate SSL VPN", "fortinet,fortios"),
    "cisco_asa": ("/+CSCOE+/logon.html",       # not the requested path itself: a 404 page may echo it
                  re.compile(r"/\+CSCO[LTU]\+/|webvpn", _I),
                  "Cisco ASA WebVPN", "cisco,asa"),
    "cisco_iosxe": ("/webui/",                 # other devices have a /webui/ too: Cisco must be named as well
                    re.compile(r"\bios[ -]?xe\b|\bcisco\b[\s\S]{0,3000}?/webui/|/webui/[\s\S]{0,3000}?\bcisco\b", _I),
                    "Cisco IOS XE Web UI", "cisco,iosxe"),
    "mikrotik": ("/webfig/",
                 re.compile(r"\bRouterOS\b|\bmikrotik\b", _I),
                 "MikroTik RouterOS WebFig", "mikrotik,routeros"),
    # The markers never include the requested path: a 404 page may echo it
    "ivanti_connect_secure": ("/dana-na/auth/url_default/welcome.cgi",
                              re.compile(r"DSSignInURL|frmLogin|Ivanti Connect Secure|Pulse (?:Connect )?Secure|"
                                         r"/dana-na/(?:css|imgs)/", _I),
                              "Ivanti Connect Secure SSL VPN", "ivanti,pulsesecure"),
    "ivanti_epmm": ("/mifs/user/login.jsp",
                    re.compile(r"MobileIron|\bIvanti\b|/mifs/(?:css|js|images|scripts)/", _I),
                    "Ivanti EPMM (MobileIron Core)", "ivanti,mobileiron,epmm"),
    "paloalto": ("/global-protect/login.esp",
                 re.compile(r"GlobalProtect|/global-protect/portal/(?:css|js|images)/", _I),
                 "Palo Alto GlobalProtect portal", "paloalto,panos,globalprotect"),
    "citrix_netscaler": ("/logon/LogonPoint/tmindex.html",
                         re.compile(r"NetScaler|Citrix Gateway|\bNSC_[A-Za-z0-9_]+=|/vpn/resources/|ctxs\.", _I),
                         "Citrix NetScaler Gateway", "citrix,netscaler"),
    "sonicwall": ("/cgi-bin/welcome",
                  re.compile(r"SonicWall|sonicui|\bsma ?100\b", _I),
                  "SonicWall SMA / SSL VPN", "sonicwall"),
    "barracuda": (("/cgi-mod/index.cgi", "/default/showLogon.do"),
                  re.compile(r"<title>[^<]{0,60}\bBarracuda\b|\bbarracuda_info\b|Barracuda Networks, Inc|"
                             r"Barracuda SSL VPN|\bbarra_counter_session\b", _I),
                  "Barracuda appliance login", "barracuda"),
    "checkpoint": (("/sslvpn/Login/Login", "/login.html"),
                   re.compile(r"Check Point Software Technologies|SSL Network Extender|Check Point Mobile", _I),
                   "Check Point Mobile Access / SSL VPN portal", "checkpoint"),
    "sophos": (("/webconsole/webpages/login.jsp", "/userportal/webpages/myaccount/login.jsp"),
               re.compile(r"<title>Sophos</title>|uiLangToHTMLLangAttributeValueMapping|<title>Cyberoam</title>", _I),
               "Sophos Firewall web console / user portal", "sophos,cyberoam"),
    "watchguard": ("/sslvpn_logon.shtml",
                   re.compile(r"WatchGuard|Fireware", _I),
                   "WatchGuard Firebox user authentication", "watchguard,firebox"),
    "f5_bigip": (("/tmui/login.jsp", "/my.policy"),
                 # not the BIGipServer cookie: the load balancer sets it on every site behind it, not only on a login page
                 re.compile(r"\bBIG-IP\b|F5 Networks|\bF5, Inc\b|\bLastMRH_Session\b|\bMRHSession\b", _I),
                 "F5 BIG-IP Configuration Utility / APM", "f5,bigip"),
    # These answer at the root: known by the page title or a login-page asset, never by a mention of the brand
    "juniper": ("/",
                re.compile(r"<title>(?:Log In - )?Juniper Web Device Manager</title>|\bmodelphpStr\b", _I),
                "Juniper J-Web", "juniper,junos"),
    "zyxel": ("/",
              re.compile(r"/lib/mode_ana|<title>[^<]{0,40}\b(?:ZyWALL|USG ?FLEX|Zyxel)\b|\bweblogin\.cgi\b", _I),
              "Zyxel firewall login", "zyxel"),
    "array_networks": ("/",
                       re.compile(r"Array Networks Pilot Login|\bArrayOS\b|/prx/000/http/", _I),
                       "Array Networks AG SSL VPN", "array-networks"),
    # UniFi OS, the UniFi Network application, EdgeOS and airOS all serve their login page at the root: known by the
    # page title or the cookie, never by a mention of the brand (a reseller's home page names it too)
    "ubiquiti": ("/",
                 re.compile(r"<title>[^<]{0,40}\b(?:UniFi(?: OS| Network)?|EdgeOS|airOS)\b|"
                            r"\bAIROS_[A-Z0-9_]*SESSIONID\b|\bunifises\b|UbiquitiRouterUI", _I),
                 "Ubiquiti UniFi / EdgeOS / airOS login", "ubiquiti,unifi,edgeos,airos"),
}

# Never run, whatever the settings say: these flood, fuzz, attack or guess passwords
ALWAYS_EXCLUDED = ("dos", "fuzz", "intrusive", "default-login", "bruteforce")

SEVERITY_EVENTS = {"critical": "VULNERABILITY_CVE_CRITICAL", "high": "VULNERABILITY_CVE_HIGH",
                   "medium": "VULNERABILITY_CVE_MEDIUM", "low": "VULNERABILITY_CVE_LOW"}


def parse_port_event(data: str) -> tuple[str, int] | None:
    """(host, port) from a TCP_PORT_OPEN value such as "vpn.example.com:10443" or "[2001:db8::1]:443"."""
    data = (data or "").strip()
    if data.startswith("["):
        host, _, rest = data[1:].partition("]")
        port = rest.lstrip(":")
    else:
        host, _, port = data.rpartition(":")
    if not host or not port.isdigit():
        return None
    return host.lower(), int(port)


def page_matches(family: str, res: dict | None) -> bool:
    """True when the answer to the login-page request (after redirects) is that device's login page."""
    if not res or str(res.get("code") or "") != "200":
        return False
    marker = PAGES[family][1]
    text = str(res.get("content") or "")[:200000]
    headers = " ".join(f"{k}: {v}" for k, v in (res.get("headers") or {}).items())
    return bool(marker.search(text) or marker.search(headers))


def excluded_tags(configured: str) -> str:
    tags = [t.strip() for t in (configured or "").split(",") if t.strip()]
    return ",".join(dict.fromkeys(tags + list(ALWAYS_EXCLUDED)))


SAME_HOST_MARK = ".redirects-same-host"


class sfp_edge_gateway_probe(SpiderFootAsyncPlugin):
    """ACTIVE: look for edge gateway login pages on open ports and run that vendor's nuclei templates."""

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
        tool='Nuclei',
    )

    meta = {
        'name': "Edge Gateway Probe",
        'summary': "ACTIVE, for authorised targets: look for FortiGate, Cisco ASA, Cisco IOS XE, MikroTik, Ivanti, "
                   "Palo Alto GlobalProtect, Citrix NetScaler, SonicWall, Barracuda, Check Point, Sophos, WatchGuard, "
                   "F5 BIG-IP, Juniper J-Web, Zyxel, Array Networks and Ubiquiti login pages on open ports, "
                   "then run only that vendor's nuclei templates (no attack, fuzzing or password templates).",
        'toolDetails': {
            'name': "Nuclei",
            'description': "Template-based vulnerability scanner; this module runs only the vendor's templates.",
            'website': 'https://nuclei.projectdiscovery.io/',
            'repository': 'https://github.com/projectdiscovery/nuclei',
        },
    }

    opts = {
        'ports': "443,4433,4443,4444,8443,9443,10443,11443",
        'http_ports': "80,8000,8080",
        'run_nuclei': True,
        'nuclei_path': 'nuclei',
        'templates_dir': '',
        'severity_filter': 'low,medium,high,critical',
        'template_exclude_tags': 'dos,fuzz,intrusive',
        'rate_limit': 20,
        'timeout': 10,
        'run_timeout': 300,
        'max_targets': 25,
    }

    optdescs = {
        'ports': "Open ports to check for a gateway login page over HTTPS (comma-separated). Ports on neither list "
                 "are ignored.",
        'http_ports': "Open ports to check over plain HTTP (MikroTik WebFig often answers on port 80, Barracuda "
                      "appliances on 8000).",
        'run_nuclei': "Run nuclei, with only that vendor's templates, on each gateway found. Off = only the login-page "
                      "check.",
        'nuclei_path': "The nuclei program.",
        'templates_dir': "Nuclei templates directory (empty = the pinned copy in /tools/nuclei-templates when present).",
        'severity_filter': "Severity levels of the templates to run (info,low,medium,high,critical).",
        'template_exclude_tags': "Templates with these tags are not run. dos, fuzz, intrusive, default-login and "
                                 "bruteforce are always excluded, whatever this says.",
        'rate_limit': "Most nuclei requests a second to one gateway.",
        'timeout': "Seconds nuclei waits for each answer.",
        'run_timeout': "Longest one nuclei run may take, in seconds.",
        'max_targets': "Most gateways nuclei is run on in one scan (0 = no limit).",
    }

    PINNED_TEMPLATES = "/tools/nuclei-templates"

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._lock = threading.Lock()
        self._nuclei_ok = None
        self._runs = 0

    def watchedEvents(self) -> list:
        return ["TCP_PORT_OPEN"]

    def producedEvents(self) -> list:
        return ["WEBSERVER_TECHNOLOGY", "RAW_RIR_DATA", "VULNERABILITY_GENERAL"] + list(SEVERITY_EVENTS.values())

    def _ports(self, option: str = "ports") -> set:
        return {int(p) for p in str(self.opts.get(option, "")).replace(" ", "").split(",") if p.isdigit()}

    def scheme(self, port: int) -> str | None:
        """https or http for a port on one of the lists; None for any other port."""
        if port in self._ports("ports"):
            return "https"
        return "http" if port in self._ports("http_ports") else None

    @staticmethod
    def base_url(scheme: str, host: str, port: int) -> str:
        return f"{scheme}://[{host}]:{port}" if ":" in host else f"{scheme}://{host}:{port}"

    # -- the login pages ------------------------------------------------------------------------------------------

    def detect(self, base: str) -> list[str]:
        """The gateway family whose login page this origin serves (one at most)."""
        found, answers = [], {}
        for family, (paths, _marker, _tech, _tags) in PAGES.items():
            for path in (paths,) if isinstance(paths, str) else paths:
                if self.checkForStop():
                    return found
                if path not in answers:        # several devices answer at "/": ask once
                    answers[path] = self.fetch_url(base + path, timeout=int(self.opts.get("_fetchtimeout", 15) or 15),
                                                   verify=False, useragent=self.opts.get("_useragent", "SpiderFoot"))
                if page_matches(family, answers[path]):
                    found.append(family)
                    return found               # one device per port
        return found

    # -- nuclei ---------------------------------------------------------------------------------------------------

    def _nuclei_available(self) -> bool:
        with self._lock:
            if self._nuclei_ok is None:
                try:
                    proc = subprocess.run([self.opts.get("nuclei_path", "nuclei"), "-version"], capture_output=True,
                                          text=True, timeout=60)
                    self._nuclei_ok = proc.returncode == 0
                except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                    self._nuclei_ok = False
                if not self._nuclei_ok:
                    self.error("Edge Gateway Probe: nuclei is not installed (it is in the active scanner image); "
                               "gateways are reported from the login-page check only.")
            return self._nuclei_ok

    def nuclei_cmd(self, url: str, tags: str) -> list[str]:
        cmd = [self.opts.get("nuclei_path", "nuclei"), "-u", url, "-tags", tags,
               "-etags", excluded_tags(self.opts.get("template_exclude_tags", "")),
               "-jsonl", "-silent", "-nc", "-duc", "-ni",
               "-rl", str(self.opts.get("rate_limit", 20)), "-timeout", str(self.opts.get("timeout", 10))]
        severity = str(self.opts.get("severity_filter") or "").strip()
        if severity:
            cmd += ["-severity", severity]
        templates = str(self.opts.get("templates_dir") or "").strip() or (
            self.PINNED_TEMPLATES if os.path.isdir(self.PINNED_TEMPLATES) else "")
        if templates:
            cmd += ["-ud", templates]
        # only templates the image rewrote to follow on the same host may follow redirects under the scope guard
        if self.scope_enforced() and not (templates and os.path.isfile(os.path.join(templates, SAME_HOST_MARK))):
            cmd.append("-dr")
        return cmd

    def run_nuclei(self, url: str, tags: str) -> list[dict]:
        limit = float(self.opts.get("run_timeout", 300) or 300)
        try:
            proc = subprocess.run(self.nuclei_cmd(url, tags), capture_output=True, text=True, timeout=limit)
            out = proc.stdout
            if self.toolFailed("nuclei", proc, url, found=out):
                return []
        except subprocess.TimeoutExpired as e:
            out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            self.toolStopped("nuclei", url, e)
        except OSError as e:
            self.noteToolRun("nuclei", url, str(e))
            return []
        findings = []
        for line in (out or "").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                findings.append(row)
        return findings

    @staticmethod
    def describe(finding: dict) -> str:
        info = finding.get("info") or {}
        cls = info.get("classification") or {}
        lines = [f"[Nuclei, Edge Gateway Probe] {info.get('name') or finding.get('template-id')}",
                 f"  Severity: {str(info.get('severity', 'unknown')).upper()}",
                 f"  Template: {finding.get('template-id', '')}",
                 f"  Matched:  {finding.get('matched-at') or finding.get('host', '')}"]
        if cls.get("cve-id"):
            lines.append(f"  CVEs:     {', '.join(cls['cve-id'])}")
        if cls.get("cvss-score"):
            lines.append(f"  CVSS:     {cls['cvss-score']}")
        if info.get("description"):
            lines.append(f"  Details:  {' '.join(str(info['description']).split())[:400]}")
        return "\n".join(lines)

    # -- events ---------------------------------------------------------------------------------------------------

    def handleEvent(self, event: SpiderFootEvent) -> None:
        if self.errorState:
            return
        target = parse_port_event(event.data)
        scheme = self.scheme(target[1]) if target else None
        if not scheme:
            return
        host, port = target
        key = f"{host}:{port}"
        with self._lock:
            if key in self.results:
                return
            self.results[key] = True

        name = getattr(self, '__name__', self.__class__.__name__)
        url = self.base_url(scheme, host, port)
        for family in self.detect(url):
            _path, _marker, tech, tags = PAGES[family]
            self.notifyListeners(SpiderFootEvent("WEBSERVER_TECHNOLOGY", f"{tech} ({url})", name, event))

            if not self.opts.get("run_nuclei", True) or not self._nuclei_available():
                continue
            with self._lock:
                limit = int(self.opts.get("max_targets", 25) or 0)
                if limit and self._runs >= limit:
                    self.leftOut("device(s) not checked with nuclei", url, limit, "max_targets")
                    continue
                self._runs += 1
            self.info(f"Edge Gateway Probe: running nuclei ({tags}) on {url}")
            for finding in self.run_nuclei(url, tags):
                severity = str((finding.get("info") or {}).get("severity", "info")).lower()
                etype = SEVERITY_EVENTS.get(severity)
                if not etype:
                    continue                    # info: detection templates, already reported above
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(finding), name, event))
                self.notifyListeners(SpiderFootEvent(etype, self.describe(finding), name, event))

# End of sfp_edge_gateway_probe class
