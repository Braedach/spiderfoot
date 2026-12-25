"""SpiderFoot module: find edge gateways in what a scan already holds, and name the flaws attackers use.

FortiGate firewalls (FortiOS, FortiProxy), Cisco ASA and Firepower Threat Defense, Cisco IOS XE, MikroTik RouterOS,
Ivanti Connect Secure and EPMM, Palo Alto PAN-OS / GlobalProtect, Citrix NetScaler, SonicWall SMA / SonicOS, Barracuda
(Email Security Gateway, CloudGen Firewall, WAF), Check Point Quantum gateways, Juniper SRX / Junos (J-Web), Sophos
Firewall and SG UTM, WatchGuard Firebox, F5 BIG-IP, Zyxel firewalls, Array Networks AG and Ubiquiti (UniFi OS
gateways, EdgeRouter, airOS) are among the most exploited devices on the internet. This module contacts none
of them. It reads the products, banners, headers, certificates, links and ports that other modules found (Censys,
Shodan, nmap, httpx, the spider, the certificate modules and the Edge Gateway Probe) and recognises these devices by the
names, login paths, cookies, default certificates and management ports they show. For each device it reports the
device type and one finding that lists the flaws CISA's Known Exploited Vulnerabilities (KEV) catalogue records for
that product, newest first.

The version is usually hidden from outside. When one is seen, it is reported as software in the names NVD uses
("Fortinet FortiOS 7.2.4", "Palo Alto Networks pan-os 10.2.4-h4", "Ubiquiti unifi_os 5.1.11") so that CVEs by Software
Version can match it. When none is seen, the finding says so: the owner then checks the device's version against each
listed flaw.

Event flow:
  IN:  SOFTWARE_USED, OPERATING_SYSTEM, TCP_PORT_OPEN_BANNER, WEBSERVER_BANNER, WEBSERVER_TECHNOLOGY,
       WEBSERVER_HTTPHEADERS, SSL_CERTIFICATE_ISSUER, SSL_CERTIFICATE_ISSUED, LINKED_URL_INTERNAL, TCP_PORT_OPEN,
       UDP_PORT_OPEN
  OUT: DEVICE_TYPE, VULNERABILITY_GENERAL, SOFTWARE_USED, RAW_RIR_DATA
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# CISA's own copy of the same catalogue on GitHub, used when cisa.gov does not answer
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

# Event types whose text names a product (a banner, a technology, a Censys or Shodan product string)
TEXT_EVENTS = ("SOFTWARE_USED", "OPERATING_SYSTEM", "TCP_PORT_OPEN_BANNER", "WEBSERVER_BANNER", "WEBSERVER_TECHNOLOGY")
CERT_EVENTS = ("SSL_CERTIFICATE_ISSUER", "SSL_CERTIFICATE_ISSUED")

_I = re.IGNORECASE

# One entry per device family.
#   names:   product names in banners and technology strings (TEXT_EVENTS)
#   paths:   login paths, matched in the path of a URL or a Location header, never in a host name (a scan of the
#            vendor's own site has pages about these products)
#   headers: cookies and header values only the device sends
#   certs:   the device's default self-signed certificate
#   version: the version in a banner or product string
#   kev:     (vendor, product pattern, pattern for KEV entries filed under "Multiple Products")
FAMILIES = {
    "fortigate": {
        "label": "Fortinet FortiGate (FortiOS)",
        "software": "Fortinet FortiOS",
        "names": re.compile(r"\bforti(?:gate|os|proxy)\b", _I),
        "paths": re.compile(r"/remote/(?:login|logincheck|fgt_lang|saml/)|/sslvpn/portal\.html", _I),
        "headers": re.compile(r"\bSVPN(?:TMP)?COOKIE\b|\bxxxxxxxx-xxxxx\b", _I),
        "certs": re.compile(r"\bforti(?:gate|net|proxy)\b", _I),
        "version": re.compile(r"\bforti(?:os|gate|proxy)[\s_/-]*v?(\d+\.\d+\.\d+)", _I),
        "kev": (("fortinet",), re.compile(r"\bforti(?:os|proxy)\b", _I), re.compile(r"\bforti(?:os|proxy)\b", _I)),
    },
    "cisco_asa": {
        "label": "Cisco ASA / Firepower Threat Defense",
        "software": "Cisco ASA",
        "names": re.compile(r"adaptive[ _]security[ _]appliance|\bcisco[ _]asa\b|\basa[ _-]?55\d\d\b|"
                            r"firepower[ _]threat[ _]defen[cs]e|secure[ _]firewall[ _](?:asa|threat[ _]defense)|"
                            r"\bcisco[ _]ftd\b", _I),
        "paths": re.compile(r"/\+CSCO[ELTU]\+/|/\+webvpn\+/", _I),
        "headers": re.compile(r"\bwebvpn(?:context|login|lang|_as)?\b|/\+CSCO[ELTU]\+/", _I),
        "certs": re.compile(r"ASA Temporary Self Signed Certificate", _I),
        "version": re.compile(r"(?:adaptive[ _]security[ _]appliance(?:[ _]software)?|\bcisco[ _]asa)"
                              r"(?:[\s_]+(?:software|version))*[\s_]+v?(\d+\.\d+(?:\(\d+\)\d*|\.\d+){0,3})", _I),
        "kev": (("cisco",), re.compile(r"adaptive security appliance|\basa\b|threat defense|\bftd\b", _I),
                re.compile(r"adaptive security appliance|\basa\b|firepower threat defense", _I)),
    },
    "cisco_iosxe": {
        "label": "Cisco IOS XE",
        "software": "Cisco ios_xe",
        "names": re.compile(r"\bios[ _-]?xe\b", _I),
        "paths": re.compile(r"/webui/logoutconfirm\.html", _I),
        "headers": None,
        "certs": None,
        "version": re.compile(r"\bios[ _-]?xe\b(?:[^\n]{0,120}?\bversion|(?:[\s_]+software)?,?)[\s_:]+v?(\d+\.\d+\.\d+[a-z]?)",
                              _I),
        "kev": (("cisco",), re.compile(r"\bxe\b", _I), re.compile(r"\bios xe\b", _I)),
    },
    "mikrotik": {
        "label": "MikroTik RouterOS",
        "software": "MikroTik RouterOS",
        "names": re.compile(r"\bmikrotik\b|\brouteros\b|\bROSSSH\b", _I),
        "paths": re.compile(r"/webfig/", _I),
        "headers": None,
        "certs": None,
        # "MikroTik RouterOS 7.12.1", "MikroTik FTP server (MikroTik 6.48.6) ready", "RouterOS v6.49"
        "version": re.compile(r"\b(?:router ?os|mikrotik)[\s_/-]*v?(\d+\.\d+(?:\.\d+)?)", _I),
        "kev": (("mikrotik",), re.compile(r"\brouter ?os\b", _I), re.compile(r"\brouter ?os\b", _I)),
    },
    "ivanti_connect_secure": {
        "label": "Ivanti Connect Secure / Pulse Secure (SSL VPN)",
        "software": "Ivanti connect_secure",
        "names": re.compile(r"\bivanti[ _](?:connect|policy)[ _]secure\b|\bpulse[ _]?(?:connect[ _]|policy[ _])?secure\b", _I),
        "paths": re.compile(r"/dana-na/|/dana-ws/|/dana-cached/", _I),
        "headers": re.compile(r"\bDSSignInURL\b|\bDSLastAccess\b|/dana-na/", _I),
        "certs": None,
        "version": re.compile(r"(?:connect|policy)[ _]secure[\s_/-]*v?(\d+\.\d+(?:r\d+(?:\.\d+)*)?)", _I),
        "kev": (("ivanti", "pulse secure"), re.compile(r"\b(?:connect|policy) secure\b", _I),
                re.compile(r"\bconnect secure\b", _I)),
    },
    "ivanti_epmm": {
        "label": "Ivanti Endpoint Manager Mobile (EPMM / MobileIron Core)",
        "software": "Ivanti endpoint_manager_mobile",
        "names": re.compile(r"\bendpoint[ _]manager[ _]mobile\b|\bivanti[ _]epmm\b|\bmobileiron\b", _I),
        "paths": re.compile(r"/mifs/|/mics/", _I),
        "headers": re.compile(r"/mifs/", _I),
        "certs": None,
        "version": re.compile(r"(?:endpoint[ _]manager[ _]mobile|epmm|mobileiron(?:[ _]core)?)[\s_/-]*v?(\d+\.\d+\.\d+(?:\.\d+)?)",
                              _I),
        "kev": (("ivanti",), re.compile(r"endpoint manager mobile|mobileiron", _I), re.compile(r"\bepmm\b|mobileiron", _I)),
    },
    "paloalto": {
        "label": "Palo Alto Networks PAN-OS / GlobalProtect",
        "software": "Palo Alto Networks pan-os",
        "names": re.compile(r"\bglobal[ _]?protect\b|\bpan[ _-]os\b", _I),
        "paths": re.compile(r"/global-protect/|/ssl-vpn/(?:prelogin|login|hipreport|getconfig)\.esp", _I),
        "headers": re.compile(r"/global-protect/|/ssl-vpn/", _I),
        "certs": None,
        "version": re.compile(r"\bpan[ _-]?os[\s_/-]*v?(\d+\.\d+\.\d+(?:-h\d+)?)", _I),
        "kev": (("palo alto networks",), re.compile(r"\bpan-os\b", _I), re.compile(r"\bpan-os\b|globalprotect", _I)),
    },
    "citrix_netscaler": {
        "label": "Citrix NetScaler ADC / Gateway",
        "software": "Citrix netscaler",
        "names": re.compile(r"\bnetscaler\b|\bcitrix[ _](?:adc|gateway|application[ _]delivery[ _]controller)\b", _I),
        "paths": re.compile(r"/vpn/index\.html|/logon/LogonPoint/|/nf/auth/|/cgi/(?:login|setclient)\b", _I),
        "headers": re.compile(r"\bNSC_[A-Za-z0-9_]+=|\bcitrix_ns_id\b|/logon/LogonPoint/|/vpn/index\.html", _I),
        "certs": None,
        "version": re.compile(r"\bnetscaler(?:[ _](?:adc|gateway))?[\s_/-]*v?(\d+\.\d+[-.]\d+\.\d+)", _I),
        "kev": (("citrix",), re.compile(r"application delivery controller|netscaler adc|netscaler gateway|^netscaler$|"
                                        r"sd-wan and netscaler", _I),
                re.compile(r"\bnetscaler (?:adc|gateway)\b|citrix adc", _I)),
    },
    "sonicwall": {
        "label": "SonicWall SMA / SonicOS SSL VPN",
        "software": "SonicWall",
        "names": re.compile(r"\bsonicwall\b|\bsonicos\b", _I),
        "paths": re.compile(r"/cgi-bin/(?:welcome|userLogin|sslvpnclient)\b|/__api__/v1/logon|/sonicui/", _I),
        "headers": re.compile(r"\bsonicwall\b|/cgi-bin/welcome\b", _I),
        "certs": re.compile(r"\bsonicwall\b", _I),
        "version": re.compile(r"\b(?:sonicos|sma[ _]?\d{3,4}(?:[ _]firmware)?)[\s_/-]*v?(\d+\.\d+\.\d+(?:[.-]\d+[a-z]*)*)", _I),
        "kev": (("sonicwall",), re.compile(r"\bsma ?1?00|\bsma1000|\bsonicos\b|sslvpn|secure remote access", _I),
                re.compile(r"\bsma\b|sonicos", _I)),
    },
    "ubiquiti": {
        "label": "Ubiquiti (UniFi OS gateway, EdgeRouter, airOS)",
        # one family, several products: NVD files each separately, so "versions" names the product with the version
        "software": None,
        "names": re.compile(r"\bunifi[ _](?:os|network|dream|cloud[ _]gateway|express)\b|\bdream[ _]machine\b|"
                            r"\bUDM[ -]?(?:Pro|SE|Max)?\b|\bedge(?:os|router|max)\b|\bairos\b|\bairmax\b|"
                            r"\bubiquiti\b|\bubnt\b", _I),
        "paths": re.compile(r"/manage/account/login|/login\.cgi\?uri=", _I),
        "headers": re.compile(r"\bunifises\b|\bAIROS_[A-Z0-9_]*SESSIONID\b|\bubnt\b", _I),
        "certs": re.compile(r"\bubiquiti\b|\bunifi\b|UbiquitiRouterUI", _I),
        "version": None,
        "versions": (
            (re.compile(r"\bunifi[ _]os[\s_/-]*v?(\d+\.\d+\.\d+)", _I), "Ubiquiti unifi_os"),
            (re.compile(r"\bedge(?:os|router)[\s_/-]*v?(\d+\.\d+\.\d+(?:[.-]hotfix[.-]?\d+)?)", _I), "Ubiquiti edgeos"),
            (re.compile(r"\bairos[\s_/-]*v?(\d+\.\d+\.\d+)", _I), "Ubiquiti airos"),
            (re.compile(r"\bunifi[ _]network(?:[ _]application)?[\s_/-]*v?(\d+\.\d+\.\d+)", _I),
             "Ubiquiti unifi_network_application"),
        ),
        "kev": (("ubiquiti",), re.compile(r"\bunifi os\b|\bairos\b|\bedge", _I), re.compile(r"\bunifi os\b|\bairos\b", _I)),
    },
    "barracuda": {
        "label": "Barracuda (Email Security Gateway, CloudGen Firewall, WAF, SSL VPN)",
        "software": None,
        "names": re.compile(r"\bbarracuda\b|\bcudalaunch\b", _I),
        # /cgi-mod/ is the web interface of the Email Security Gateway, WAF, Load Balancer and Message Archiver
        "paths": re.compile(r"/cgi-mod/|/default/showLogon\.do", _I),
        # the WAF's own cookies (on every site it protects) and the appliances' Server header
        "headers": re.compile(r"\bbarra_counter_session\b|\bBNI__BARRACUDA_LB_COOKIE\b|\bBNI_persistence\b|\bbarracuda\b",
                              _I),
        "certs": re.compile(r"\bbarracuda\b", _I),
        "version": None,
        "versions": (
            (re.compile(r"\bemail[ _]security[ _]gateway(?:[ _]\d{3})?(?:[ _]firmware)?[\s_/-]*v?(\d+\.\d+\.\d+\.\d+)",
                        _I), "Barracuda email_security_gateway"),
            (re.compile(r"\bweb[ _]application[ _]firewall[\s_/-]*v?(\d+\.\d+(?:\.\d+)*)", _I),
             "Barracuda web_application_firewall"),
        ),
        "kev": (("barracuda networks", "barracuda"),
                re.compile(r"email security|\besg\b|firewall|\bwaf\b|load balancer|ssl vpn|web security", _I),
                re.compile(r"email security gateway|web application firewall|cloudgen|load balancer", _I)),
    },
    "checkpoint": {
        "label": "Check Point Quantum Security Gateway (Gaia)",
        "software": None,
        "names": re.compile(r"\bcheck ?point[ _](?:quantum|security[ _]gateway|firewall|gaia|vpn|mobile|svn|spark|"
                            r"remote[ _]access)|\bgaia[ _]os\b|\bquantum[ _](?:security[ _]gateway|spark)\b|"
                            r"\bssl[ _]network[ _]extender\b|\bfirewall-1\b", _I),
        # the Mobile Access / SSL VPN portal, and the file CVE-2024-24919 reads files through
        "paths": re.compile(r"/sslvpn/Login/|/clients/MyCRL\b|/sslvpn/Portal/", _I),
        "headers": None,
        "certs": None,
        "version": None,
        # Check Point versions start with R (R81.20), as NVD writes them (r81.20)
        "versions": ((re.compile(r"\b(?:gaia(?:[ _]os)?|check ?point(?:[ _][a-z]+){0,3})[\s_/-]*(R\d+(?:\.\d+)*)\b", _I),
                      "Check Point gaia_os"),),
        "kev": (("check point",), re.compile(r"security gateway|quantum|gaia|spark|mobile access|remote access", _I),
                re.compile(r"security gateway|spark firewall|\bgaia\b", _I)),
    },
    "juniper": {
        "label": "Juniper SRX / Junos OS (J-Web)",
        "software": None,
        "names": re.compile(r"\bjunos\b|\bjuniper\b|\bj-web\b|\bsrx ?\d{3,4}\b|\bscreenos\b|\bnetscreen\b", _I),
        "paths": re.compile(r"/jsdm/|/dynamic-vpn/|/webauth_operation\.php", _I),
        "headers": None,
        "certs": None,
        "version": None,
        "versions": (
            # "Junos OS 22.4R1-S2": NVD writes 22.4 with the update r1-s2, which compares the same
            (re.compile(r"\bjunos(?:[ _]os)?[\s_/:-]*v?(\d+\.\d+[RX]\d+(?:[.-][A-Z]?\d+)*)", _I), "Juniper junos"),
            (re.compile(r"\bscreenos[\s_/-]*v?(\d+\.\d+\.\d+(?:r\d+)?)", _I), "Juniper screenos"),
        ),
        "kev": (("juniper",), re.compile(r"\bjunos\b|screenos", _I), re.compile(r"\bjunos\b|\bsrx\b", _I)),
    },
    "sophos": {
        "label": "Sophos Firewall (XG / SFOS) / SG UTM",
        "software": None,
        "names": re.compile(r"\bsophos[ _](?:xgs?|firewall|utm|sg|sfos|ssl[ _]?vpn|user[ _]?portal|webadmin)\b|"
                            r"\bsfos\b|\bcyberoam\b|\bastaro\b", _I),
        "paths": re.compile(r"/webconsole/webpages/|/userportal/webpages/", _I),
        "headers": None,
        "certs": re.compile(r"\bsophos\b|\bcyberoam\b|\bastaro\b", _I),
        "version": None,
        "versions": (
            (re.compile(r"\b(?:sfos|sophos[ _](?:xgs?[ _])?firewall(?:[ _]os)?)[\s_/-]*v?(\d+\.\d+\.\d+)", _I), "Sophos sfos"),
            (re.compile(r"\b(?:sophos[ _])?(?:sg[ _])?utm[\s_/-]*v?(\d+\.\d{3})\b", _I), "Sophos unified_threat_management"),
        ),
        # the Web Appliance is a web proxy, not a gateway: left out
        "kev": (("sophos",), re.compile(r"\bsfos\b|firewall|\butm\b|cyberoam", _I), re.compile(r"firewall|\butm\b", _I)),
    },
    "watchguard": {
        "label": "WatchGuard Firebox (Fireware)",
        "software": None,
        "names": re.compile(r"\bwatchguard\b|\bfirebox\b|\bfireware\b", _I),
        "paths": re.compile(r"/sslvpn_logon\.shtml|/wgcgi\.cgi|/auth/login\?from_page=", _I),
        "headers": re.compile(r"\bwatchguard\b|/wgcgi\.cgi", _I),
        "certs": re.compile(r"\bwatchguard\b|\bfireware\b", _I),
        "version": None,
        "versions": ((re.compile(r"\bfireware(?:[ _](?:os|xtm))?[\s_/-]*v?(\d+\.\d+(?:\.\d+)*)", _I), "WatchGuard fireware"),),
        "kev": (("watchguard",), re.compile(r"firebox|\bxtm\b|fireware", _I), re.compile(r"firebox|fireware", _I)),
    },
    "f5_bigip": {
        "label": "F5 BIG-IP",
        "software": None,
        "names": re.compile(r"\bbig-?ip\b|\bf5[ _]networks\b", _I),
        # the management interface (TMUI, iControl REST) and the APM / Edge Gateway VPN pages
        "paths": re.compile(r"/tmui/|/mgmt/tm/|/mgmt/shared/|/my\.policy\b|/vdesk/|/my\.logon\.php", _I),
        # BIGipServer* is the load balancer's persistence cookie; MRHSession and F5_ST are APM's
        "headers": re.compile(r"\bBIGipServer|\bLastMRH_Session\b|\bMRHSession\b|\bF5_ST\b|\bBigIP\b", _I),
        # BIG-IP's default self-signed certificate: O=MyCompany, L=Seattle
        "certs": re.compile(r"\bMyCompany\b[^\n]{0,120}\bSeattle\b|\bSeattle\b[^\n]{0,120}\bMyCompany\b", _I),
        "version": None,
        "versions": ((re.compile(r"\bbig-?ip(?:[ _][a-z]{2,4})?[\s_/-]*v?(\d+\.\d+\.\d+(?:\.\d+)?)", _I), "F5 big-ip"),),
        "kev": (("f5",), re.compile(r"big-ip", _I), re.compile(r"big-ip", _I)),
    },
    "zyxel": {
        "label": "Zyxel firewall (ZyWALL / USG FLEX / ATP, ZLD)",
        "software": None,
        "names": re.compile(r"\bzyxel\b|\bzywall\b|\busg[ _]?flex\b|\bzld\b", _I),
        # CVE-2022-30525 went through the zero-touch provisioning handler
        "paths": re.compile(r"/ztp/cgi-bin/|/cgi-bin/zysh-cgi|/weblogin\.cgi", _I),
        "headers": re.compile(r"\bzyxel\b", _I),
        "certs": re.compile(r"\bzyxel\b|\bzywall\b", _I),
        "version": None,
        "versions": (
            (re.compile(r"\bzld[\s_/-]*v?(\d+\.\d{2})\b", _I), "Zyxel zld"),
            # how Zyxel writes firmware: V5.37(ABPS.0)
            (re.compile(r"\bV(\d\.\d{2})\s*\([A-Z0-9]{4}\.\d+\)"), "Zyxel zld"),
        ),
        # only the firewalls: NAS, DSL boxes, routers and switches are other product lines
        "kev": (("zyxel",), re.compile(r"firewall", _I), re.compile(r"firewall|\busg\b|\batp\b|zywall", _I)),
    },
    "array_networks": {
        "label": "Array Networks AG / vxAG SSL VPN (ArrayOS)",
        "software": None,
        "names": re.compile(r"\barray[ _]networks\b|\barrayos\b|\barray[ _]v?xag\b", _I),
        "paths": re.compile(r"/prx/000/", _I),
        "headers": re.compile(r"/prx/000/", _I),
        "certs": None,
        "version": None,
        "versions": ((re.compile(r"\barrayos(?:[ _]ag)?[\s_/-]*v?(\d+\.\d+(?:\.\d+)*)", _I), "Array Networks arrayos_ag"),),
        "kev": (("array networks",), re.compile(r"arrayos|\bv?xag\b|\bag\b", _I), re.compile(r"arrayos", _I)),
    },
}

# Ports only one product uses: open on the internet, they are the device's management service
DEVICE_PORTS = {
    ("TCP_PORT_OPEN", 8291): ("mikrotik", "Winbox management port 8291 open"),
    # Ubiquiti's device discovery: answers anyone, and is used to amplify denial-of-service floods
    ("UDP_PORT_OPEN", 10001): ("ubiquiti", "Ubiquiti discovery service open on UDP 10001"),
    # Check Point's topology (FW1_topology) and certificate (ICA) services, which remote-access VPN clients use
    ("TCP_PORT_OPEN", 264): ("checkpoint", "Check Point topology port 264 open"),
    ("TCP_PORT_OPEN", 18264): ("checkpoint", "Check Point certificate service port 18264 open"),
    # WatchGuard System Manager's management port
    ("TCP_PORT_OPEN", 4117): ("watchguard", "WatchGuard management port 4117 open"),
    # Barracuda CloudGen Firewall's management port (Firewall Admin)
    ("TCP_PORT_OPEN", 807): ("barracuda", "Barracuda CloudGen Firewall management port 807 open"),
}

# What carries a host, nearest first, when walking back from an event to the thing it was found on
_HOST_TYPES = ("TCP_PORT_OPEN", "UDP_PORT_OPEN", "LINKED_URL_INTERNAL", "INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME")


def normalise_version(family: str, version: str) -> str:
    """The version as NVD writes it: Cisco ASA "9.16(4)19" is "9.16.4.19" there."""
    if family == "cisco_asa":
        version = re.sub(r"\((\d+)\)", r".\1.", version)
    return version.strip(".")


def url_path(url: str) -> str:
    """The path and query of a URL ("" when it is not one): the part that may name a login page."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    return f"{parts.path}?{parts.query}" if parts.query else parts.path


def fingerprint(event_type: str, data: str) -> list[tuple[str, str]]:
    """(family, what matched) for each device family this event's data shows."""
    data = data or ""
    found = []
    if event_type in ("TCP_PORT_OPEN", "UDP_PORT_OPEN"):
        port = data.rsplit(":", 1)[-1]
        hit = DEVICE_PORTS.get((event_type, int(port))) if port.isdigit() else None
        return [hit] if hit else []
    for family, fp in FAMILIES.items():
        hit = None
        if event_type in TEXT_EVENTS:
            hit = fp["names"].search(data) or (fp["headers"].search(data) if fp["headers"] else None)
        elif event_type == "WEBSERVER_HTTPHEADERS":
            hit = (fp["headers"].search(data) if fp["headers"] else None) or fp["paths"].search(data)
        elif event_type == "LINKED_URL_INTERNAL":
            hit = fp["paths"].search(url_path(data))
        elif event_type in CERT_EVENTS:
            hit = fp["certs"].search(data) if fp["certs"] else None
        if hit:
            found.append((family, hit.group(0)))
    return found


def find_software(family: str, data: str) -> tuple[str, str] | None:
    """(software name in NVD's terms, version) seen in the data, or None."""
    fam = FAMILIES[family]
    rules = fam.get("versions") or ((fam["version"], fam["software"]),)
    for rule, software in rules:
        m = rule.search(data or "") if rule else None
        if m:
            return software, normalise_version(family, m.group(1))
    return None


def find_version(family: str, data: str) -> str | None:
    found = find_software(family, data)
    return found[1] if found else None


def kev_for(family: str, catalogue: list) -> list[dict]:
    """The KEV entries for a device family, newest first."""
    vendors, product_re, multi_re = FAMILIES[family]["kev"]
    out = []
    for v in catalogue or []:
        if str(v.get("vendorProject", "")).strip().lower() not in vendors:
            continue
        product = str(v.get("product", ""))
        if product.strip().lower() in ("multiple products", "mobileiron multiple products"):
            text = f"{v.get('vulnerabilityName', '')} {v.get('shortDescription', '')}"
            if not multi_re.search(text):
                continue
        elif not product_re.search(product):
            continue
        out.append(v)
    return sorted(out, key=lambda v: str(v.get("dateAdded", "")), reverse=True)


def host_of(event) -> str | None:
    """The host (name or address) the event was found on: its own data or that of the nearest event before it."""
    seen = 0
    while event is not None and seen < 12:
        seen += 1
        etype, data = getattr(event, "eventType", ""), str(getattr(event, "data", "") or "")
        if etype == "LINKED_URL_INTERNAL":
            try:
                host = urllib.parse.urlsplit(data).hostname
            except ValueError:
                host = None
            if host:
                return host.lower()
        elif etype in ("TCP_PORT_OPEN", "UDP_PORT_OPEN"):
            host = data.rsplit(":", 1)[0].strip("[]") if ":" in data else data
            if host:
                return host.lower()
        elif etype in _HOST_TYPES and data:
            return data.strip().lower()
        event = getattr(event, "sourceEvent", None)
    return None


class sfp_edge_gateway(SpiderFootAsyncPlugin):
    """Edge gateways in the scan's results, with the flaws CISA lists as exploited for each."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('CISA Known Exploited Vulnerabilities', 'https://www.cisa.gov/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Edge Gateway Exposure",
        'summary': "Recognise FortiGate, Cisco ASA / FTD, Cisco IOS XE, MikroTik RouterOS, Ivanti Connect Secure and "
                   "EPMM, Palo Alto GlobalProtect, Citrix NetScaler, SonicWall, Barracuda, Check Point, Juniper, "
                   "Sophos, WatchGuard, F5 BIG-IP, Zyxel, Array Networks and Ubiquiti gateways in what the scan "
                   "found (products, banners, login pages, certificates, management ports) and list the flaws CISA "
                   "records as exploited for each. Contacts no target.",
        'dataSource': {
            'website': "https://www.cisa.gov/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [KEV_PAGE, "https://github.com/cisagov/kev-data"],
            'description': "CISA's Known Exploited Vulnerabilities catalogue: the flaws CISA has evidence attackers "
                           "use, with the date each was added and whether ransomware groups use it.",
        },
    }

    opts = {
        'kev_url': KEV_URL,
        'kev_mirror_url': KEV_MIRROR_URL,
        'kev_cache_hours': 24,
        'max_kev_listed': 15,
    }

    optdescs = {
        'kev_url': "Where to download CISA's Known Exploited Vulnerabilities catalogue (JSON).",
        'kev_mirror_url': "CISA's copy of the catalogue on GitHub, used when the first address does not answer. "
                          "Empty = no second try.",
        'kev_cache_hours': "Keep the catalogue this many hours and reuse it for every scan (0 = download it each scan).",
        'max_kev_listed': "Most exploited flaws listed in each device's finding (newest first). The finding gives "
                          "the total.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._lock = threading.Lock()
        self._kev = None          # the catalogue's entries once loaded; [] when it could not be had
        self._kev_version = ""

    def watchedEvents(self) -> list:
        return list(TEXT_EVENTS) + ["WEBSERVER_HTTPHEADERS", "LINKED_URL_INTERNAL", "TCP_PORT_OPEN", "UDP_PORT_OPEN"] + \
            list(CERT_EVENTS)

    def producedEvents(self) -> list:
        return ["DEVICE_TYPE", "VULNERABILITY_GENERAL", "SOFTWARE_USED", "RAW_RIR_DATA"]

    # -- the catalogue --------------------------------------------------------------------------------------------

    def _download(self, url: str) -> dict | None:
        res = self.fetch_url(url, timeout=max(int(self.opts.get("_fetchtimeout", 30) or 30), 60),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        if str(res.get("code") or "") != "200" or not res.get("content"):
            return None
        try:
            body = json.loads(res["content"]) if isinstance(res["content"], str) else res["content"]
        except ValueError:
            return None
        return body if isinstance(body, dict) and isinstance(body.get("vulnerabilities"), list) else None

    def catalogue(self) -> list:
        """The KEV entries: from the local copy while it is fresh, else downloaded (once per scan)."""
        with self._lock:
            if self._kev is not None:
                return self._kev
            label = "sf_edge_gateway_kev"
            hours = float(self.opts.get("kev_cache_hours", 24) or 0)
            body = None
            if hours:
                try:
                    saved = json.loads(self.sf.cacheGet(label, 0) or "null")
                except (ValueError, TypeError):
                    saved = None
                if isinstance(saved, dict) and time.time() - float(saved.get("fetched", 0)) < hours * 3600:
                    body = saved.get("body")
            if body is None:
                for url in (self.opts.get("kev_url"), self.opts.get("kev_mirror_url")):
                    if url:
                        body = self._download(url)
                        if body:
                            break
                if body and hours:
                    try:
                        self.sf.cachePut(label, json.dumps({"fetched": time.time(), "body": body}))
                    except (OSError, TypeError, ValueError):
                        pass
            if not body:
                self.error("Could not download CISA's Known Exploited Vulnerabilities catalogue from cisa.gov or its "
                           "GitHub copy; gateways are still reported, without the list of exploited flaws.")
                self._kev = []
            else:
                self._kev = body["vulnerabilities"]
                self._kev_version = str(body.get("catalogVersion") or "")
            return self._kev

    # -- events ---------------------------------------------------------------------------------------------------

    def handleEvent(self, event: SpiderFootEvent) -> None:
        if self.errorState:
            return
        name = getattr(self, '__name__', self.__class__.__name__)
        if getattr(event, "module", "") == name:
            return                                   # our own SOFTWARE_USED
        hits = fingerprint(event.eventType, event.data)
        if not hits:
            return
        host = host_of(event) or "unknown host"
        for family, evidence in hits:
            found = None if event.eventType in CERT_EVENTS + ("TCP_PORT_OPEN", "UDP_PORT_OPEN") else \
                find_software(family, event.data)
            software, version = found if found else (None, None)
            self._report(event, name, host, family, evidence, version, software)

    def _report(self, event, name, host, family, evidence, version, software_name=None):
        fam = FAMILIES[family]
        with self._lock:
            first = f"dev:{host}:{family}" not in self.results
            self.results[f"dev:{host}:{family}"] = True
            new_version = bool(version) and f"ver:{host}:{family}:{version}" not in self.results
            if new_version:
                self.results[f"ver:{host}:{family}:{version}"] = True

        software = f"{software_name or fam['software']} {version}" if version else ""
        echo = event.eventType == "SOFTWARE_USED" and software.lower() == str(event.data).strip().lower()
        if new_version and not echo:
            # For CVEs by Software Version, in the names NVD uses ("Ivanti Connect Secure 22.7R2.3" from Censys would be
            # read as a product called "secure")
            self.notifyListeners(SpiderFootEvent("SOFTWARE_USED", software, name, event))
        if not first:
            return

        self.notifyListeners(SpiderFootEvent("DEVICE_TYPE", fam["label"], name, event))
        kev = kev_for(family, self.catalogue())
        ransom = sum(1 for v in kev if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known")
        lines = [f"{fam['label']} exposed at {host} (recognised by '{evidence[:80]}' in {event.eventType}).",
                 f"Version: {version} (seen in the scan; CVEs by Software Version matches it against NVD)." if version
                 else "Version unknown (not visible from outside): whether a known flaw applies is not confirmed."]
        if kev:
            lines.append(f"CISA lists {len(kev)} flaws in this product as exploited by attackers"
                         f"{f', {ransom} of them used by ransomware groups' if ransom else ''}. This is a list for the "
                         "product, whatever its version: check the device's version against it. Newest first:")
            limit = max(int(self.opts.get("max_kev_listed", 15) or 0), 0)
            for v in kev[:limit]:
                flag = ", ransomware" if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" else ""
                lines.append(f" - {v.get('cveID')} (added {v.get('dateAdded')}{flag}): {v.get('vulnerabilityName', '')}")
            if len(kev) > limit:
                lines.append(f" - and {len(kev) - limit} older ones")
            lines.append("If the device's version is or was affected, patch to the vendor's fixed release and look for signs "
                         "of compromise: several of these were used before a fix existed.")
            lines.append(f"<SFURL>{KEV_PAGE}</SFURL>")
        elif self._kev == []:
            lines.append("The list of exploited flaws could not be downloaded for this scan.")
        self.notifyListeners(SpiderFootEvent("VULNERABILITY_GENERAL", "\n".join(lines), name, event))
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps({
            "device": fam["label"], "host": host, "evidence": evidence[:200], "version": version,
            "kev_catalogue": self._kev_version, "flaws_confirmed": False, "kev": [v.get("cveID") for v in kev]}), name, event))

# End of sfp_edge_gateway class
