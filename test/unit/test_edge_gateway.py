"""Edge Gateway Exposure (passive) and Edge Gateway Probe (active), with the KEV catalogue, the target and nuclei mocked."""
from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import read_declared_types
from spiderfoot.scan.scan_profile import get_profile_manager

from modules.sfp_edge_gateway import fingerprint, find_version, host_of, kev_for
from modules.sfp_edge_gateway_probe import excluded_tags, page_matches, parse_port_event
from test.unit.test_api_upgrades import _module

KEV = {"catalogVersion": "2026.12.17", "vulnerabilities": [
    {"cveID": "CVE-2024-21762", "vendorProject": "Fortinet", "product": "FortiOS", "dateAdded": "2024-02-09",
     "vulnerabilityName": "Fortinet FortiOS Out-of-Bound Write", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2022-42475", "vendorProject": "Fortinet", "product": "FortiOS and FortiProxy SSL-VPN",
     "dateAdded": "2022-12-13", "vulnerabilityName": "Fortinet FortiOS Heap-Based Buffer Overflow",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2025-0001", "vendorProject": "Fortinet", "product": "Multiple Products", "dateAdded": "2025-01-14",
     "vulnerabilityName": "Fortinet FortiOS and FortiProxy Authentication Bypass", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2025-0002", "vendorProject": "Fortinet", "product": "FortiWeb", "dateAdded": "2025-11-14",
     "vulnerabilityName": "FortiWeb Path Traversal", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2025-20333", "vendorProject": "Cisco",
     "product": "Secure Firewall Adaptive Security Appliance (ASA) and Secure Firewall Threat Defense (FTD)",
     "dateAdded": "2025-09-25", "vulnerabilityName": "Cisco ASA and FTD Buffer Overflow", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2023-20198", "vendorProject": "Cisco", "product": "IOS XE Web UI", "dateAdded": "2023-10-16",
     "vulnerabilityName": "Cisco IOS XE Web UI Privilege Escalation", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2018-14847", "vendorProject": "MikroTik", "product": "RouterOS", "dateAdded": "2021-12-01",
     "vulnerabilityName": "MikroTik Router OS Directory Traversal", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2025-0282", "vendorProject": "Ivanti", "product": "Connect Secure, Policy Secure, and ZTA Gateways",
     "dateAdded": "2025-01-08", "vulnerabilityName": "Ivanti Connect Secure Stack-Based Buffer Overflow",
     "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2019-11510", "vendorProject": "Pulse Secure", "product": "Pulse Connect Secure",
     "dateAdded": "2021-11-03", "vulnerabilityName": "Pulse Connect Secure Arbitrary File Read",
     "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2023-35078", "vendorProject": "Ivanti", "product": "Endpoint Manager Mobile (EPMM)",
     "dateAdded": "2023-07-25", "vulnerabilityName": "Ivanti EPMM Authentication Bypass", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2024-29824", "vendorProject": "Ivanti", "product": "Endpoint Manager (EPM)",
     "dateAdded": "2024-10-02", "vulnerabilityName": "Ivanti EPM SQL Injection", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks", "product": "PAN-OS", "dateAdded": "2024-04-12",
     "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2023-4966", "vendorProject": "Citrix", "product": "NetScaler ADC and NetScaler Gateway",
     "dateAdded": "2023-10-18", "vulnerabilityName": "Citrix Bleed", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2023-0001", "vendorProject": "Citrix", "product": "ShareFile", "dateAdded": "2023-01-01",
     "vulnerabilityName": "Citrix ShareFile", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2021-20038", "vendorProject": "SonicWall", "product": "SMA 100 Appliances", "dateAdded": "2022-01-28",
     "vulnerabilityName": "SonicWall SMA 100 Stack Overflow", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2024-40766", "vendorProject": "SonicWall", "product": "SonicOS", "dateAdded": "2024-09-09",
     "vulnerabilityName": "SonicWall SonicOS Improper Access Control", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2022-0004", "vendorProject": "SonicWall", "product": "SonicWall Email Security", "dateAdded": "2022-01-01",
     "vulnerabilityName": "SonicWall Email Security", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-34908", "vendorProject": "Ubiquiti", "product": "UniFi OS", "dateAdded": "2026-06-23",
     "vulnerabilityName": "Ubiquiti UniFi OS Improper Access Control", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2010-5330", "vendorProject": "Ubiquiti", "product": "AirOS", "dateAdded": "2022-04-15",
     "vulnerabilityName": "Ubiquiti AirOS Command Injection", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-151754", "vendorProject": "Barracuda Networks", "product": "Email Security Gateway (ESG)",
     "dateAdded": "2026-12-17", "vulnerabilityName": "Barracuda ESG OS Command Injection", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-111560", "vendorProject": "Barracuda Networks", "product": "Multiple Products",
     "dateAdded": "2026-11-10", "vulnerabilityName": "Barracuda Networks Multiple Products OS Command Injection",
     "shortDescription": "Barracuda Networks Email Security Gateway (ESG), Load Balancer, Web Application Firewall (WAF)",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2024-24919", "vendorProject": "Check Point", "product": "Quantum Security Gateways", "dateAdded": "2024-05-30",
     "vulnerabilityName": "Check Point Quantum Security Gateways Information Disclosure", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-16232", "vendorProject": "Check Point", "product": "SmartConsole", "dateAdded": "2026-07-22",
     "vulnerabilityName": "Check Point SmartConsole Improper Authentication", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2026-93616", "vendorProject": "Check Point", "product": "Multiple Products", "dateAdded": "2026-09-22",
     "vulnerabilityName": "Check Point Multiple Products Path Traversal",
     "shortDescription": "Check Point Security Management Server, Multi-Domain Security Management Server, Log Server",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2023-36845", "vendorProject": "Juniper", "product": "Junos OS", "dateAdded": "2023-11-13",
     "vulnerabilityName": "Juniper Junos OS PHP External Variable Modification", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2022-1040", "vendorProject": "Sophos", "product": "Firewall", "dateAdded": "2022-03-31",
     "vulnerabilityName": "Sophos Firewall Authentication Bypass", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2023-1671", "vendorProject": "Sophos", "product": "Web Appliance", "dateAdded": "2023-11-16",
     "vulnerabilityName": "Sophos Web Appliance Command Injection", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2025-14733", "vendorProject": "WatchGuard", "product": "Firebox", "dateAdded": "2025-12-19",
     "vulnerabilityName": "WatchGuard Firebox Out of Bounds Write", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2022-1388", "vendorProject": "F5", "product": "BIG-IP", "dateAdded": "2022-05-10",
     "vulnerabilityName": "F5 BIG-IP Missing Authentication", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2026-144435", "vendorProject": "F5", "product": "AI Guardrails and Red Team", "dateAdded": "2026-12-09",
     "vulnerabilityName": "F5 AI Guardrails SSRF", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2024-11667", "vendorProject": "Zyxel", "product": "Multiple Firewalls", "dateAdded": "2024-12-03",
     "vulnerabilityName": "Zyxel Multiple Firewalls Path Traversal", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2020-9054", "vendorProject": "Zyxel", "product": "Multiple Network-Attached Storage (NAS) Devices",
     "dateAdded": "2022-03-25", "vulnerabilityName": "Zyxel Multiple NAS Devices OS Command Injection",
     "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2020-29583", "vendorProject": "Zyxel", "product": "Multiple Products", "dateAdded": "2021-11-03",
     "vulnerabilityName": "Zyxel Multiple Products Use of Hard-Coded Credentials",
     "shortDescription": "Zyxel firewalls (ATP, USG, VM) and AP Controllers", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "CVE-2023-28461", "vendorProject": "Array Networks", "product": "AG/vxAG ArrayOS", "dateAdded": "2024-11-25",
     "vulnerabilityName": "Array Networks AG and vxAG ArrayOS Missing Authentication", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2020-0003", "vendorProject": "Cisco", "product": "IOS XR", "dateAdded": "2020-01-01",
     "vulnerabilityName": "Cisco IOS XR", "knownRansomwareCampaignUse": "Unknown"},
]}

ROOT = SpiderFootEvent("ROOT", "example.com", "", None)


def ev(kind, data, parent=None):
    return SpiderFootEvent(kind, data, "sfp_test", parent or ROOT)


def passive(answers=None, **opts):
    m = _module("sfp_edge_gateway", answers or [("200", KEV)], kev_cache_hours=0, **opts)
    return m


def by_type(m, etype):
    return [e.data for e in m.events if e.eventType == etype]


# -- recognising the devices ---------------------------------------------------------------------------------------

def test_products_banners_paths_headers_and_certificates_are_recognised():
    assert fingerprint("SOFTWARE_USED", "Fortinet FortiOS 7.2.4")[0][0] == "fortigate"
    assert fingerprint("WEBSERVER_BANNER", "xxxxxxxx-xxxxx")[0][0] == "fortigate"
    assert fingerprint("LINKED_URL_INTERNAL", "https://vpn.example.com:10443/remote/login?lang=en")[0][0] == "fortigate"
    assert fingerprint("SSL_CERTIFICATE_ISSUER", "C=US, O=Fortinet, CN=FortiGate CA")[0][0] == "fortigate"
    assert fingerprint("LINKED_URL_INTERNAL", "https://vpn.example.com/+CSCOE+/logon.html")[0][0] == "cisco_asa"
    assert fingerprint("WEBSERVER_HTTPHEADERS", '{"Set-Cookie": "webvpnlogin=1; path=/"}')[0][0] == "cisco_asa"
    assert fingerprint("SOFTWARE_USED", "cisco adaptive_security_appliance_software 9.16(4)19")[0][0] == "cisco_asa"
    assert fingerprint("TCP_PORT_OPEN_BANNER", "Cisco IOS Software, IOS-XE Software, Version 17.9.4a")[0][0] == "cisco_iosxe"


def test_the_vendors_own_site_and_ordinary_servers_are_not_gateways():
    assert fingerprint("LINKED_URL_INTERNAL", "https://www.fortinet.com/products/fortigate") == []
    assert fingerprint("LINKED_URL_INTERNAL", "https://fortigate.example.com/index.html") == []
    assert fingerprint("WEBSERVER_BANNER", "nginx/1.24.0") == []
    assert fingerprint("SSL_CERTIFICATE_ISSUER", "C=US, O=Let's Encrypt, CN=R11") == []


def test_versions_are_read_and_written_the_way_nvd_does():
    assert find_version("fortigate", "Fortinet FortiOS v7.2.4") == "7.2.4"
    assert find_version("cisco_asa", "Cisco Adaptive Security Appliance Software Version 9.16(4)19") == "9.16.4.19"
    assert find_version("cisco_asa", "Cisco ASA 9.18.4") == "9.18.4"
    assert find_version("cisco_iosxe", "Cisco IOS Software [Cupertino], IOS-XE Software, Version 17.9.4a") == "17.9.4a"
    assert find_version("fortigate", "FortiGate SSL VPN") is None


def test_kev_entries_are_chosen_per_family_newest_first():
    assert [v["cveID"] for v in kev_for("fortigate", KEV["vulnerabilities"])] == [
        "CVE-2025-0001", "CVE-2024-21762", "CVE-2022-42475"]           # FortiWeb is another product
    assert [v["cveID"] for v in kev_for("cisco_asa", KEV["vulnerabilities"])] == ["CVE-2025-20333"]
    assert [v["cveID"] for v in kev_for("cisco_iosxe", KEV["vulnerabilities"])] == ["CVE-2023-20198"]   # not IOS XR


def test_the_host_comes_from_the_event_or_the_one_it_was_found_on():
    port = ev("TCP_PORT_OPEN", "203.0.113.7:10443", ev("IP_ADDRESS", "203.0.113.7"))
    assert host_of(ev("WEBSERVER_TECHNOLOGY", "Fortinet FortiGate SSL VPN", port)) == "203.0.113.7"
    assert host_of(ev("LINKED_URL_INTERNAL", "https://VPN.example.com/+CSCOE+/logon.html")) == "vpn.example.com"


# -- the passive module -------------------------------------------------------------------------------------------

def test_a_gateway_is_reported_once_with_its_exploited_flaws():
    m = passive()
    ip = ev("IP_ADDRESS", "203.0.113.7")
    m.handleEvent(ev("LINKED_URL_INTERNAL", "https://203.0.113.7:10443/remote/login", ip))
    m.handleEvent(ev("WEBSERVER_BANNER", "xxxxxxxx-xxxxx", ip))
    assert by_type(m, "DEVICE_TYPE") == ["Fortinet FortiGate (FortiOS)"]
    [finding] = by_type(m, "VULNERABILITY_GENERAL")
    assert "exposed at 203.0.113.7" in finding and "not visible from outside" in finding
    assert "CISA lists 3 flaws" in finding and "1 of them used by ransomware groups" in finding
    assert finding.index("CVE-2025-0001") < finding.index("CVE-2024-21762")
    assert "CVE-2025-0002" not in finding
    assert json.loads(by_type(m, "RAW_RIR_DATA")[0])["kev_catalogue"] == "2026.12.17"
    assert by_type(m, "SOFTWARE_USED") == []
    assert len(m.calls) == 1                     # the catalogue is downloaded once a scan


def test_a_version_in_a_banner_is_passed_on_for_the_nvd_lookup():
    m = passive()
    m.handleEvent(ev("TCP_PORT_OPEN_BANNER", "Cisco Adaptive Security Appliance Software Version 9.16(4)19",
                     ev("TCP_PORT_OPEN", "198.51.100.2:443")))
    assert by_type(m, "SOFTWARE_USED") == ["Cisco ASA 9.16.4.19"]
    assert "Version: 9.16.4.19" in by_type(m, "VULNERABILITY_GENERAL")[0]


def test_a_censys_product_is_not_echoed_back_as_software():
    m = passive()
    m.handleEvent(ev("SOFTWARE_USED", "Fortinet FortiOS 7.2.4", ev("IP_ADDRESS", "203.0.113.7")))
    assert by_type(m, "SOFTWARE_USED") == [] and by_type(m, "DEVICE_TYPE")


def test_its_own_events_are_ignored():
    m = passive()
    own = SpiderFootEvent("SOFTWARE_USED", "Fortinet FortiOS 7.2.4", "sfp_edge_gateway", ROOT)
    m.handleEvent(own)
    assert m.events == []


def test_the_github_copy_is_used_when_cisa_does_not_answer_and_a_failure_is_said():
    m = passive([("503", ""), ("200", KEV)])
    m.handleEvent(ev("WEBSERVER_TECHNOLOGY", "Cisco IOS XE Web UI", ev("INTERNET_NAME", "edge.example.com")))
    assert m.calls[0].startswith("https://www.cisa.gov/") and m.calls[1].startswith("https://raw.githubusercontent.com/cisagov/")
    assert "CVE-2023-20198" in by_type(m, "VULNERABILITY_GENERAL")[0]

    m = passive([("503", "")])
    m.error = MagicMock()
    m.handleEvent(ev("WEBSERVER_TECHNOLOGY", "Cisco IOS XE Web UI", ev("INTERNET_NAME", "edge.example.com")))
    assert "could not be downloaded" in by_type(m, "VULNERABILITY_GENERAL")[0]
    m.error.assert_called_once()


def test_mikrotik_is_recognised_by_product_ftp_banner_ssh_and_the_winbox_port():
    assert fingerprint("SOFTWARE_USED", "MikroTik RouterOS 7.12.1")[0][0] == "mikrotik"
    assert find_version("mikrotik", "MikroTik RouterOS 7.12.1") == "7.12.1"
    assert find_version("mikrotik", "220 MikroTik FTP server (MikroTik 6.48.6) ready") == "6.48.6"
    assert fingerprint("TCP_PORT_OPEN_BANNER", "SSH-2.0-ROSSSH")[0][0] == "mikrotik"
    assert fingerprint("TCP_PORT_OPEN", "203.0.113.9:8291") == [("mikrotik", "Winbox management port 8291 open")]
    assert fingerprint("TCP_PORT_OPEN", "203.0.113.9:443") == []
    assert fingerprint("LINKED_URL_INTERNAL", "http://203.0.113.9/webfig/")[0][0] == "mikrotik"
    assert fingerprint("LINKED_URL_INTERNAL", "https://mikrotik.com/product/routeros") == []
    assert [v["cveID"] for v in kev_for("mikrotik", KEV["vulnerabilities"])] == ["CVE-2018-14847"]


def test_an_open_winbox_port_is_reported_with_routeros_flaws():
    m = passive()
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.9:8291", ev("IP_ADDRESS", "203.0.113.9")))
    assert by_type(m, "DEVICE_TYPE") == ["MikroTik RouterOS"]
    finding = by_type(m, "VULNERABILITY_GENERAL")[0]
    assert "exposed at 203.0.113.9" in finding and "Winbox" in finding and "CVE-2018-14847" in finding
    m.handleEvent(ev("TCP_PORT_OPEN_BANNER", "220 MikroTik FTP server (MikroTik 6.48.6) ready",
                     ev("TCP_PORT_OPEN", "203.0.113.9:21")))
    assert by_type(m, "SOFTWARE_USED") == ["MikroTik RouterOS 6.48.6"]         # a later version still goes to NVD
    assert len(by_type(m, "DEVICE_TYPE")) == 1


def test_ivanti_palo_alto_citrix_and_sonicwall_are_recognised():
    cases = [
        ("LINKED_URL_INTERNAL", "https://vpn.example.com/dana-na/auth/url_default/welcome.cgi", "ivanti_connect_secure"),
        ("SOFTWARE_USED", "Ivanti Connect Secure 22.7R2.3", "ivanti_connect_secure"),
        ("WEBSERVER_HTTPHEADERS", '{"Set-Cookie": "DSSignInURL=/; path=/"}', "ivanti_connect_secure"),
        ("LINKED_URL_INTERNAL", "https://mdm.example.com/mifs/user/login.jsp", "ivanti_epmm"),
        ("WEBSERVER_TECHNOLOGY", "MobileIron Core", "ivanti_epmm"),
        ("LINKED_URL_INTERNAL", "https://gp.example.com/global-protect/login.esp", "paloalto"),
        ("SOFTWARE_USED", "Palo Alto Networks PAN-OS 10.2.4-h1", "paloalto"),
        ("LINKED_URL_INTERNAL", "https://gw.example.com/logon/LogonPoint/tmindex.html", "citrix_netscaler"),
        ("WEBSERVER_HTTPHEADERS", '{"Set-Cookie": "NSC_TMAS=abc; Secure"}', "citrix_netscaler"),
        ("WEBSERVER_BANNER", "SonicWALL SSL-VPN Web Server", "sonicwall"),
        ("LINKED_URL_INTERNAL", "https://sma.example.com/cgi-bin/welcome", "sonicwall"),
    ]
    for kind, data, family in cases:
        assert [f for f, _ in fingerprint(kind, data)] == [family], (kind, data)
    assert fingerprint("LINKED_URL_INTERNAL", "https://www.paloaltonetworks.com/globalprotect") == []
    assert fingerprint("LINKED_URL_INTERNAL", "https://www.sonicwall.com/products/") == []
    assert find_version("ivanti_connect_secure", "Ivanti Connect Secure 22.7R2.3") == "22.7R2.3"
    assert find_version("paloalto", "PAN-OS 10.2.4-h1") == "10.2.4-h1"
    assert find_version("citrix_netscaler", "NetScaler ADC 13.1-49.13") == "13.1-49.13"
    assert find_version("sonicwall", "SonicOS 7.0.1-5145") == "7.0.1-5145"


def test_their_kev_entries_cover_older_vendor_names_and_skip_other_products():
    ids = lambda f: [v["cveID"] for v in kev_for(f, KEV["vulnerabilities"])]  # noqa: E731
    assert ids("ivanti_connect_secure") == ["CVE-2025-0282", "CVE-2019-11510"]   # Pulse Secure before Ivanti bought it
    assert ids("ivanti_epmm") == ["CVE-2023-35078"]                                # not Endpoint Manager (EPM)
    assert ids("paloalto") == ["CVE-2024-3400"]
    assert ids("citrix_netscaler") == ["CVE-2023-4966"]                            # not ShareFile
    assert ids("sonicwall") == ["CVE-2024-40766", "CVE-2021-20038"]                # not Email Security


def test_their_versions_are_passed_on_in_the_names_nvd_uses():
    m = passive()
    m.handleEvent(ev("TCP_PORT_OPEN_BANNER", "Palo Alto Networks PAN-OS 10.2.4-h4", ev("TCP_PORT_OPEN", "198.51.100.5:443")))
    assert by_type(m, "DEVICE_TYPE") == ["Palo Alto Networks PAN-OS / GlobalProtect"]
    finding = by_type(m, "VULNERABILITY_GENERAL")[0]
    assert "Version: 10.2.4-h4 (seen in the scan; CVEs by Software Version" in finding and "CVE-2024-3400" in finding
    assert by_type(m, "SOFTWARE_USED") == ["Palo Alto Networks pan-os 10.2.4-h4"]


def test_a_censys_product_nvd_would_misread_is_passed_on_renamed():
    m = passive()
    m.handleEvent(ev("SOFTWARE_USED", "Ivanti Connect Secure 22.7R2.3", ev("IP_ADDRESS", "203.0.113.8")))
    assert by_type(m, "SOFTWARE_USED") == ["Ivanti connect_secure 22.7R2.3"]


def test_ubiquiti_is_recognised_and_each_product_keeps_its_nvd_name():
    from modules.sfp_edge_gateway import find_software
    for kind, data in [("SOFTWARE_USED", "Ubiquiti UniFi OS 4.1.13"), ("WEBSERVER_TECHNOLOGY", "EdgeOS v2.0.9-hotfix.7"),
                       ("TCP_PORT_OPEN_BANNER", "airOS v8.7.11"), ("SSL_CERTIFICATE_ISSUER", "CN=UniFi, O=Ubiquiti Inc."),
                       ("WEBSERVER_HTTPHEADERS", '{"Set-Cookie": "unifises=abc; Path=/"}'),
                       ("UDP_PORT_OPEN", "203.0.113.5:10001")]:
        assert [f for f, _ in fingerprint(kind, data)] == ["ubiquiti"], (kind, data)
    assert fingerprint("WEBSERVER_TECHNOLOGY", "Cisco Unified Communications Manager") == []
    assert fingerprint("LINKED_URL_INTERNAL", "https://store.ui.com/us/en/category/unifi") == []
    assert fingerprint("UDP_PORT_OPEN", "203.0.113.5:161") == []
    assert find_software("ubiquiti", "Ubiquiti UniFi OS 4.1.13") == ("Ubiquiti unifi_os", "4.1.13")
    assert find_software("ubiquiti", "EdgeOS v2.0.9-hotfix.7") == ("Ubiquiti edgeos", "2.0.9-hotfix.7")
    assert find_software("ubiquiti", "airOS v8.7.11") == ("Ubiquiti airos", "8.7.11")
    assert find_software("ubiquiti", "UniFi Network Application 8.0.24") == ("Ubiquiti unifi_network_application", "8.0.24")
    assert [v["cveID"] for v in kev_for("ubiquiti", KEV["vulnerabilities"])] == ["CVE-2026-34908", "CVE-2010-5330"]


def test_a_unifi_gateway_version_is_passed_on_under_its_own_product():
    m = passive()
    m.handleEvent(ev("WEBSERVER_TECHNOLOGY", "UniFi OS 4.1.13", ev("INTERNET_NAME", "gw.example.com")))
    assert by_type(m, "DEVICE_TYPE") == ["Ubiquiti (UniFi OS gateway, EdgeRouter, airOS)"]
    assert by_type(m, "SOFTWARE_USED") == ["Ubiquiti unifi_os 4.1.13"]
    assert "CVE-2026-34908" in by_type(m, "VULNERABILITY_GENERAL")[0]
    m.handleEvent(ev("UDP_PORT_OPEN", "gw.example.com:10001", ev("INTERNET_NAME", "gw.example.com")))
    assert len(by_type(m, "DEVICE_TYPE")) == 1                     # the same device, reported once


NEW_VENDORS = [
    ("barracuda", [("WEBSERVER_TECHNOLOGY", "Barracuda Email Security Gateway"),
                   ("WEBSERVER_HTTPHEADERS", '{"Set-Cookie": "barra_counter_session=abc"}'),
                   ("LINKED_URL_INTERNAL", "https://mail.example.com/cgi-mod/index.cgi"),
                   ("TCP_PORT_OPEN", "203.0.113.5:807")]),
    ("checkpoint", [("SOFTWARE_USED", "Check Point Quantum Security Gateway"),
                    ("LINKED_URL_INTERNAL", "https://vpn.example.com/sslvpn/Login/Login"),
                    ("TCP_PORT_OPEN", "203.0.113.5:264"), ("TCP_PORT_OPEN", "203.0.113.5:18264")]),
    ("juniper", [("OPERATING_SYSTEM", "Juniper Junos OS"), ("WEBSERVER_TECHNOLOGY", "Juniper J-Web"),
                 ("LINKED_URL_INTERNAL", "https://fw.example.com/dynamic-vpn/")]),
    ("sophos", [("SOFTWARE_USED", "Sophos XG Firewall"), ("SSL_CERTIFICATE_ISSUER", "CN=Sophos_CA_C01001, O=Sophos"),
                ("LINKED_URL_INTERNAL", "https://fw.example.com/userportal/webpages/myaccount/login.jsp")]),
    ("watchguard", [("WEBSERVER_TECHNOLOGY", "WatchGuard Firebox"), ("SSL_CERTIFICATE_ISSUER", "CN=Fireware web CA"),
                    ("LINKED_URL_INTERNAL", "https://fw.example.com/sslvpn_logon.shtml"),
                    ("TCP_PORT_OPEN", "203.0.113.5:4117")]),
    ("f5_bigip", [("WEBSERVER_BANNER", "BigIP"),
                  ("WEBSERVER_HTTPHEADERS", '{"Set-Cookie": "BIGipServerpool_web=1677787402.20480.0000"}'),
                  ("LINKED_URL_INTERNAL", "https://lb.example.com/tmui/login.jsp"),
                  ("SSL_CERTIFICATE_ISSUER", "emailAddress=root@localhost.localdomain, CN=localhost.localdomain, OU=IT, "
                                             "O=MyCompany, L=Seattle, ST=WA, C=US")]),
    ("zyxel", [("WEBSERVER_TECHNOLOGY", "Zyxel USG FLEX 200"),
               ("LINKED_URL_INTERNAL", "https://fw.example.com/ztp/cgi-bin/handler")]),
    ("array_networks", [("WEBSERVER_TECHNOLOGY", "Array Networks AG"),
                        ("LINKED_URL_INTERNAL", "https://vpn.example.com/prx/000/http/localhost/login")]),
]


def test_the_new_gateway_vendors_are_recognised():
    for family, cases in NEW_VENDORS:
        for kind, data in cases:
            assert [f for f, _ in fingerprint(kind, data)] == [family], (kind, data)
    # pages about the products on other sites, and words that only look like them
    assert fingerprint("LINKED_URL_INTERNAL", "https://www.checkpoint.com/quantum/security-gateway/") == []
    assert fingerprint("WEBSERVER_TECHNOLOGY", "Gaia theme 2.1") == []
    assert fingerprint("TCP_PORT_OPEN", "203.0.113.5:4118") == []


def test_the_new_vendors_versions_keep_their_nvd_names():
    from modules.sfp_edge_gateway import find_software
    assert find_software("barracuda", "Barracuda Email Security Gateway 9.2.0.006") == \
        ("Barracuda email_security_gateway", "9.2.0.006")
    assert find_software("barracuda", "Barracuda Web Application Firewall 12.1.0") == \
        ("Barracuda web_application_firewall", "12.1.0")
    assert find_software("checkpoint", "Check Point Gaia R81.20") == ("Check Point gaia_os", "R81.20")
    assert find_software("juniper", "Junos OS 22.4R1-S2") == ("Juniper junos", "22.4R1-S2")
    assert find_software("sophos", "Sophos Firewall SFOS 19.5.3") == ("Sophos sfos", "19.5.3")
    assert find_software("sophos", "Sophos UTM 9.705") == ("Sophos unified_threat_management", "9.705")
    assert find_software("watchguard", "WatchGuard Fireware OS 12.11.4") == ("WatchGuard fireware", "12.11.4")
    assert find_software("f5_bigip", "F5 BIG-IP LTM 16.1.2.2") == ("F5 big-ip", "16.1.2.2")
    assert find_software("zyxel", "Zyxel USG FLEX 200 V5.37(ABUJ.0)") == ("Zyxel zld", "5.37")
    assert find_software("array_networks", "ArrayOS AG 9.4.0.481") == ("Array Networks arrayos_ag", "9.4.0.481")


def test_the_new_vendors_kev_lists_hold_only_their_gateways():
    def ids(family):
        return [v["cveID"] for v in kev_for(family, KEV["vulnerabilities"])]
    assert ids("barracuda") == ["CVE-2026-151754", "CVE-2026-111560"]
    assert ids("checkpoint") == ["CVE-2024-24919"]                    # not SmartConsole or the management servers
    assert ids("juniper") == ["CVE-2023-36845"]
    assert ids("sophos") == ["CVE-2022-1040"]                         # not the Web Appliance
    assert ids("watchguard") == ["CVE-2025-14733"]
    assert ids("f5_bigip") == ["CVE-2022-1388"]                       # not AI Guardrails
    assert ids("zyxel") == ["CVE-2024-11667", "CVE-2020-29583"]       # not the NAS boxes
    assert ids("array_networks") == ["CVE-2023-28461"]


def test_a_check_point_gateway_version_reaches_cve_lookups_as_nvd_writes_it():
    from modules.sfp_cve_by_version import parse_software
    m = passive()
    m.handleEvent(ev("SOFTWARE_USED", "Check Point Gaia R81.20", ev("INTERNET_NAME", "vpn.example.com")))
    assert by_type(m, "DEVICE_TYPE") == ["Check Point Quantum Security Gateway (Gaia)"]
    assert by_type(m, "SOFTWARE_USED") == ["Check Point gaia_os R81.20"]
    assert "CVE-2024-24919" in by_type(m, "VULNERABILITY_GENERAL")[0]
    assert parse_software("Check Point gaia_os R81.20") == [("gaia_os", "R81.20")]


# -- the active probe ---------------------------------------------------------------------------------------------

FORTI_PAGE = '<html><script src="/remote/fgt_lang?lang=en"></script><form action="/remote/logincheck"></form></html>'


def probe(answers, **opts):
    return _module("sfp_edge_gateway_probe", answers, **opts)


def test_port_values_are_read_for_names_v4_and_v6():
    assert parse_port_event("vpn.example.com:10443") == ("vpn.example.com", 10443)
    assert parse_port_event("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert parse_port_event("nonsense") is None


def test_a_404_page_that_echoes_the_path_is_not_a_login_page():
    assert not page_matches("cisco_asa", {"code": "404", "content": "Not found: /+CSCOE+/logon.html"})
    assert not page_matches("cisco_asa", {"code": "200", "content": "Not found: /+CSCOE+/logon.html"})
    assert page_matches("cisco_asa", {"code": "200", "content": '<link href="/+CSCOU+/portal.css">'})
    assert not page_matches("cisco_iosxe", {"code": "200", "content": "<a href='/webui/'>NAS</a>"})
    assert page_matches("fortigate", {"code": "200", "content": FORTI_PAGE})


def test_the_probe_reports_the_login_page_and_runs_only_the_vendors_templates(monkeypatch):
    m = probe([("200", FORTI_PAGE)])
    runs = []

    def fake_run(cmd, **kw):
        runs.append(cmd)
        if "-version" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "v3", "")
        line = {"template-id": "CVE-2024-21762", "matched-at": "https://203.0.113.7:10443",
                "info": {"name": "FortiOS out-of-bounds write", "severity": "critical",
                         "classification": {"cve-id": ["CVE-2024-21762"], "cvss-score": 9.8}}}
        info = {"template-id": "fortinet-panel", "info": {"severity": "info"}}
        return subprocess.CompletedProcess(cmd, 0, json.dumps(line) + "\n" + json.dumps(info) + "\n", "")
    monkeypatch.setattr(subprocess, "run", fake_run)

    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.7:10443"))
    assert m.calls == ["https://203.0.113.7:10443/remote/login?lang=en"]
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["Fortinet FortiGate SSL VPN (https://203.0.113.7:10443)"]
    [crit] = by_type(m, "VULNERABILITY_CVE_CRITICAL")
    assert "CVE-2024-21762" in crit and "9.8" in crit
    assert by_type(m, "VULNERABILITY_GENERAL") == []                   # info findings are not reported again
    cmd = runs[-1]
    assert cmd[cmd.index("-tags") + 1] == "fortinet,fortios"
    excluded = cmd[cmd.index("-etags") + 1].split(",")
    assert {"dos", "fuzz", "intrusive", "default-login", "bruteforce"} <= set(excluded)
    assert "-ni" in cmd and "-duc" in cmd

    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.7:10443"))            # once per port
    assert len(m.calls) == 1


def test_other_ports_and_non_gateways_are_left_alone(monkeypatch):
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=AssertionError("nuclei must not run")))
    m = probe([("200", "<html>hello</html>")])
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.7:22"))
    assert m.calls == []
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.7:443"))
    assert len(m.calls) == 19 and m.events == []                       # every login page tried, none matched
    assert m.calls.count("https://203.0.113.7:443/") == 1              # the root, shared by four devices, asked once
    assert all(c.startswith("https://203.0.113.7:443/") for c in m.calls)


def test_webfig_on_plain_http_port_80_is_found(monkeypatch):
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=AssertionError("nuclei must not run")))
    m = probe([("404", "")] * 3 + [("200", "<title>RouterOS router configuration page</title>")],
              run_nuclei=False)
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.9:80"))
    assert m.calls[-1] == "http://203.0.113.9:80/webfig/"
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["MikroTik RouterOS WebFig (http://203.0.113.9:80)"]


def test_a_citrix_gateway_is_found_and_gets_its_vendors_templates(monkeypatch):
    runs = []

    def fake_run(cmd, **kw):
        runs.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "v3" if "-version" in cmd else "", "")
    monkeypatch.setattr(subprocess, "run", fake_run)
    m = probe([("404", "")] * 7 + [("200", '<html><title>NetScaler AAA</title></html>')])
    m.handleEvent(ev("TCP_PORT_OPEN", "gw.example.com:443"))
    assert m.calls[-1] == "https://gw.example.com:443/logon/LogonPoint/tmindex.html"
    assert by_type(m, "WEBSERVER_TECHNOLOGY") == ["Citrix NetScaler Gateway (https://gw.example.com:443)"]
    assert runs[-1][runs[-1].index("-tags") + 1] == "citrix,netscaler"


def test_a_404_that_echoes_an_ivanti_or_palo_alto_path_is_not_a_login_page():
    assert not page_matches("ivanti_connect_secure", {"code": "200", "content": "No page /dana-na/auth/url_default/welcome.cgi"})
    assert not page_matches("paloalto", {"code": "200", "content": "No page /global-protect/login.esp"})
    assert page_matches("paloalto", {"code": "200", "content": "<title>GlobalProtect Portal</title>"})


def test_a_unifi_os_login_page_at_the_root_is_found_but_a_brand_mention_is_not():
    assert page_matches("ubiquiti", {"code": "200", "content": "<html><head><title>UniFi OS</title></head></html>"})
    assert page_matches("ubiquiti", {"code": "200", "content": "<title>EdgeOS</title>"})
    assert page_matches("ubiquiti", {"code": "200", "content": "", "headers": {"Set-Cookie": "AIROS_SESSIONID=1"}})
    assert not page_matches("ubiquiti", {"code": "200", "content": "<title>Acme IT</title> We install Ubiquiti UniFi"})


def test_the_new_vendors_login_pages_are_found_by_their_own_markers():
    ok = {"barracuda": "<title>Barracuda Email Security Gateway</title>",
          "checkpoint": "Check Point Software Technologies Ltd. All rights reserved.",
          "sophos": "<title>Sophos</title>", "watchguard": "<title>User Authentication</title> WatchGuard Technologies",
          "f5_bigip": "<title>BIG-IP&reg;- Configuration Utility</title>",
          "juniper": "<title>Log In - Juniper Web Device Manager</title>",
          "zyxel": '<script src="/lib/mode_ana.js"></script>', "array_networks": "<title>Array Networks Pilot Login</title>"}
    for family, page in ok.items():
        assert page_matches(family, {"code": "200", "content": page}), family
    # a reseller's home page at the root names the brands, and a 404 may echo the path asked for
    assert not page_matches("zyxel", {"code": "200", "content": "<title>Acme IT</title> We sell Zyxel firewalls"})
    assert not page_matches("juniper", {"code": "200", "content": "<title>Acme</title> Juniper SRX partner"})
    assert not page_matches("f5_bigip", {"code": "200", "content": "Not found: /tmui/login.jsp",
                                         "headers": {"Set-Cookie": "BIGipServerweb=1.2.3"}})


def test_nuclei_can_be_switched_off_and_the_safety_exclusions_cannot(monkeypatch):
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=AssertionError("nuclei must not run")))
    m = probe([("200", FORTI_PAGE)], run_nuclei=False)
    m.handleEvent(ev("TCP_PORT_OPEN", "203.0.113.7:443"))
    assert by_type(m, "WEBSERVER_TECHNOLOGY")
    assert excluded_tags("ssl").split(",") == ["ssl", "dos", "fuzz", "intrusive", "default-login", "bruteforce"]


# -- classification and profiles ----------------------------------------------------------------------------------

def test_the_passive_module_is_passive_and_the_probe_is_invasive():
    types = read_declared_types()
    assert types["sfp_edge_gateway"].kind == "Passive"
    assert types["sfp_edge_gateway_probe"].kind == "Invasive"


def _resolved():
    from spiderfoot import SpiderFootHelpers
    catalog = SpiderFootHelpers.loadModulesAsDict("modules", ["sfp_template.py"])
    all_modules = {n: {"meta": catalog[n].get("meta", {})} for n in catalog}
    pm = get_profile_manager()
    return {name: set(pm.get(name).resolve_modules(all_modules)) for name in pm.list_names()}


def test_the_probe_stays_out_of_the_passive_and_quick_profiles_and_the_passive_module_joins_them():
    resolved = _resolved()
    for name in ("passive-only", "quick-recon"):
        assert "sfp_edge_gateway_probe" not in resolved[name], name
    for name in ("vuln-assessment", "full-footprint"):
        assert "sfp_edge_gateway_probe" in resolved[name], name
    for name in ("passive-only", "vuln-assessment", "full-footprint", "ip-address"):
        assert "sfp_edge_gateway" in resolved[name], name
