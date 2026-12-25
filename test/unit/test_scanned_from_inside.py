"""A public address scanned from inside its own network: kept, marked, and not rated as exposure."""
from __future__ import annotations

import queue
from types import SimpleNamespace

import pytest

from spiderfoot import SpiderFootEvent
from spiderfoot.agents.report_checks import render_facts
from spiderfoot.agents.report_digest import build_digest, render_appendix, render_digest
from spiderfoot.agents.report_generator import SYSTEM_PROMPT
from spiderfoot.scan import scanner, scanner_address
from test.unit.test_correlation_rules_run_as_written import Scan, run
from test.unit.test_report_checks import row

OWN, V6 = "8.8.4.4", "2606:4700:10::5"             # any public addresses


def trace(v4=OWN, v6=V6, code="200"):
    return lambda url: {"code": code, "content": f"fl=1\nh=x\nip={v6 if '[' in url else v4}\nts=1\n"}


def test_the_address_is_read_from_the_answer_for_both_protocols():
    assert scanner_address.find(trace(), "") == {OWN, V6}


def test_no_answer_and_a_private_address_mean_not_known():
    def fails(url):
        raise OSError
    assert scanner_address.find(fails, "") is None
    assert scanner_address.find(trace("192.168.1.5", "fe80::1"), "") is None
    assert scanner_address.find(trace(code="403"), "") is None


def test_the_setting_replaces_the_question():
    def never(url):
        raise AssertionError("asked")
    assert scanner_address.find(never, f"{OWN}, 8.8.8.8") == {OWN, "8.8.8.8"}
    assert scanner_address.find(never, "OFF") is None


@pytest.mark.parametrize("address, own", [(OWN, True), ("8.8.4.5", False), ("2606:4700:10:0:1::9", True),
                                          ("2606:4700:11::5", False), ("www.example.com", False)])
def test_an_ipv6_network_is_one_place(address, own):
    assert scanner_address.is_own(address, {OWN, V6}) is own


class _Scanner:
    """The parts of SpiderFootScanner that _findOwnAddress uses."""

    def __init__(self, active=True, internal=False, **config):
        self.asked, self.said, self.eventQueue = [], [], queue.Queue()
        name = "_SpiderFootScanner__"
        setattr(self, name + "scopePolicy", SimpleNamespace(internal=internal))
        setattr(self, name + "config", config)
        setattr(self, name + "ownAddresses", frozenset())
        setattr(self, name + "ownSeen", set())
        setattr(self, name + "moduleInstances", {"m": SimpleNamespace(module_type=SimpleNamespace(contacts_target=active))})
        setattr(self, name + "sf", SimpleNamespace(
            fetchUrl=lambda url, **kw: self.asked.append(url) or trace()(url), status=self.said.append, debug=self.said.append))
        scanner.SpiderFootScanner._findOwnAddress(self)

    def own(self):
        return self._SpiderFootScanner__ownAddresses

    def marks(self, etype, address):
        event = SpiderFootEvent(etype, address, "sfp_other", SpiderFootEvent("ROOT", address, "", None))
        for _ in range(2):
            scanner.SpiderFootScanner._markOwnAddress(self, event)
        return [(e.eventType, e.data, e.sourceEvent.data) for e in self.eventQueue.queue]


def test_the_scanner_asks_only_when_it_connects_to_a_public_target(monkeypatch):
    monkeypatch.delenv(scanner_address.ENV, raising=False)
    s = _Scanner()
    assert s.own() == {OWN, V6} and len(s.asked) == 2 and not s.said
    for quiet in (_Scanner(active=False), _Scanner(internal=True), _Scanner(_socks1type="TOR")):
        assert quiet.asked == [] and not quiet.own()
    monkeypatch.setenv(scanner_address.ENV, "off")
    assert _Scanner().asked == []


def test_only_the_scanner_s_own_address_is_marked_and_once(monkeypatch):
    monkeypatch.delenv(scanner_address.ENV, raising=False)
    assert _Scanner().marks("IP_ADDRESS", OWN) == [("SCANNED_FROM_INSIDE", OWN, OWN)]
    assert _Scanner().marks("IP_ADDRESS", "8.8.8.8") == [] == _Scanner().marks("AFFILIATE_IPADDR", OWN)
    assert _Scanner(active=False).marks("IP_ADDRESS", OWN) == []


def digest(mark=True):
    ip = row("IP_ADDRESS", OWN, "SpiderFoot UI", "ip")
    rows = [ip,
            row("TCP_PORT_OPEN", f"{OWN}:8443", "sfp_portscan_tcp", "p1", "ip"),
            row("TCP_PORT_OPEN", f"{OWN}:443", "sfp_portscan_tcp", "p2", "ip"),
            row("TCP_PORT_OPEN", f"{OWN}:443", "sfp_shodan", "p3", "ip"),
            row("WEBSERVER_BANNER", "RouterOS admin", "sfp_portscan_tcp", "b1", "p1"),
            row("VULNERABILITY_CVE_HIGH", "CVE-2024-0001 RouterOS", "sfp_cve_by_version", "v1", "b1"),
            row("VULNERABILITY_CVE_HIGH", "CVE-2024-0002 nginx", "sfp_shodan", "v2", "ip")]
    if mark:
        rows.append(row("SCANNED_FROM_INSIDE", OWN, "SpiderFoot UI", "s1", "ip"))
    return build_digest([(1, OWN, "", "ROOT", "ROOT", "ROOT", 100, 100, 0), *rows], target=OWN, target_type="IP_ADDRESS")


def test_the_report_marks_what_only_the_scanner_saw_and_keeps_it():
    d = digest()
    text = render_digest(d)
    marked = {line.split("  (source")[0].strip("- ").strip() for line in text.splitlines() if "[NOT CONFIRMED FROM OUTSIDE" in line}
    assert marked == {f"{OWN}:8443", "RouterOS admin", "CVE-2024-0001 RouterOS"}
    assert f"- {OWN}:443 " in text and "CVE-2024-0002" in text
    assert "SCANNED FROM INSIDE ITS OWN NETWORK (rule L)" in text and "L. THE SCANNER'S OWN ADDRESS" in SYSTEM_PROMPT
    assert "3 of " in render_facts(d) and render_appendix(d).count("(not confirmed from outside)") == 3


def test_any_other_scan_is_as_before():
    d = digest(mark=False)
    text = render_digest(d) + render_facts(d) + render_appendix(d)
    assert "NOT CONFIRMED" not in text and "own network" not in text.lower() and "not confirmed" not in text


def test_a_name_counts_only_when_it_leads_nowhere_else():
    rows = [row("INTERNET_NAME", "home.example.com", "sfp_x", "n1"), row("IP_ADDRESS", OWN, "sfp_dnsresolve", "i1", "n1"),
            row("SCANNED_FROM_INSIDE", OWN, "SpiderFoot UI", "s1", "i1"),
            row("INTERNET_NAME", "www.example.com", "sfp_x", "n2"), row("IP_ADDRESS", OWN, "sfp_dnsresolve", "i2", "n2"),
            row("IP_ADDRESS", "104.16.0.1", "sfp_dnsresolve", "i3", "n2"),
            row("TCP_PORT_OPEN", "home.example.com:22", "sfp_portscan_tcp", "p1", "n1"),
            row("TCP_PORT_OPEN", "www.example.com:22", "sfp_portscan_tcp", "p2", "n2")]
    d = build_digest([(1, "example.com", "", "ROOT", "ROOT", "ROOT", 100, 100, 0), *rows], target="example.com",
                     target_type="INTERNET_NAME")
    assert {i["data"]: i["inside"] for i in d["inventory"]["TCP_PORT_OPEN"]} == {"home.example.com:22": True, "www.example.com:22": False}


def test_the_finding_explains_it(monkeypatch):
    scan = Scan()
    scan.add("SCANNED_FROM_INSIDE", OWN, scan.domain, "sfp_dnsresolve")
    assert run(monkeypatch, scan, "scanned_from_inside").titles == [
        f"Scanned from inside its own network, not confirmed from outside: {OWN}"]
