"""SURBL is asked directly, and only SURBL: how it is tested, skipped and reported, and that the scope guard stands."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import dns.flags
import dns.message
import dns.rcode
import dns.resolver
import dns.rrset
import pytest

from modules.sfp_surbl import sfp_surbl
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.scan import module_outcomes
from spiderfoot.scan.scope_policy import active_modules
from spiderfoot.scan.scan_profile import apply_reach_rule
from spiderfoot.sflib import SpiderFoot, direct_dns
from spiderfoot.sflib.direct_dns import DirectZone, NotAnswered

CFG = {"_useragent": "SpiderFoot", "_fetchtimeout": 5, "__logging": False}
ROOT = SpiderFootEvent("ROOT", "root", "", None)
TEST = "test.surbl.org.multi.surbl.org"


def ev(data, kind="INTERNET_NAME"):
    return SpiderFootEvent(kind, data, "test", ROOT)


class _Zone:
    """SURBL's servers: ``listed`` names with their address, and names (or all, with True) that get no answer."""

    def __init__(self, listed=(), silent=()):
        self.listed, self.silent, self.asked = {TEST: ["127.0.0.126"], **dict(listed)}, silent, []

    def lookup(self, name):
        self.asked.append(name)
        if self.silent is True or name in self.silent:
            raise NotAnswered("no answer")
        return self.listed.get(name, [])


@pytest.fixture
def make():
    with patch("modules.sfp_surbl.plain_dns_intercepted", return_value=False) as intercepted:
        def build(zone, **opts):
            m = sfp_surbl()
            m.__name__ = "sfp_surbl"
            m.setup(SpiderFoot(CFG), {**CFG, **opts})
            m.setTarget(SpiderFootTarget("example.com", "INTERNET_NAME"))
            m._zone, m.sent, m.said = zone, [], []
            m.notifyListeners = m.sent.append
            m.checkForStop = lambda: False
            m.resolve_host = MagicMock(side_effect=AssertionError("SURBL must not be asked through the scan's DNS"))
            m.intercepted = intercepted
            return m
        yield build


def outcome(m):
    found = module_outcomes.outcome("sfp_surbl", m)
    return found["state"], found.get("reason"), found.get("detail", "")


def test_a_listed_name_is_reported_and_the_test_name_is_not(make):
    zone = _Zone({"bad.example.com.multi.surbl.org": ["127.0.0.8"], "9.113.0.203.multi.surbl.org": ["127.0.0.8"]})
    m = make(zone)
    for event in (ev("bad.example.com"), ev("good.example.com"), ev("203.0.113.9", "IP_ADDRESS")):
        m.handleEvent(event)
    m.finish()
    assert [(e.eventType, e.data) for e in m.sent] == [
        ("BLACKLISTED_INTERNET_NAME", "SURBL [bad.example.com]"), ("MALICIOUS_INTERNET_NAME", "SURBL [bad.example.com]"),
        ("BLACKLISTED_IPADDR", "SURBL [203.0.113.9]"), ("MALICIOUS_IPADDR", "SURBL [203.0.113.9]")]
    assert zone.asked.count(TEST) == 1 and outcome(m)[0] == "ran"


def test_without_an_answer_nothing_more_is_asked_and_the_scan_says_so(make):
    zone = _Zone(silent=True)
    m = make(zone)
    for i in range(500):
        m.handleEvent(ev(f"n{i}.example.com"))
    assert zone.asked == [TEST]                     # one test, not one wait for each name
    m.finish()
    assert zone.asked == [TEST, TEST] and not m.sent
    state, reason, detail = outcome(m)
    assert (state, reason) == ("stopped", "unreachable") and "SURBL was not checked" in detail
    assert "SURBL" in module_outcomes.coverage_text([module_outcomes.outcome("sfp_surbl", m)])


def test_a_passing_silence_loses_nothing(make):
    zone = _Zone({"bad.example.com.multi.surbl.org": ["127.0.0.8"]}, silent=True)
    m = make(zone)
    m.handleEvent(ev("bad.example.com"))
    m.handleEvent(ev("good.example.com"))
    zone.silent = ()
    m.finish()
    assert len(m.sent) == 2 and outcome(m)[0] == "ran"


def test_when_surbl_falls_silent_during_the_scan_the_rest_is_counted(make):
    zone = _Zone()
    m = make(zone)
    m.handleEvent(ev("a.example.com"))
    zone.silent = True
    for i in range(20):
        m.handleEvent(ev(f"n{i}.example.com"))
    m.finish()
    assert len(zone.asked) == 5                     # test, a, n0, test, and the test at the end
    assert outcome(m)[:2] == ("partial", "unreachable") and "20 of 21" in outcome(m)[2]


def test_a_single_name_without_an_answer_does_not_stop_the_others(make):
    zone = _Zone({"bad.example.com.multi.surbl.org": ["127.0.0.8"]}, silent=("odd.example.com.multi.surbl.org",))
    m = make(zone)
    m.handleEvent(ev("odd.example.com"))
    m.handleEvent(ev("bad.example.com"))
    m.finish()
    assert len(m.sent) == 2 and "1 of 2" in outcome(m)[2]


def test_a_network_that_redirects_plain_dns_is_named(make):
    zone = _Zone()
    m = make(zone)
    m.intercepted.return_value = True
    m.handleEvent(ev("a.example.com"))
    assert zone.asked == [] and outcome(m)[:2] == ("stopped", "unreachable") and "redirects plain DNS" in outcome(m)[2]


def test_a_direct_lookup_does_not_go_round_a_proxy(make):
    zone = _Zone()
    m = make(zone)
    m.sf.socksProxy = "socks5://127.0.0.1:9050"
    m.handleEvent(ev("a.example.com"))
    assert zone.asked == [] and "proxy" in outcome(m)[2]


def test_a_refusal_stops_the_module(make):
    m = make(_Zone({TEST: ["127.0.0.1"]}))
    m.handleEvent(ev("a.example.com"))
    assert m.errorState and not m.sent


# ------------------------------------------------------------------------------------------------ the scope guard

def test_surbl_is_not_an_active_module_and_stays_out_of_internal_scans():
    """It never contacts the target, and an internal scan leaves out every module of reach "public"."""
    assert "sfp_surbl" not in active_modules()
    assert sfp_surbl.module_type.contacts_third_party       # so the private-data rule of the scanner covers it
    assert apply_reach_rule({}, ["sfp_surbl"], internal=True)[0] == []


@pytest.mark.parametrize("data,kind", [("192.168.1.9", "IP_ADDRESS"), ("10.0.0.0/30", "NETBLOCK_OWNER"), ("nas.lan", "INTERNET_NAME"),
                                       ("nas", "INTERNET_NAME"), ("169.254.1.1", "AFFILIATE_IPADDR")])
def test_private_addresses_and_internal_names_are_never_sent(make, data, kind):
    zone = _Zone()
    m = make(zone)
    m.handleEvent(ev(data, kind))
    m.finish()
    assert set(zone.asked) <= {TEST} and not m.sent


# ------------------------------------------------------------------------------------------------ asking a zone's servers

NS_ZONE, NS_PARENT = "198.51.100.7", "198.51.100.1"


def reply(query, *answers, authority=(), aa=True, rcode=dns.rcode.NOERROR):
    r = dns.message.make_response(query)
    r.set_rcode(rcode)
    r.answer = [dns.rrset.from_text(*a) for a in answers]
    r.authority = [dns.rrset.from_text(*a) for a in authority]
    if aa:
        r.flags |= dns.flags.AA
    return r


@pytest.fixture
def zone(monkeypatch):
    """multi.surbl.org behind made-up servers; ``zone.sent`` lists (server, name) of every direct question."""
    known = {("surbl.org.", "NS"): ["ns.parent.example."], ("ns.parent.example.", "A"): [NS_PARENT],
             ("ns1.zone.example.", "A"): ["192.168.1.1", NS_ZONE]}

    class Resolver:
        def resolve(self, name, rdtype):
            name = str(name)
            if (name, rdtype) not in known:
                raise dns.resolver.NXDOMAIN
            return dns.rrset.from_text(name, 60, "IN", rdtype, *known[(name, rdtype)])
    monkeypatch.setattr(direct_dns, "scan_resolver", lambda timeout=None: Resolver())
    z = DirectZone("multi.surbl.org", "surbl.org")
    z.sent, z.known, z.answer = [], known, lambda q: reply(q, (q.question[0].name, 60, "IN", "A", "127.0.0.8"))

    def send(query, server, timeout):
        assert not query.flags & dns.flags.RD
        z.sent.append((server, str(query.question[0].name)))
        if server == NS_PARENT:
            return reply(query, authority=[("multi.surbl.org.", 60, "IN", "NS", "ns1.zone.example.")], aa=False)
        found = z.answer(query)
        if isinstance(found, Exception):
            raise found
        return found
    z._send = send
    return z


def test_the_zones_own_servers_are_found_and_asked(zone):
    assert zone.lookup("a.example.com.multi.surbl.org") == ["127.0.0.8"]
    assert zone.lookup("b.example.com.multi.surbl.org") == ["127.0.0.8"]
    assert zone.sent == [(NS_PARENT, "multi.surbl.org."), (NS_ZONE, "a.example.com.multi.surbl.org."),
                         (NS_ZONE, "b.example.com.multi.surbl.org.")]       # and never the private 192.168.1.1


def test_no_such_name_is_an_answer(zone):
    zone.answer = lambda q: reply(q, rcode=dns.rcode.NXDOMAIN)
    assert zone.lookup("a.example.com.multi.surbl.org") == []


@pytest.mark.parametrize("answer", [
    lambda q: dns.exception.Timeout(), lambda q: OSError("unreachable"), lambda q: reply(q, rcode=dns.rcode.REFUSED),
    lambda q: reply(q, (q.question[0].name, 60, "IN", "A", "127.0.0.8"), aa=False),         # a gateway's own answer
    lambda q: reply(q, rcode=dns.rcode.NXDOMAIN, aa=False)])
def test_anything_else_is_no_answer(zone, answer):
    zone.answer = answer
    with pytest.raises(NotAnswered):
        zone.lookup("a.example.com.multi.surbl.org")


def test_only_names_of_the_zone_can_be_asked(zone):
    with pytest.raises(ValueError):
        zone.lookup("www.example.com")
    assert zone.sent == []


def test_without_its_servers_there_is_no_answer(zone):
    zone.known.clear()
    with pytest.raises(NotAnswered):
        zone.lookup("a.example.com.multi.surbl.org")
