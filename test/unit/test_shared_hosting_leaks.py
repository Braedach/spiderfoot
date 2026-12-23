"""Leak, paste and dark web searches leave out what they would find for an address shared with other sites."""
import pytest

from modules.sfp_intelx import sfp_intelx
from modules.sfp_leakix import sfp_leakix
from modules.sfp_onyphe import sfp_onyphe
from spiderfoot import SpiderFootEvent, cdn_ranges
from spiderfoot.sflib import SpiderFoot
from spiderfoot.target import SpiderFootTarget

SHARED, OWN = "192.0.2.10", "192.0.2.20"


def make_target(value="example.com", kind="INTERNET_NAME"):
    target = SpiderFootTarget(value, kind)
    target.sharedProviderLookup = lambda ip: "Squarespace" if ip == SHARED else None
    return target


def run(cls, answer, data, event_type="IP_ADDRESS", target=None):
    """The queries a module made and the events it sent for one input."""
    m = cls()
    m.__name__ = cls.__name__
    m.setup(SpiderFoot({"_fetchtimeout": 5}), {"api_key": "k", "base_url": "free.intelx.io", "delay": 0})
    m.setTarget(target or make_target())
    asked, events, said = [], [], []

    def query(*args):
        asked.append(args)
        return answer
    m.query = m.queryApi = query
    m.notifyListeners = events.append
    m.info = said.append
    m.checkForStop = lambda: False
    m.handleEvent(SpiderFootEvent(event_type, data, "sfp_x", None))
    return asked, events, said


@pytest.mark.parametrize("asn,name", [(53831, "Squarespace"), (58182, "Wix"), (2635, "Automattic (WordPress.com)")])
def test_site_builders_are_shared_networks(asn, name):
    assert cdn_ranges.knownCdnProvider(SHARED, {}, lambda ip: asn, {}) == name


def test_who_shares_an_address():
    target = make_target()
    assert target.sharedWith(SHARED) == "Squarespace"
    assert target.sharedWith(OWN) is None
    target.markIPShared(OWN)
    assert target.sharedWith(OWN) == "other sites"


def test_the_address_the_scan_was_started_for_is_searched():
    target = make_target(SHARED, "IP_ADDRESS")
    assert target.sharedWith(SHARED) is None
    assert run(sfp_intelx, [], SHARED, target=target)[0]


def test_intelx_does_not_search_a_shared_address():
    asked, events, said = run(sfp_intelx, [], SHARED)
    assert not asked and not events
    assert "Squarespace" in said[0] and SHARED in said[0]


@pytest.mark.parametrize("data,kind", [(OWN, "IP_ADDRESS"), ("www.example.com", "INTERNET_NAME"), ("bob@example.com", "EMAILADDR")])
def test_intelx_searches_everything_else(data, kind):
    assert run(sfp_intelx, [], data, kind)[0][0] == (data, "intelligent")


def test_onyphe_does_not_search_pastes_for_a_shared_address():
    searched = {args[0] for args in run(sfp_onyphe, None, SHARED)[0]}
    assert "pastries" not in searched and "geoloc" in searched
    assert "pastries" in {args[0] for args in run(sfp_onyphe, None, OWN)[0]}


def test_leakix_keeps_only_the_targets_leaks_on_a_shared_address():
    leaks = {"Leaks": [{"type": "mysql", "host": "", "data": "nobody's"}, {"type": "mysql", "host": "shop.other.test", "data": "other's"},
                       {"type": "web", "host": "www.example.com", "data": "target's"}]}

    def found(address):
        return [e.data for e in run(sfp_leakix, leaks, address)[1] if e.eventType == "LEAKSITE_CONTENT"]
    assert found(SHARED) == ["target's"]
    assert found(OWN) == ["nobody's", "other's", "target's"]
