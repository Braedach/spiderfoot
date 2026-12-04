"""Spamhaus refuses the free zone through public resolvers (127.255.255.254): say what to do, and support a DQS key."""
from modules.sfp_spamhaus import sfp_spamhaus
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

KEY = "dqstestkey0123456789abcdef"


def _mod(**opts):
    sf = SpiderFoot({'_fetchtimeout': 5, '_useragent': 'SpiderFoot', '_internettlds': 'com'})
    m = sfp_spamhaus(); m.setup(sf, {})
    m.opts.update(opts)
    m.errors, m.lookups, m.out = [], [], []
    m.error = lambda msg, *a, **k: m.errors.append(msg)
    m.debug = lambda *a, **k: None
    m.checkForStop = lambda: False
    def rh(name, *a, **k):
        m.lookups.append(name); return m.answer
    m.resolve_host = rh
    m.notifyListeners = lambda e: m.out.append(e.eventType)
    m.__name__ = "sfp_spamhaus"
    return m


def _ev():
    root = SpiderFootEvent("ROOT", "x", "", None)
    return SpiderFootEvent("IP_ADDRESS", "203.0.113.9", "t", root)


def test_public_zone_without_key():
    m = _mod(); m.answer = ["127.255.255.254"]
    m.handleEvent(_ev())
    # rc.65: the scan first asks Spamhaus's own test entry, and stops there when Spamhaus refuses
    assert m.lookups == ["2.0.0.127.zen.spamhaus.org"]
    assert m.errorState is True and len(m.errors) == 1
    assert "DQS key" in m.errors[0] and "Nothing was checked" in m.errors[0]


def test_dqs_zone_with_key_and_key_not_in_messages():
    m = _mod(dqs_key=KEY); m.answer = ["127.255.255.254"]
    m.handleEvent(_ev())
    assert m.lookups == [f"2.0.0.127.{KEY}.zen.dq.spamhaus.net"]
    assert len(m.errors) == 1 and KEY not in m.errors[0]


def test_listed_ip_reported_through_dqs():
    m = _mod(dqs_key=KEY); m.answer = ["127.0.0.2"]
    m.handleEvent(_ev())
    assert "BLACKLISTED_IPADDR" in m.out and m.errors == []


def test_opts_match_descriptions():
    assert set(sfp_spamhaus.optdescs) == set(sfp_spamhaus.opts)
