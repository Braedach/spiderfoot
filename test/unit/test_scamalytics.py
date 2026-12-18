"""The Scamalytics module, with the service's answers mocked."""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from spiderfoot.scan.scan_profile import get_profile_manager

from test.unit.test_api_upgrades import _module

from spiderfoot import SpiderFootEvent

KEYS = {"api_username": "leon", "api_key": "k"}


def _answer(score=0, risk="low", proxy=None, extra=None, **info):
    return {"scamalytics": {"status": "ok", "ip": "203.0.113.9", "scamalytics_score": score,
                            "scamalytics_risk": risk, "scamalytics_isp": "Techoff Srv Limited",
                            "scamalytics_isp_score": 100, "scamalytics_isp_risk": "very high",
                            "scamalytics_url": "https://scamalytics.com/ip/203.0.113.9",
                            "scamalytics_proxy": proxy or {}, "credits": {"used": 1, "remaining": 4999}, **info},
            "external_datasources": extra or {}}


def _events(m, kind="IP_ADDRESS", data="203.0.113.9"):
    m.handleEvent(SpiderFootEvent(kind, data, "t", SpiderFootEvent("ROOT", "example.com", "", None)))
    return {e.eventType: e.data for e in m.events}


def test_a_high_score_is_reported_with_the_isp_risk():
    m = _module("sfp_scamalytics", [("200", _answer(score=75, risk="high"))], **KEYS)
    out = _events(m)
    assert out["MALICIOUS_IPADDR"].splitlines() == [
        "Scamalytics [203.0.113.9]", " - FRAUD SCORE: 75 (high)",
        " - ISP: Techoff Srv Limited, risk 100 (very high)", "<SFURL>https://scamalytics.com/ip/203.0.113.9</SFURL>"]
    assert "credits" not in out["RAW_RIR_DATA"]
    url = urlsplit(m.calls[0])
    assert url.netloc == "api11.scamalytics.com" and url.path == "/v3/leon"
    assert parse_qs(url.query) == {"key": ["k"], "ip": ["203.0.113.9"]}


def test_a_low_score_reports_nothing():
    m = _module("sfp_scamalytics", [("200", _answer(score=10))], **KEYS)
    assert _events(m) == {} and not m.errorState


def test_the_threshold_and_the_eu_node_are_options():
    m = _module("sfp_scamalytics", [("200", _answer(score=30, risk="medium"))], score_threshold=20, api_node="eu",
                **KEYS)
    assert "MALICIOUS_IPADDR" in _events(m)
    assert urlsplit(m.calls[0]).netloc == "api12.scamalytics.com"


def test_anonymisers_and_lists_are_reported():
    extra = {"x4bnet": {"is_tor": True}, "ipsum": {"ip_blacklisted": True, "num_blacklists": 7},
             "spamhaus_drop": {"ip_blacklisted": False}}
    m = _module("sfp_scamalytics", [("200", _answer(proxy={"is_vpn": True, "is_datacenter": True}, extra=extra))],
                **KEYS)
    out = _events(m)
    assert out["VPN_HOST"] == out["TOR_EXIT_NODE"] == "203.0.113.9"
    assert out["PROVIDER_HOSTING"] == "Techoff Srv Limited: 203.0.113.9"
    assert out["BLACKLISTED_IPADDR"] == "Scamalytics [203.0.113.9]: listed by ipsum (7 lists)"
    assert "PROXY_HOST" not in out and "MALICIOUS_IPADDR" not in out


def test_affiliates_are_skipped_unless_asked_for():
    off = _module("sfp_scamalytics", [("200", _answer(score=95))], **KEYS)
    assert _events(off, "AFFILIATE_IPADDR") == {} and off.calls == []
    on = _module("sfp_scamalytics", [("200", _answer(score=95, proxy={"is_vpn": True}))], check_affiliates=True,
                 **KEYS)
    out = _events(on, "AFFILIATE_IPADDR")
    assert "MALICIOUS_AFFILIATE_IPADDR" in out and "VPN_HOST" not in out


def test_a_refused_key_or_used_up_credits_stop_the_module():
    refused = _module("sfp_scamalytics", [("401", {"scamalytics": {"status": "error",
                                                                     "error": "Unauthorized: invalid API key"}})],
                      **KEYS)
    assert _events(refused) == {} and refused.errorState
    spent = _module("sfp_scamalytics", [("200", {"scamalytics": {"status": "error",
                                                                   "error": "Excess limit: credits exhausted"}})],
                    **KEYS)
    assert _events(spent) == {} and spent.errorState


def test_a_server_error_skips_only_that_address():
    m = _module("sfp_scamalytics", [("500", "")], **KEYS)
    assert _events(m) == {} and not m.errorState


def test_without_the_username_nothing_is_sent():
    m = _module("sfp_scamalytics", [("200", _answer(score=95))], api_key="k")
    assert _events(m) == {} and m.errorState and m.calls == []


def test_the_key_test_uses_test_mode():
    m = _module("sfp_scamalytics", [("200", _answer())], **KEYS)
    assert m.testApiKey().status == "ok"
    assert parse_qs(urlsplit(m.calls[0]).query)["test"] == ["1"]
    bad = _module("sfp_scamalytics", [("200", {"scamalytics": {"status": "error",
                                                                 "error": "Unauthorized: invalid API key"}})], **KEYS)
    assert bad.testApiKey().status == "refused"


def test_the_ip_address_search_offers_it():
    assert "sfp_scamalytics" in get_profile_manager().get("ip-address").optional_modules
