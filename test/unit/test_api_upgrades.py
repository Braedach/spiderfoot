"""Twilio Lookup v2, ipstack over HTTPS and Safe Browsing v5, with the services' answers mocked."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.sflib import SpiderFoot


def _module(name, answers, **opts):
    cls = getattr(__import__("modules." + name, fromlist=[name]), name)
    m = cls()
    m.__name__ = name
    m.setup(SpiderFoot({"_useragent": "t"}), {**opts, "_useragent": "t", "_fetchtimeout": 5})
    m.setTarget(SpiderFootTarget("example.com", "INTERNET_NAME"))
    m.calls, m.events = [], []
    queue = list(answers)

    def fetch(url, **kw):
        m.calls.append(url)
        code, body = queue.pop(0) if len(queue) > 1 else queue[0]
        return {"code": code, "content": body if isinstance(body, str) else json.dumps(body)}
    m.fetch_url = fetch
    m.notifyListeners = m.events.append
    return m


def _send(m, kind, data):
    m.handleEvent(SpiderFootEvent(kind, data, "t", SpiderFootEvent("ROOT", "example.com", "", None)))
    return {e.eventType: e.data for e in m.events}


TWILIO = {"api_key_account_sid": "AC1", "api_key_auth_token": "tok"}


def test_twilio_uses_lookup_v2_and_reads_the_caller_name():
    m = _module("sfp_twilio", [("200", {"valid": True, "caller_name": {"caller_name": "Acme Pty"}})], **TWILIO)
    out = _send(m, "PHONE_NUMBER", "+14155552671")
    assert m.calls == ["https://lookups.twilio.com/v2/PhoneNumbers/%2B14155552671?Fields=caller_name"]
    assert out["COMPANY_NAME"] == "Acme Pty"


def test_twilio_reports_nothing_for_an_invalid_number():
    m = _module("sfp_twilio", [("200", {"valid": False, "caller_name": None})], **TWILIO)
    assert _send(m, "PHONE_NUMBER", "+1000") == {}


def test_twilio_stops_on_a_refused_key():
    m = _module("sfp_twilio", [("401", {})], **TWILIO)
    assert _send(m, "PHONE_NUMBER", "+14155552671") == {} and m.errorState


def test_ipstack_uses_https():
    m = _module("sfp_ipstack", [("200", {"country_name": "Australia"})], api_key="k")
    assert _send(m, "IP_ADDRESS", "1.1.1.1")["GEOINFO"] == "Australia"
    assert m.calls == ["https://api.ipstack.com/1.1.1.1?access_key=k"]


RESTRICTED = {"success": False, "error": {"code": 105, "type": "https_access_restricted"}}


def test_ipstack_falls_back_to_http_only_when_the_plan_has_no_https():
    m = _module("sfp_ipstack", [("200", RESTRICTED), ("200", {"country_name": "Australia"})], api_key="k")
    assert _send(m, "IP_ADDRESS", "1.1.1.1")["GEOINFO"] == "Australia"
    assert [urlsplit(u).scheme for u in m.calls] == ["https", "http"]


def test_ipstack_does_not_fall_back_for_a_bad_key():
    m = _module("sfp_ipstack", [("401", {"success": False, "error": {"code": 101, "type": "invalid_access_key"}})],
                api_key="k")
    assert _send(m, "IP_ADDRESS", "1.1.1.1") == {} and m.errorState
    assert [urlsplit(u).scheme for u in m.calls] == ["https"]


def test_ipstack_key_test_accepts_a_key_on_a_plan_without_https():
    m = _module("sfp_ipstack", [("200", RESTRICTED), ("200", RESTRICTED), ("200", {"ip": "8.8.8.8"})], api_key="k")
    assert m.testApiKey().status == "ok"
    assert urlsplit(m.calls[-1]).scheme == "http"


def test_safebrowsing_uses_v5_and_reports_a_listed_host():
    listed = {"threats": [{"url": "http://bad.test/", "threatTypes": ["MALWARE"]}], "cacheDuration": "300s"}
    m = _module("sfp_googlesafebrowsing", [("200", listed)], api_key="k")
    out = _send(m, "INTERNET_NAME", "bad.test")
    url = urlsplit(m.calls[0])
    assert url.path == "/v5/urls:search"
    assert parse_qs(url.query) == {"urls": ["http://bad.test/"], "alt": ["json"], "key": ["k"]}
    assert out["MALICIOUS_INTERNET_NAME"] == "Google SafeBrowsing [bad.test]" and "MALWARE" in out["RAW_RIR_DATA"]


def test_safebrowsing_brackets_an_ipv6_address():
    m = _module("sfp_googlesafebrowsing", [("200", {})], api_key="k")
    _send(m, "IP_ADDRESS", "2001:db8::1")
    assert parse_qs(urlsplit(m.calls[0]).query)["urls"] == ["http://[2001:db8::1]/"]


def test_safebrowsing_reports_nothing_for_a_clean_host_and_stops_on_a_refused_key():
    clean = _module("sfp_googlesafebrowsing", [("200", {"cacheDuration": "300s"})], api_key="k")
    assert _send(clean, "INTERNET_NAME", "example.com") == {} and not clean.errorState
    refused = _module("sfp_googlesafebrowsing", [("400", {"error": {}})], api_key="k")
    assert _send(refused, "INTERNET_NAME", "example.com") == {} and refused.errorState
