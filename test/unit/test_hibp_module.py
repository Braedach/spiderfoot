"""HIBP module: free breach-of-this-website lookup, paid account and domain searches, v3 request details."""
from __future__ import annotations

import json

import pytest

from modules.sfp_haveibeenpwned import sfp_haveibeenpwned
from spiderfoot import SpiderFootEvent

BREACH = {"Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04", "PwnCount": 152445165,
          "DataClasses": ["Email addresses", "Passwords"], "IsVerified": True}


def _module(monkeypatch, answers, key="k", **opts):
    m = sfp_haveibeenpwned()
    m.__name__ = "sfp_haveibeenpwned"          # the module loader sets this
    m.opts = {"api_key": key, "domain_search": True, "stealer_logs": False, "stealer_website_logins": False,
              "_fetchtimeout": 5, "_useragent": "t", **opts}
    m.results, m.reported, m.errorState, m.noted_no_key = {}, set(), False, False
    m.stealer_access = None
    calls, out = [], []

    def fetch(url, headers=None, **kw):
        calls.append((url, headers or {}))
        for part, answer in answers.items():
            if part in url:
                code, body = answer.pop(0) if isinstance(answer, list) else answer
                return {"code": str(code), "content": json.dumps(body), "headers": {"retry-after": "3"}}
        return {"code": "404", "content": "", "headers": {}}

    monkeypatch.setattr(m, "fetch_url", fetch)
    monkeypatch.setattr(m, "notifyListeners", out.append)
    monkeypatch.setattr(m, "checkForStop", lambda: False)
    for name in ("info", "debug", "error"):
        monkeypatch.setattr(m, name, lambda *a, **k: None)
    sleeps = []
    monkeypatch.setattr("modules.sfp_haveibeenpwned.time.sleep", sleeps.append)
    return m, calls, out, sleeps


def _event(kind, data):
    root = SpiderFootEvent("ROOT", "example.com", "", "")
    return SpiderFootEvent(kind, data, "sfp_x", root)


def _by_type(out, kind):
    return [e.data for e in out if e.eventType == kind]


def test_without_a_key_the_website_breach_is_listed_and_nothing_else_is_asked(monkeypatch):
    m, calls, out, _ = _module(monkeypatch, {"/breaches?domain=": (200, [BREACH])}, key="")
    m.handleEvent(_event("DOMAIN_NAME", "adobe.com"))
    m.handleEvent(_event("EMAILADDR", "a@adobe.com"))
    assert len(calls) == 1 and "hibp-api-key" not in calls[0][1]
    assert "2013-10-04" in _by_type(out, "LEAKSITE_CONTENT")[0] and "Passwords" in _by_type(out, "LEAKSITE_CONTENT")[0]


def test_domain_search_reports_every_breached_address_once(monkeypatch):
    m, calls, out, _ = _module(monkeypatch, {
        "/breacheddomain/": (200, {"alice": ["Adobe", "Gawker"]}), "/breachedaccount/": (200, [BREACH])})
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    m.handleEvent(_event("EMAILADDR", "alice@example.com"))
    assert sorted(_by_type(out, "EMAILADDR_COMPROMISED")) == ["alice@example.com [Adobe]", "alice@example.com [Gawker]"]


def test_unverified_domain_is_not_an_error(monkeypatch):
    m, _, out, _ = _module(monkeypatch, {"/breacheddomain/": (403, {})})
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert out == [] and not m.errorState


def test_address_is_url_encoded_and_details_are_reported(monkeypatch):
    m, calls, out, _ = _module(monkeypatch, {"/breachedaccount/": (200, [BREACH])})
    m.handleEvent(_event("EMAILADDR", "a+b#c@example.com"))
    assert "/breachedaccount/a%2Bb%23c%40example.com?truncateResponse=false" in calls[0][0]
    assert _by_type(out, "EMAILADDR_COMPROMISED") == ["a+b#c@example.com [Adobe]"]
    assert "152,445,165" in _by_type(out, "RAW_RIR_DATA")[0]


def test_rate_limit_waits_as_told_then_retries(monkeypatch):
    m, _, out, sleeps = _module(monkeypatch, {"/breachedaccount/": [(429, {}), (200, [BREACH])]})
    m.handleEvent(_event("EMAILADDR", "a@example.com"))
    assert 3 in sleeps and _by_type(out, "EMAILADDR_COMPROMISED")


def test_rejected_key_stops_authenticated_requests(monkeypatch):
    m, calls, _, _ = _module(monkeypatch, {"/breachedaccount/": (401, {})})
    m.handleEvent(_event("EMAILADDR", "a@example.com"))
    m.handleEvent(_event("EMAILADDR", "b@example.com"))
    assert m.errorState and len(calls) == 1


def test_website_breach_list_alone_is_not_a_breach_check():
    from spiderfoot.agents.report_digest import build_digest
    row = (0, "Known breach of example.com (Have I Been Pwned): x", "sfp_haveibeenpwned", "h", "LEAKSITE_CONTENT",
           "ROOT", 100, 100, 0)
    d = build_digest([row], target="example.com", target_type="INTERNET_NAME")
    assert any("No breach or leak database" in line for line in d["not_tested"])


PRO = (200, {"SubscriptionName": "Pro 1", "IncludesStealerLogs": True})
CORE = (200, {"SubscriptionName": "Core 1", "IncludesStealerLogs": False})


def test_stealer_logs_list_each_address_and_captured_site(monkeypatch):
    m, calls, out, _ = _module(monkeypatch, {
        "/subscription/status": PRO,
        "/stealerLogsByEmailDomain/": (200, {"andy": ["netflix.com"], "jane": ["netflix.com", "spotify.com"]})},
        domain_search=False, stealer_logs=True)
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert sorted(_by_type(out, "EMAILADDR_COMPROMISED")) == [
        "andy@example.com [Stealer log: netflix.com]", "jane@example.com [Stealer log: netflix.com]",
        "jane@example.com [Stealer log: spotify.com]"]
    assert "jane@example.com: netflix.com, spotify.com" in _by_type(out, "RAW_RIR_DATA")[0]
    assert all("hibp-api-key" in h for _, h in calls[1:])
    assert not any("stealerLogsByWebsiteDomain" in u for u, _ in calls)


def test_plan_without_stealer_logs_asks_nothing_more(monkeypatch):
    m, calls, out, _ = _module(monkeypatch, {"/subscription/status": CORE},
                               domain_search=False, stealer_logs=True, stealer_website_logins=True)
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    m.handleEvent(_event("DOMAIN_NAME", "example.org"))
    assert not any("stealerLogs" in u for u, _ in calls)
    assert sum("/subscription/status" in u for u, _ in calls) == 1
    assert _by_type(out, "EMAILADDR_COMPROMISED") == [] and not m.errorState


def test_stealer_logs_for_an_unverified_domain_are_not_an_error(monkeypatch):
    m, _, out, _ = _module(monkeypatch, {"/subscription/status": PRO, "/stealerLogsByEmailDomain/": (403, {})},
                           domain_search=False, stealer_logs=True)
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert _by_type(out, "EMAILADDR_COMPROMISED") == [] and not m.errorState


def test_website_logins_are_listed_only_when_turned_on(monkeypatch):
    m, calls, out, _ = _module(monkeypatch, {
        "/subscription/status": PRO, "/stealerLogsByEmailDomain/": (404, {}),
        "/stealerLogsByWebsiteDomain/": (200, ["andy@gmail.com", "jane@gmail.com"])},
        domain_search=False, stealer_logs=True, stealer_website_logins=True)
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert sorted(_by_type(out, "EMAILADDR_COMPROMISED")) == [
        "andy@gmail.com [Stealer log: example.com login]", "jane@gmail.com [Stealer log: example.com login]"]
    assert "2 addresses whose logins to example.com" in _by_type(out, "RAW_RIR_DATA")[0]


def test_stealer_logs_need_a_key(monkeypatch):
    m, calls, _, _ = _module(monkeypatch, {"/breaches?domain=": (200, [])}, key="", stealer_logs=True)
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert len(calls) == 1 and "/breaches?domain=" in calls[0][0]


def test_rejected_key_on_status_stops_stealer_calls(monkeypatch):
    m, calls, _, _ = _module(monkeypatch, {"/subscription/status": (401, {})}, domain_search=False, stealer_logs=True)
    m.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert m.errorState and not any("stealerLogs" in u for u, _ in calls)
