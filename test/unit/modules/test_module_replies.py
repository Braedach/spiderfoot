"""Modules must survive replies they were not written for, and use the addresses their services have today."""

from __future__ import annotations

import importlib
import json
import urllib.parse

import pytest

from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.plugins.json_reply import json_object, json_records
from spiderfoot.sflib import SpiderFoot

SETTINGS = {"_fetchtimeout": 5, "_useragent": "UA", "_internettlds": ["com", "test"], "_genericusers": "info,admin",
            "_dnsserver": ""}
DATA = {"IP_ADDRESS": "192.0.2.10", "DOMAIN_NAME": "example.com", "INTERNET_NAME": "www.example.com",
        "EMAILADDR": "bob@example.com", "PHONE_NUMBER": "+61893211234", "USERNAME": "bob", "NETBLOCK_OWNER": "192.0.2.0/30",
        "ETHEREUM_ADDRESS": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
        "COMPANY_NAME": "Acme Pty Ltd", "HUMAN_NAME": "Pat Example"}


def run(name, event_type, replies, **opts):
    """Run a module on one event. `replies` is one reply for every request, or a function of the request's address."""
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    m = cls()
    m.__name__ = name
    filled = {k: "key" if v == "" else v for k, v in cls.opts.items()}
    m.setup(SpiderFoot(dict(SETTINGS)), {**SETTINGS, **filled, "delay": 0, "pause": 0, **opts})
    m.setTarget(SpiderFootTarget("example.com", "INTERNET_NAME"))
    m.events, m.errors, m.requests = [], [], []
    m.notifyListeners = m.events.append
    m.error = lambda text, *a: m.errors.append(text)
    m.checkForStop = lambda: False
    m.resolve_host = m.resolve_host6 = lambda h: []

    def fetch(url, **kwargs):
        m.requests.append((url, kwargs))
        reply = replies(url, kwargs) if callable(replies) else replies
        if isinstance(reply, dict) and "code" in reply and "content" in reply:
            return reply
        return {"code": "200", "content": reply if isinstance(reply, str) else json.dumps(reply), "headers": {}}

    m.fetch_url = m.sf.fetchUrl = fetch
    m.handleEvent(SpiderFootEvent(event_type, DATA[event_type], "test", SpiderFootEvent("ROOT", "example.com", "", "")))
    return m


def found(m, event_type):
    return [e.data for e in m.events if e.eventType == event_type]


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)


def test_reply_readers():
    assert json_object("null") == json_object("[]") == {} and json_object('{"a": 1}') == {"a": 1}
    assert json_records("null") == [] and json_records('[{"a": 1}, 2, null]') == [{"a": 1}]
    for text, read in (("[1]", json_object), ('"x"', json_object), ('{"a": 1}', json_records), ("<html>", json_object)):
        with pytest.raises(json.JSONDecodeError):
            read(text)


MODULES = [("alienvault", "INTERNET_NAME"), ("alienvault", "IP_ADDRESS"), ("intelx", "INTERNET_NAME"),
           ("stackoverflow", "DOMAIN_NAME"), ("whatcms", "DOMAIN_NAME"), ("neutrinoapi", "IP_ADDRESS"),
           ("greynoise_community", "IP_ADDRESS"), ("greynoise", "IP_ADDRESS"), ("circllu", "IP_ADDRESS"),
           ("certspotter", "DOMAIN_NAME"), ("crt", "DOMAIN_NAME"), ("deepinfo", "INTERNET_NAME"),
           ("etherscan", "ETHEREUM_ADDRESS"), ("fraudguard", "IP_ADDRESS"), ("grayhatwarfare", "DOMAIN_NAME"),
           ("hunter", "DOMAIN_NAME"), ("keybase", "USERNAME"), ("koodous", "DOMAIN_NAME"), ("onyphe", "IP_ADDRESS"),
           ("ripe", "IP_ADDRESS"), ("sociallinks", "EMAILADDR"), ("spur", "IP_ADDRESS"), ("validin", "DOMAIN_NAME"),
           ("whoisxmlapi", "DOMAIN_NAME"), ("seon", "EMAILADDR"), ("seon", "PHONE_NUMBER"), ("snov", "DOMAIN_NAME"),
           ("zoomeye", "DOMAIN_NAME"), ("grep_app", "DOMAIN_NAME"), ("shodan", "IP_ADDRESS"), ("phishstats", "IP_ADDRESS"), ("phishstats", "DOMAIN_NAME"),
           ("ransomlook", "DOMAIN_NAME"), ("sec_edgar", "COMPANY_NAME"), ("brokercheck", "COMPANY_NAME"),
           ("brokercheck", "HUMAN_NAME")]
ODD = {
    "no answer": {"code": None, "content": None},
    "server error": {"code": "500", "content": "<html>error</html>"},
    "html": "<html>Just a moment...</html>",
    "null": "null", "empty list": "[]", "empty object": "{}", "list": "[1, null]", "text": '"no"', "empty": "",
    "null fields": {"error": "bad", "data": None, "results": None, "result": None, "message": "x", "success": False,
                    "status": "error", "records": None},
}


@pytest.mark.parametrize("name,event_type", MODULES)
@pytest.mark.parametrize("reply", ODD.values(), ids=ODD.keys())
def test_an_odd_reply_does_not_raise_and_finds_nothing(name, event_type, reply):
    m = run(f"sfp_{name}", event_type, reply)
    assert not [e for e in m.events if e.eventType not in ("RAW_RIR_DATA",)]


def test_intelx_keeps_a_paste_without_an_address_of_its_own():
    def reply(url, kw):
        if "result" not in url:
            return {"status": 0, "id": "1"}
        return {"status": 1, "records": [
            {"added": "2100-01-01T00:00:00Z", "bucket": "pastes", "systemid": "abc", "keyvalues": []},
            {"added": "2100-01-01T00:00:00Z", "bucket": "pastes", "systemid": "def", "keyvalues": None},
            {"added": "2100-01-01T00:00:00Z", "bucket": "pastes", "systemid": "x", "keyvalues": [{"value": "https://p.test/1"}]}]}
    m = run("sfp_intelx", "EMAILADDR", reply, base_url="2.intelx.io")
    assert found(m, "LEAKSITE_URL") == ["https://intelx.io/?did=abc", "https://intelx.io/?did=def", "https://p.test/1"]


def test_stackoverflow_reads_addresses_in_the_text():
    def reply(url, kw):
        if "excerpts" in url:
            return {"items": [{"body": "ping 93.184.216.34 or 2606:2800:220:1::5 now", "excerpt": "", "question_id": 7}]}
        return {"items": [{"owner": {"display_name": "jane"}}]}
    m = run("sfp_stackoverflow", "DOMAIN_NAME", reply)
    assert found(m, "AFFILIATE_IPADDR") == ["93.184.216.34"] and found(m, "USERNAME") == ["jane"]
    assert found(m, "AFFILIATE_IPV6_ADDRESS") == ["2606:2800:220:1::5"]


def test_phishtank_skips_a_line_it_cannot_read():
    from modules.sfp_phishtank import sfp_phishtank
    text = 'phish_id,url,detail\n12,http://bad.example/x,d\n<html>\nbroken\n13,"http://worse.example/y,z",d\n'
    assert sfp_phishtank().parseBlacklist(text) == [["12", "bad.example"], ["13", "worse.example"]]


def test_neutrinoapi_still_asks_the_blocklist_when_there_is_no_location():
    def reply(url, kw):
        return {"is-listed": True} if "blocklist" in url else {}
    m = run("sfp_neutrinoapi", "IP_ADDRESS", reply)
    assert found(m, "MALICIOUS_IPADDR") and not found(m, "GEOINFO")


def test_greynoise_community_does_not_take_netblocks():
    from modules.sfp_greynoise_community import sfp_greynoise_community as cls
    assert set(cls().watchedEvents()) == {"IP_ADDRESS", "AFFILIATE_IPADDR"}
    m = run("sfp_greynoise_community", "IP_ADDRESS", {"noise": True, "classification": "malicious", "last_seen": "2100-01-01"})
    assert found(m, "MALICIOUS_IPADDR")


def test_crt_reports_certificates_it_could_not_download_once():
    def reply(url, kw):
        if "output=json" in url:
            return [{"id": n, "name_value": f"h{n}.example.com"} for n in range(1, 4)]
        return "<html>busy</html>"
    m = run("sfp_crt", "DOMAIN_NAME", reply, fetchcerts=True, verify=False)
    assert len(m.errors) == 1 and "3 of 3 certificates" in m.errors[0]
    assert not found(m, "SSL_CERTIFICATE_RAW")


def test_grep_app_reads_the_total_from_hits():
    snippet = "see <mark>http://www.example.com/a</mark>"
    m = run("sfp_grep_app", "DOMAIN_NAME", {"facets": {"lang": {}}, "hits": {"total": 11, "hits": [{"content": {"snippet": snippet}}]}})
    assert len(m.requests) == 2 and found(m, "LINKED_URL_INTERNAL") == ["http://www.example.com/a"]


def test_seon_posts_the_address_and_reads_the_current_reply():
    m = run("sfp_seon", "EMAILADDR", {"success": True, "error": {}, "data": {
        "risk_scores": {"global_network_score": 91.5}, "email_details": {"deliverable": False},
        "email_domain_details": {"disposable": True}, "breach_details": {"breaches": [{"name": "Site"}]},
        "account_aggregates": {"personal": {"total_registration": 2, "social_media": {"registered": 2, "checked": 9}}}}})
    url, kw = m.requests[0]
    assert url.endswith("/email-api/v3") and json.loads(kw["postData"]) == {"email": "bob@example.com"}
    assert found(m, "MALICIOUS_EMAILADDR") and found(m, "EMAILADDR_UNDELIVERABLE") and found(m, "EMAILADDR_DISPOSABLE")
    assert found(m, "EMAILADDR_COMPROMISED") == ["bob@example.com [Site]"]
    assert "social media (2)" in found(m, "RAW_RIR_DATA")[0]

    m = run("sfp_seon", "PHONE_NUMBER", {"success": True, "data": {"provider_carrier_details": {"carrier": "Telstra", "type": "mobile"}}})
    assert m.requests[0][0].endswith("/phone-api/v2") and found(m, "PROVIDER_TELCO") == ["Telstra"]
    assert found(m, "PHONE_NUMBER_TYPE") == ["mobile"]


def test_snov_waits_for_the_search_and_follows_the_pages():
    polls = []

    def reply(url, kw):
        if "access_token" in url:
            return {"access_token": "T"}
        if url.endswith("/start"):
            after = urllib.parse.parse_qs(kw["postData"]).get("next", [""])[0]
            return {"data": [], "meta": {"task_hash": "p2" if after else "p1"}}
        polls.append(url)
        if len(polls) == 1:
            return {"status": "in_progress", "data": []}
        first = url.endswith("p1")
        return {"status": "completed", "data": [{"email": f"{'a' if first else 'info'}@example.com"}],
                "meta": {"next": "n" if first else ""}}
    m = run("sfp_snov", "DOMAIN_NAME", reply)
    assert found(m, "EMAILADDR") == ["a@example.com"] and found(m, "EMAILADDR_GENERIC") == ["info@example.com"]
    assert len(polls) == 3 and m.requests[1][1]["headers"]["Authorization"] == "Bearer T"
    assert "client_secret" not in m.requests[0][0]


@pytest.mark.parametrize("name", ["sfp_binaryedge"])
def test_a_closed_service_says_so(name):
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    assert cls.service_closed and cls.meta["summary"].startswith("No longer available.")


def test_zoomeye_keeps_names_not_confirmed_as_the_targets_apart():
    records = [{"hostname": "www.example.com", "ip": "192.0.2.1"}, {"hostname": "Shop.Other.test", "ip": "192.0.2.2"}]
    m = run("sfp_zoomeye", "DOMAIN_NAME", {"code": 60000, "total": 2, "data": records})
    assert found(m, "INTERNET_NAME") == ["www.example.com"]
    assert found(m, "AFFILIATE_INTERNET_NAME") == ["shop.other.test"]
    assert found(m, "RAW_RIR_DATA") == [str(r) for r in records]

    records = [{"domain": "example.com", "ip": "192.0.2.10"}, {"domain": "other.test", "ip": "192.0.2.10"}]
    m = run("sfp_zoomeye", "IP_ADDRESS", {"code": 60000, "total": 2, "data": records})
    assert found(m, "DOMAIN_NAME") == ["example.com"] and found(m, "CO_HOSTED_SITE") == ["other.test"]
