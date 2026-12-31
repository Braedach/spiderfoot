"""The four modules ported from the fork review: CVE exploitation, PhishStats, RansomLook and email spoofing."""
from __future__ import annotations

import json
from unittest.mock import MagicMock

import dns.resolver
import pytest

from modules.sfp_cve_kev_epss import parse_kev, sfp_cve_kev_epss
from modules.sfp_mail_spoofing import dmarc_problem, sfp_mail_spoofing, spf_problem
from modules.sfp_phishstats import sfp_phishstats
from modules.sfp_ransomlook import parse_posts, sfp_ransomlook
from spiderfoot import SpiderFootEvent
from spiderfoot.scan import module_outcomes
from spiderfoot.sflib import SpiderFoot


def module(cls, replies, **opts):
    """A module whose requests are answered by ``replies(url)`` and whose cache is a dictionary."""
    m = cls()
    options = {"_fetchtimeout": 5, "_useragent": "test", "delay": 0, **opts}
    m.setup(SpiderFoot(options), options)
    kept = {}
    m.sf.cacheGet = lambda label, hours: kept.get(label)
    m.sf.cachePut = kept.__setitem__
    m.fetch_url = MagicMock(side_effect=lambda url, **kw: replies(url))
    m.notifyListeners = MagicMock()
    m.getTarget = MagicMock(return_value=None)
    return m


def ok(body):
    return {"code": "200", "content": body if isinstance(body, str) else json.dumps(body), "headers": {}}


def event(kind, data, module_name="test"):
    return SpiderFootEvent(kind, data, module_name, SpiderFootEvent("ROOT", "example.com", "", None))


def reported(m, kind=None):
    events = [c.args[0] for c in m.notifyListeners.call_args_list]
    return [e.data for e in events if e.eventType == kind] if kind else [e.eventType for e in events]


# --- CVE exploitation -------------------------------------------------------------------------------------------------

KEV = {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}]
       + [{"cveID": f"CVE-2000-{n}", "dateAdded": "2022-01-01"} for n in range(1000, 1600)]}


def cve_replies(scores, kev=ok(KEV)):
    def reply(url):
        if "known_exploited" in url:
            return kev
        wanted = url.split("cve=")[1].split(",")
        return ok({"data": [{"cve": c, "epss": scores[c], "percentile": "0.9"} for c in wanted if c in scores]})
    return reply


def test_an_exploited_cve_is_a_finding_and_a_quiet_one_is_not():
    m = module(sfp_cve_kev_epss, cve_replies({"CVE-2021-44228": "0.999", "CVE-2019-0001": "0.02"}))
    m.handleEvent(event("VULNERABILITY_CVE_CRITICAL", "CVE-2021-44228\nScore: 10"))
    m.handleEvent(event("VULNERABILITY_CVE_LOW", "cve-2019-0001 and CVE-2019-0001 again"))
    [finding] = reported(m, "VULNERABILITY_GENERAL")
    assert "known to be exploited" in finding and "ransomware" in finding and "99.9%" in finding
    [quiet] = reported(m, "RAW_RIR_DATA")
    assert "CVE-2019-0001: not in CISA's list" in quiet and "2.0%" in quiet


def test_a_likely_cve_is_a_finding_and_its_score_is_kept():
    m = module(sfp_cve_kev_epss, cve_replies({"CVE-2019-0002": "0.6"}))
    m.handleEvent(event("VULNERABILITY_GENERAL", "CVE-2019-0002"))
    assert reported(m) == ["VULNERABILITY_GENERAL"]
    asked = m.fetch_url.call_count
    assert m.epss(["CVE-2019-0002"]) == {"CVE-2019-0002": (0.6, 0.9)} and m.fetch_url.call_count == asked


def test_its_own_findings_are_not_read_again():
    m = module(sfp_cve_kev_epss, cve_replies({}))
    m.handleEvent(event("VULNERABILITY_GENERAL", "CVE-2021-44228", "sfp_cve_kev_epss"))
    assert not m.fetch_url.called and not reported(m)


def test_unreadable_sources_are_named_not_read_as_clean():
    m = module(sfp_cve_kev_epss, lambda url: {"code": "500", "content": "<html>", "headers": {}})
    m.handleEvent(event("VULNERABILITY_CVE_HIGH", "CVE-2021-44228"))
    assert not reported(m)
    said = module_outcomes.outcome("sfp_cve_kev_epss", m)["detail"]
    assert "EPSS" in said and "exploited flaws" in said


def test_a_reply_that_is_not_the_catalogue_reads_as_nothing():
    for text in ("", "<html>", "[]", '{"vulnerabilities": null}', '{"vulnerabilities": [1, {}]}'):
        assert parse_kev(text) == set()


# --- RansomLook -------------------------------------------------------------------------------------------------------

POSTS = [{"post_title": "example.com.au", "group_name": "akira", "discovered": "2026-12-01 10:00:00"},
         {"post_title": "www.shop.acme.com", "group_name": "play", "discovered": "2024-01-01 10:00:00"},
         {"post_title": "Acme Pty Ltd", "group_name": "inc ransom", "discovered": "2026-12-02 10:00:00"},
         {"post_title": "Community Bank of Comoros", "group_name": "x", "discovered": "2026-12-02"}] + [
         {"post_title": f"victim{n}.net", "group_name": "g", "discovered": "2023-01-01"} for n in range(1100)]


@pytest.mark.parametrize("data, kind, groups", [
    ("example.com.au", "DOMAIN_NAME", ["akira"]),
    ("acme.com", "DOMAIN_NAME", ["play"]),                 # a listed subdomain of the target
    ("ACME Limited", "COMPANY_NAME", ["inc ransom"]),
    ("other.com.au", "DOMAIN_NAME", []),                   # "com" in another title is no match
    ("notacme.com", "DOMAIN_NAME", []),
])
def test_a_listing_must_be_about_the_target(data, kind, groups):
    m = module(sfp_ransomlook, lambda url: ok(POSTS))
    m.handleEvent(event(kind, data))
    found = reported(m, "DARKNET_MENTION_CONTENT")
    assert [f.split("leak site of ")[1].split("\n")[0] for f in found] == groups
    assert data.lower() not in m.fetch_url.call_args.args[0].lower()       # the name is not sent out


def test_old_listings_can_be_left_out_and_suppliers_are_checked():
    m = module(sfp_ransomlook, lambda url: ok(POSTS), suppliers="acme.com", max_age_days=36500000)
    m.handleEvent(event("DOMAIN_NAME", "nothing.example"))
    assert len(reported(m, "DARKNET_MENTION_CONTENT")) == 1 and m.fetch_url.call_count == 1


def test_a_list_that_cannot_be_read_stops_the_module_and_says_so():
    m = module(sfp_ransomlook, lambda url: ok("<html>Just a moment</html>"))
    m.handleEvent(event("DOMAIN_NAME", "example.com.au"))
    assert m.errorState and not reported(m)
    assert "nothing was compared" in module_outcomes.outcome("sfp_ransomlook", m)["detail"]
    assert parse_posts("null") == set()


# --- PhishStats -------------------------------------------------------------------------------------------------------

PAGES = [{"url": "https://login.example.com/x", "date": "2026-12-01T00:00:00Z"},
         {"url": "https://example.com.evil.test/y", "date": "2026-11-01T00:00:00Z"},
         {"url": "https://bad.test/?u=a@example.com", "date": "2026-10-01T00:00:00Z"}]


def test_pages_on_the_domain_are_told_from_pages_that_name_it():
    m = module(sfp_phishstats, lambda url: ok(PAGES))
    m.handleEvent(event("DOMAIN_NAME", "example.com"))
    [own] = reported(m, "MALICIOUS_INTERNET_NAME")
    assert "login.example.com" in own and "evil.test" not in own
    others = reported(m, "MALICIOUS_AFFILIATE_INTERNET_NAME")
    assert [o.split("[")[1].split("]")[0] for o in others] == ["example.com.evil.test", "bad.test"]


def test_an_address_is_looked_up_once_and_affiliates_only_when_asked():
    m = module(sfp_phishstats, lambda url: ok(PAGES[:1]), api_key="k")
    m.handleEvent(event("IP_ADDRESS", "192.0.2.1"))
    m.handleEvent(event("IP_ADDRESS", "192.0.2.1"))
    m.handleEvent(event("AFFILIATE_IPADDR", "192.0.2.2"))
    assert m.fetch_url.call_count == 1 and reported(m)[1:] == ["MALICIOUS_IPADDR", "BLACKLISTED_IPADDR"]


@pytest.mark.parametrize("code", ["402", "429", "403"])
def test_a_limit_stops_the_module_and_is_named(code):
    m = module(sfp_phishstats, lambda url: {"code": code, "content": "", "headers": {}})
    m.handleEvent(event("IP_ADDRESS", "192.0.2.1"))
    m.handleEvent(event("IP_ADDRESS", "192.0.2.3"))
    assert m.errorState and m.fetch_url.call_count == 1 and not reported(m)
    assert "not checked" in module_outcomes.outcome("sfp_phishstats", m)["detail"]


@pytest.mark.parametrize("body", ["<html>", '{"a": 1}', ""])
def test_an_odd_answer_is_not_read_as_clean(body):
    m = module(sfp_phishstats, lambda url: ok(body))
    m.handleEvent(event("IP_ADDRESS", "192.0.2.1"))
    assert not reported(m) and "no usable answer" in module_outcomes.outcome("sfp_phishstats", m)["detail"]


# --- email spoofing ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("records, wrong", [
    ([], "no SPF record"), (["v=spf1 +all"], "+all"), (["v=spf1 ?all"], "?all"), (["v=spf1 a", "v=spf1 -all"], "2 SPF"),
    (["v=spf1 mx"], 'no "all"'), (["v=spf1 mx -all"], ""), (["v=spf1 ~all"], ""), (["v=spf1 redirect=_spf.x.test"], ""),
])
def test_spf(records, wrong):
    assert (wrong in spf_problem(records)) if wrong else spf_problem(records) == ""


@pytest.mark.parametrize("records, wrong", [
    ([], "no DMARC"), (["v=DMARC1; p=none"], "p=none"), (["v=DMARC1"], "no valid policy"),
    (["v=DMARC1; p=reject; pct=10"], "10%"), (["v=DMARC1; p=quarantine"], ""), (["v=DMARC1;p=reject"], ""),
])
def test_dmarc(records, wrong):
    assert (wrong in dmarc_problem(records)) if wrong else dmarc_problem(records) == ""


def spoof_module(zone, **opts):
    m = module(sfp_mail_spoofing, lambda url: None, **opts)

    def txt(name):
        if isinstance(zone.get(name), Exception):
            m.noteGap(name, f"{name} not looked up")
            return None
        return zone.get(name, [])
    m.txt = txt
    return m


def test_a_domain_without_protection():
    m = spoof_module({})
    m.handleEvent(event("DOMAIN_NAME", "example.com"))
    assert [f.split(": ", 1)[1][:11] for f in reported(m, "VULNERABILITY_GENERAL")] == ["no SPF reco", "no DMARC re"]
    assert "none found" in reported(m, "RAW_DNS_RECORDS")[0]


def test_a_protected_domain_has_no_finding():
    m = spoof_module({"example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1; p=reject"],
                      "google._domainkey.example.com": ["v=DKIM1; p=abc"]})
    m.handleEvent(event("DOMAIN_NAME", "example.com"))
    assert not reported(m, "VULNERABILITY_GENERAL") and "google" in reported(m, "RAW_DNS_RECORDS")[0]


def test_a_lookup_that_fails_is_not_a_missing_record(monkeypatch):
    m = module(sfp_mail_spoofing, lambda url: None, dkim=False)
    resolver = MagicMock()
    resolver.resolve.side_effect = dns.resolver.NoNameservers()
    monkeypatch.setattr("modules.sfp_mail_spoofing.scan_resolver", lambda timeout=None: resolver)
    monkeypatch.setattr("time.sleep", lambda s: None)
    m.handleEvent(event("DOMAIN_NAME", "example.com"))
    assert not reported(m) and "not judged" in module_outcomes.outcome("sfp_mail_spoofing", m)["detail"]
    resolver.resolve.side_effect = dns.resolver.NoAnswer()
    assert m.txt("example.org") == []


@pytest.mark.parametrize("cls", [sfp_cve_kev_epss, sfp_phishstats, sfp_ransomlook, sfp_mail_spoofing])
def test_every_option_is_described(cls):
    assert set(cls.opts) == set(cls.optdescs)
