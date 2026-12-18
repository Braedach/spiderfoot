"""The Ransomware.live module, with the service's answers mocked."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

from spiderfoot import SpiderFootEvent

from test.unit.test_api_upgrades import _module

KEY = {"api_key": "k"}


def _victim(name="example.com", group="akira", website="www.example.com", discovered="2026-11-02 10:15:00.000",
            published="2026-10-30 00:00:00.000", **more):
    return {"post_title": name, "group_name": group, "website": website, "discovered": discovered,
            "published": published, "country": "AU", "activity": "Manufacturing",
            "infostealer": {"employees": 3}, **more}


def _answer(*victims):
    return {"client": "leon@example.com", "count": len(victims), "victims": list(victims)}


def _send(m, kind="DOMAIN_NAME", data="example.com"):
    m.handleEvent(SpiderFootEvent(kind, data, "t", SpiderFootEvent("ROOT", "example.com", "", None)))
    return [e for e in m.events if e.eventType == "DARKNET_MENTION_CONTENT"]


def _with_headers(m):
    fetch, m.headers = m.fetch_url, []

    def spy(url, **kw):
        m.headers.append(kw.get("headers"))
        return fetch(url, **kw)
    m.fetch_url = spy
    return m


def test_a_listing_of_the_target_domain_is_reported_with_group_and_dates():
    m = _with_headers(_module("sfp_ransomware_live", [("200", _answer(_victim()))], **KEY))
    out = _send(m)
    assert len(out) == 1
    assert out[0].data.splitlines() == [
        "Ransomware.live: example.com is listed on the leak site of akira",
        " - Matched: target example.com",
        " - Listing seen: 2026-11-02 10:15:00.000",
        " - Attack date given: 2026-10-30 00:00:00.000",
        " - Website: www.example.com", " - Country: AU", " - Sector: Manufacturing",
        "<SFURL>https://www.ransomware.live/group/akira</SFURL>", "Source: Ransomware.live"]
    url = urlsplit(m.calls[0])
    assert url.netloc == "api-pro.ransomware.live" and url.path == "/victims/search"
    assert parse_qs(url.query) == {"q": ["example.com"]}
    assert m.headers[0]["X-API-KEY"] == "k"
    raw = next(e for e in m.events if e.eventType == "RAW_RIR_DATA").data
    assert "infostealer" not in raw and "akira" in raw


def test_listings_that_only_contain_the_name_are_left_out():
    m = _module("sfp_ransomware_live", [("200", _answer(
        _victim(name="notexample.com", website="notexample.com"),
        _victim(name="Example Holdings", website="example.com.au"),
        _victim(name="shop.example.com", website=""),
    ))], **KEY)
    out = _send(m)
    assert [e.data.splitlines()[0] for e in out] == [
        "Ransomware.live: shop.example.com is listed on the leak site of akira"]


def test_company_names_match_without_legal_forms_and_case():
    m = _module("sfp_ransomware_live", [("200", _answer(_victim(name="ACME Pty. Ltd", website=""),
                                                        _victim(name="Acme Logistics", website="")))], **KEY)
    out = _send(m, "COMPANY_NAME", "Acme Pty Ltd")
    assert len(out) == 1 and "ACME Pty. Ltd" in out[0].data
    assert parse_qs(urlsplit(m.calls[0]).query) == {"q": ["Acme Pty Ltd"]}


def test_suppliers_are_checked_once_per_scan():
    m = _module("sfp_ransomware_live", [("200", _answer(_victim(name="supplier.net", website="supplier.net"))),
                                        ("200", _answer()), ("200", _answer())],
                suppliers="supplier.net, Widget Co", **KEY)
    out = _send(m)
    _send(m, "COMPANY_NAME", "Example Corp")
    queries = [parse_qs(urlsplit(u).query)["q"][0] for u in m.calls]
    assert queries == ["supplier.net", "Widget Co", "example.com", "Example Corp"]
    assert len(out) == 1 and " - Matched: supplier supplier.net" in out[0].data.splitlines()


def test_each_name_is_looked_up_once_and_host_names_only_for_the_target():
    m = _module("sfp_ransomware_live", [("200", _answer())], **KEY)
    _send(m, "INTERNET_NAME", "www.example.com")
    _send(m, "INTERNET_NAME", "example.com")
    _send(m, "DOMAIN_NAME", "example.com")
    assert len(m.calls) == 1


def test_affiliates_are_skipped_unless_asked_for():
    off = _module("sfp_ransomware_live", [("200", _answer(_victim(name="partner.org", website="partner.org")))],
                  **KEY)
    assert _send(off, "AFFILIATE_DOMAIN_NAME", "partner.org") == [] and off.calls == []
    on = _module("sfp_ransomware_live", [("200", _answer(_victim(name="partner.org", website="partner.org")))],
                 check_affiliates=True, **KEY)
    out = _send(on, "AFFILIATE_DOMAIN_NAME", "partner.org")
    assert len(out) == 1 and " - Matched: affiliate partner.org" in out[0].data


def test_old_listings_can_be_left_out():
    old = (datetime.now(timezone.utc) - timedelta(days=400)).strftime("%Y-%m-%d %H:%M:%S.000")
    new = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S.000")
    m = _module("sfp_ransomware_live", [("200", _answer(_victim(group="lockbit3", discovered=old, published=old),
                                                        _victim(group="qilin", discovered=new, published=new)))],
                max_age_days=365, **KEY)
    out = _send(m)
    assert len(out) == 1 and "qilin" in out[0].data


def test_the_modern_field_names_and_a_permalink_are_read_too():
    record = {"victim": "example.com", "group": "play", "attackdate": "2026-12-01", "discovered": "2026-12-01",
              "website": "example.com", "permalink": "https://www.ransomware.live/id/ZXhhbXBsZS5jb21AcGxheQ=="}
    m = _module("sfp_ransomware_live", [("200", [record])], **KEY)
    lines = _send(m)[0].data.splitlines()
    assert lines[0] == "Ransomware.live: example.com is listed on the leak site of play"
    assert " - Attack date given: 2026-12-01" not in lines
    assert "<SFURL>https://www.ransomware.live/id/ZXhhbXBsZS5jb21AcGxheQ==</SFURL>" in lines


def test_a_refused_key_or_the_fair_use_limit_stops_the_module():
    for code in ("401", "429"):
        m = _module("sfp_ransomware_live", [(code, {"error": "no"})], suppliers="a.com, b.com", **KEY)
        assert _send(m) == [] and m.errorState and len(m.calls) == 1


def test_no_key_stops_the_module_without_a_lookup():
    m = _module("sfp_ransomware_live", [("200", _answer())])
    assert _send(m) == [] and m.errorState and m.calls == []


def test_the_key_test_uses_validate():
    ok = _with_headers(_module("sfp_ransomware_live", [("200", {"status": "valid", "client": "x"})], **KEY))
    assert ok.testApiKey().status == "ok"
    assert ok.calls == ["https://api-pro.ransomware.live/validate"] and ok.headers[0]["X-API-KEY"] == "k"
    refused = _module("sfp_ransomware_live", [("401", {})], **KEY)
    assert refused.testApiKey().status == "refused"
