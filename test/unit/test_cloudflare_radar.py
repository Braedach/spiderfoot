"""The Cloudflare Radar module, with Cloudflare's answers mocked (shapes taken from live answers, 2026-12-18)."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

from spiderfoot import SpiderFootEvent

from test.unit.test_api_upgrades import _module

KEY = {"api_token": "tok"}
SCANNER = {"api_token": "tok", "account_id": "acc1"}


def _ok(result):
    return {"success": True, "errors": [], "messages": [], "result": result}


RANK = _ok({"details_0": {"rank": 1234, "bucket": "2000",
                          "categories": [{"id": 155, "name": "Technology", "superCategoryId": 26}],
                          "top_locations": [{"rank": 72, "locationName": "Portugal", "locationCode": "PT"},
                                            {"rank": 52, "locationName": "Iceland", "locationCode": "IS"}]},
            "meta": {"dateRange": [{"endTime": "2026-12-18T00:00:00Z"}]}})
ASN = _ok({"asn": {"name": "CLOUDFLARENET", "aka": "Cloudflare, Inc.", "asn": 13335, "country": "US",
                   "countryName": "United States", "orgName": "CLOUD14-ARIN", "source": "ARIN",
                   "category": "HOSTING_CLOUD_CONTENT", "related": [{"asn": 209242}]}})


def _scan(uuid, malicious, url="https://example.com/", page="https://example.com/"):
    return {"task": {"uuid": uuid, "visibility": "public", "time": "2026-12-18T20:13:26+00:00", "url": url},
            "page": {"url": page, "country": "US", "asn": "AS13335"}, "verdicts": {"malicious": malicious},
            "_id": uuid, "result": f"https://radar.cloudflare.com/scan/{uuid}"}


def _send(m, kind="DOMAIN_NAME", data="example.com"):
    m.handleEvent(SpiderFootEvent(kind, data, "t", SpiderFootEvent("ROOT", "example.com", "", None)))
    return m.events


def _with_headers(m):
    fetch, m.headers = m.fetch_url, []

    def spy(url, **kw):
        m.headers.append(kw.get("headers"))
        return fetch(url, **kw)
    m.fetch_url = spy
    return m


def test_a_domain_gets_its_rank_and_categories():
    m = _with_headers(_module("sfp_cloudflare_radar", [("200", RANK)], **KEY))
    out = _send(m)
    desc = next(e for e in out if e.eventType == "DESCRIPTION_ABSTRACT").data
    assert desc.splitlines() == [
        "Cloudflare Radar: example.com", " - Popularity rank: 1234", " - In Cloudflare's top 2,000 domains",
        " - Categories: Technology", " - Ranked highest in: Iceland (#52), Portugal (#72)", "<SFURL>https://radar.cloudflare.com/domains/domain/example.com</SFURL>",
        "Source: Cloudflare Radar"]
    assert m.calls == ["https://api.cloudflare.com/client/v4/radar/ranking/domain/example.com?includeTopLocations=true"]
    assert m.headers[0]["Authorization"] == "Bearer tok"


def test_an_unranked_domain_reports_nothing():
    empty = _ok({"details_0": {"rank": None, "bucket": None, "categories": []}})
    m = _module("sfp_cloudflare_radar", [("200", empty)], **KEY)
    assert _send(m) == []


def test_an_address_gets_its_network_and_hosting_provider():
    m = _module("sfp_cloudflare_radar", [("200", ASN)], **KEY)
    out = {e.eventType: e.data for e in _send(m, "IP_ADDRESS", "1.1.1.1")}
    assert out["BGP_AS_MEMBER"] == "13335"
    assert out["PROVIDER_HOSTING"] == "Cloudflare, Inc. (AS13335): 1.1.1.1"
    url = urlsplit(m.calls[0])
    assert url.path == "/client/v4/radar/entities/asns/ip" and parse_qs(url.query) == {"ip": ["1.1.1.1"]}
    assert "related" not in out["RAW_RIR_DATA"]


def test_an_isp_address_is_not_called_hosting():
    isp = json.loads(json.dumps(ASN))
    isp["result"]["asn"]["category"] = "ISP"
    m = _module("sfp_cloudflare_radar", [("200", isp)], **KEY)
    assert "PROVIDER_HOSTING" not in {e.eventType for e in _send(m, "IP_ADDRESS", "1.1.1.1")}


def test_url_scans_judged_malicious_are_reported_with_links():
    scans = {"results": [_scan("a1", False), _scan("b2", True),
                         _scan("c3", True, url="https://evil.example.net/", page="https://other.org/")]}
    m = _module("sfp_cloudflare_radar", [("200", RANK), ("200", scans)], **SCANNER)
    out = _send(m)
    bad = [e for e in out if e.eventType == "MALICIOUS_INTERNET_NAME"]
    assert len(bad) == 1
    assert bad[0].data.splitlines() == [
        "Cloudflare URL Scanner: 1 of the last 3 public scans of example.com were judged malicious",
        " - https://example.com/ on 2026-12-18 <SFURL>https://radar.cloudflare.com/scan/b2</SFURL>",
        "Source: Cloudflare Radar URL Scanner"]
    url = urlsplit(m.calls[1])
    assert url.path == "/client/v4/accounts/acc1/urlscanner/v2/search"
    assert parse_qs(url.query) == {"q": ['page.domain:"example.com"'], "size": ["20"]}


def test_no_account_id_means_no_url_scanner_request():
    m = _module("sfp_cloudflare_radar", [("200", RANK)], **KEY)
    _send(m)
    assert len(m.calls) == 1


def test_host_names_are_looked_up_only_when_asked():
    m = _module("sfp_cloudflare_radar", [("200", {"results": []})], **SCANNER)
    assert _send(m, "INTERNET_NAME", "www.example.com") == [] and m.calls == []
    www = _scan("z", True, url="https://www.example.com/", page="https://www.example.com/")
    m = _module("sfp_cloudflare_radar", [("200", {"results": [www]})], **SCANNER, check_hosts=True)
    out = _send(m, "INTERNET_NAME", "www.example.com")
    assert [e.eventType for e in out] == ["RAW_RIR_DATA", "MALICIOUS_INTERNET_NAME"]


def test_a_url_scanner_refusal_skips_only_url_scans():
    refused = {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}], "result": None}
    m = _module("sfp_cloudflare_radar", [("200", RANK), ("403", refused), ("200", RANK)], **SCANNER)
    _send(m)
    assert m.urlScansOff and not m.errorState
    _send(m, "DOMAIN_NAME", "example.org")
    assert len(m.calls) == 3


def test_a_refused_token_stops_the_module():
    refused = {"success": False, "errors": [{"code": 6003, "message": "Invalid request headers"}], "result": None}
    m = _module("sfp_cloudflare_radar", [("400", refused)], **KEY)
    assert _send(m) == [] and m.errorState
    _send(m, "IP_ADDRESS", "1.1.1.1")
    assert len(m.calls) == 1


def test_each_domain_is_looked_up_once():
    m = _module("sfp_cloudflare_radar", [("200", RANK)], **KEY)
    _send(m)
    _send(m)
    assert len(m.calls) == 1


def test_the_key_test_uses_a_radar_lookup():
    m = _module("sfp_cloudflare_radar", [("200", RANK)], **KEY)
    assert m.testApiKey().status == "ok"
    assert m.calls == ["https://api.cloudflare.com/client/v4/radar/ranking/domain/cloudflare.com"]
    refused = {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
    m = _module("sfp_cloudflare_radar", [("403", refused)], **KEY)
    assert m.testApiKey().status == "refused"
