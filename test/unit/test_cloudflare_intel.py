"""The Cloudflare Threat Intelligence module, with Cloudflare's answers mocked (shapes taken from live answers on
2026-12-18)."""
from __future__ import annotations

from datetime import date, timedelta
from urllib.parse import parse_qs, urlsplit

from spiderfoot import SpiderFootEvent
from spiderfoot.scan.module_outcomes import outcome

from test.unit.test_api_upgrades import _module

KEY = {"api_token": "tok", "account_id": "acc1"}
BASE = "/client/v4/accounts/acc1/intel"


def _ok(result, **more):
    return {"success": True, "errors": [], "messages": [], "result": result, **more}


DOMAIN = _ok({
    "domain": "example.com",
    "resolves_to_refs": [{"id": "ipv4-addr--1", "value": "104.20.23.154"}],
    "application": {},
    "content_categories": [{"id": 155, "super_category_id": 26, "name": "Technology"}, {"id": 26, "name": "Technology"}],
    "additional_information": {}, "type": "Apex domain", "notes": "Apex domain given.",
    "resolution_history": [
        {"FirstObserved": "2026-12-17T00:00:00Z", "LastObserved": "2026-12-18T00:00:00Z", "IP": "104.20.23.154"},
        {"FirstObserved": "2026-12-17T16:00:00Z", "LastObserved": "2026-12-17T16:00:00Z", "IP": "0.0.0.0"},
        {"FirstObserved": "2026-12-16T00:00:00Z", "LastObserved": "2026-12-18T00:00:00Z", "IP": "172.66.147.243"}],
})
BAD_DOMAIN = _ok({"domain": "malware.example.com", "application": {},
                  "risk_type": [{"id": 117, "super_category_id": 21, "name": "Malware"},
                                {"id": 21, "name": "Security threats"}],
                  "content_categories": [], "type": "Subdomain"})
WHOIS = _ok({"found": True, "domain": "example.com", "dnssec": True,
             "nameservers": ["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"],
             "registrar": "RESERVED-Internet Assigned Numbers Authority", "registrant": "",
             "registrar_name": "IANA", "created_date": "1995-08-14T04:00:00Z", "status": ["clientdeleteprohibited"]})
CLOUDFLARE = {"id": "autonomous-system--2", "value": 13335, "type": "hosting_provider", "country": "US",
              "description": "Cloudflare, Inc."}
IP = _ok([{"ip": "1.1.1.1", "belongs_to_ref": CLOUDFLARE,
           "ip_lists": None, "ptr_lookup": {"ptr_domains": ["one.one.one.one."]}, "iana_reservations": [],
           "threat_summary": None}])
TOR = _ok([{"ip": "185.220.101.1", "belongs_to_ref": {"value": 60729, "type": "isp", "description": "SEF"},
            "ip_lists": ["tor", "vpn", "botnetcc"], "threat_summary": None}])
PDNS = _ok({"reverse_records": [{"first_seen": "2026-12-12T00:00:00Z", "last_seen": "2026-12-18T00:00:00Z",
                                 "hostname": "www.example.com"},
                                {"first_seen": "2026-12-12T00:00:00Z", "last_seen": "2026-12-18T00:00:00Z",
                                 "hostname": "shop.other.org"}], "count": 2, "page": 1, "per_page": 101})


def _send(m, kind="DOMAIN_NAME", data="example.com"):
    m.handleEvent(SpiderFootEvent(kind, data, "t", SpiderFootEvent("ROOT", "example.com", "", None)))
    return m.events


def _of(events, kind):
    return [e.data for e in events if e.eventType == kind]


def test_a_domain_gets_categories_resolution_history_and_whois():
    m = _module("sfp_cloudflare_intel", [("200", DOMAIN), ("200", WHOIS)], **KEY)
    out = _send(m)
    assert _of(out, "DESCRIPTION_ABSTRACT")[0].splitlines() == [
        "Cloudflare Intel: example.com", " - Categories: Technology",
        " - Resolved to 2 addresses between 2026-12-16 and 2026-12-18: 104.20.23.154, 172.66.147.243",
        "Source: Cloudflare Threat Intelligence"]
    assert _of(out, "MALICIOUS_INTERNET_NAME") == []
    assert _of(out, "DOMAIN_REGISTRAR") == ["IANA"]
    whois = _of(out, "DOMAIN_WHOIS")[0]
    assert "Name servers: elliott.ns.cloudflare.com, hera.ns.cloudflare.com" in whois and "Registrant:" not in whois
    assert [urlsplit(u).path for u in m.calls] == [f"{BASE}/domain", f"{BASE}/whois"]
    assert parse_qs(urlsplit(m.calls[0]).query) == {"domain": ["example.com"]}


def test_a_domain_in_a_threat_category_is_malicious():
    m = _module("sfp_cloudflare_intel", [("200", BAD_DOMAIN), ("200", _ok({"found": False}))], **KEY)
    out = _send(m, data="malware.example.com")
    assert _of(out, "MALICIOUS_INTERNET_NAME") == [
        "Cloudflare Intel: malware.example.com is categorised as Malware\nSource: Cloudflare Threat Intelligence"]
    assert _of(out, "DOMAIN_WHOIS") == []


def test_new_and_parked_domains_are_described_not_called_malicious():
    risky = _ok({"domain": "example.com", "risk_type": [{"id": 169, "super_category_id": 32, "name": "New Domains"},
                                                        {"id": 68, "super_category_id": 21, "name": "Anonymizer"}]})
    m = _module("sfp_cloudflare_intel", [("200", risky), ("200", _ok({"found": False}))], **KEY)
    out = _send(m)
    assert _of(out, "MALICIOUS_INTERNET_NAME") == []
    assert " - Security categories: New Domains, Anonymizer" in _of(out, "DESCRIPTION_ABSTRACT")[0]


def test_an_address_gets_its_network_and_passive_dns():
    m = _module("sfp_cloudflare_intel", [("200", IP), ("200", PDNS)], **KEY)
    out = _send(m, "IP_ADDRESS", "1.1.1.1")
    assert _of(out, "BGP_AS_MEMBER") == ["13335"]
    assert _of(out, "PROVIDER_HOSTING") == ["Cloudflare, Inc. (AS13335): 1.1.1.1"]
    assert _of(out, "INTERNET_NAME") == ["www.example.com"]
    assert _of(out, "CO_HOSTED_SITE") == ["shop.other.org"]
    assert _of(out, "MALICIOUS_IPADDR") == []
    pdns = urlsplit(m.calls[1])
    assert pdns.path == f"{BASE}/dns"
    today = date.today()
    q = parse_qs(pdns.query)
    assert q["ipv4"] == ["1.1.1.1"] and q["per_page"] == ["100"]
    assert date.fromisoformat(q["start"][0]) >= today - timedelta(days=7)


def test_many_host_names_on_an_address_mean_no_co_hosted_sites():
    busy = _ok({"reverse_records": PDNS["result"]["reverse_records"], "count": 108})
    m = _module("sfp_cloudflare_intel", [("200", IP), ("200", busy)], **KEY)
    out = _send(m, "IP_ADDRESS", "1.1.1.1")
    assert _of(out, "CO_HOSTED_SITE") == [] and _of(out, "INTERNET_NAME") == ["www.example.com"]


def test_tor_vpn_and_botnet_lists_are_reported():
    m = _module("sfp_cloudflare_intel", [("200", TOR), ("200", _ok({"reverse_records": [], "count": 0}))],
                **KEY)
    out = _send(m, "IP_ADDRESS", "185.220.101.1")
    assert _of(out, "TOR_EXIT_NODE") == ["185.220.101.1"] and _of(out, "VPN_HOST") == ["185.220.101.1"]
    assert _of(out, "MALICIOUS_IPADDR") == [
        "Cloudflare Intel: 185.220.101.1 is listed as botnetcc\nSource: Cloudflare Threat Intelligence"]
    assert _of(out, "PROVIDER_HOSTING") == []


def test_ipv6_has_no_passive_dns_and_private_addresses_are_skipped():
    m = _module("sfp_cloudflare_intel", [("200", _ok([{"ip": "2606:4700::1111", "ip_lists": None}]))], **KEY)
    _send(m, "IPV6_ADDRESS", "2606:4700::1111")
    assert len(m.calls) == 1 and parse_qs(urlsplit(m.calls[0]).query) == {"ipv6": ["2606:4700::1111"]}
    _send(m, "IP_ADDRESS", "10.0.0.1")
    assert len(m.calls) == 1


def test_affiliates_only_when_asked_and_only_threats():
    m = _module("sfp_cloudflare_intel", [("200", TOR)], **KEY)
    assert _send(m, "AFFILIATE_IPADDR", "185.220.101.1") == [] and m.calls == []
    m = _module("sfp_cloudflare_intel", [("200", TOR)], **KEY, check_affiliates=True)
    out = _send(m, "AFFILIATE_IPADDR", "185.220.101.1")
    assert [e.eventType for e in out] == ["RAW_RIR_DATA", "MALICIOUS_AFFILIATE_IPADDR"]


def test_an_owned_as_gives_its_networks_unless_it_is_large():
    small = _ok({"asn": 64500, "ipv4_subnet_count": 2, "ipv6_subnet_count": 1,
                 "subnets": ["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"]})
    m = _module("sfp_cloudflare_intel", [("200", small)], **KEY)
    out = _send(m, "BGP_AS_OWNER", "64500")
    assert _of(out, "NETBLOCK_OWNER") == ["192.0.2.0/24", "198.51.100.0/24"]
    assert _of(out, "NETBLOCKV6_OWNER") == ["2001:db8::/32"]
    assert urlsplit(m.calls[0]).path == f"{BASE}/asn/64500/subnets"
    big = _ok({"asn": 13335, "ipv4_subnet_count": 1120, "ipv6_subnet_count": 1737, "subnets": ["1.0.0.0/24"]})
    m = _module("sfp_cloudflare_intel", [("200", big)], **KEY)
    assert _of(_send(m, "BGP_AS_OWNER", "13335"), "NETBLOCK_OWNER") == []


def test_host_names_only_when_asked():
    m = _module("sfp_cloudflare_intel", [("200", DOMAIN)], **KEY)
    assert _send(m, "INTERNET_NAME", "www.example.com") == [] and m.calls == []
    m = _module("sfp_cloudflare_intel", [("200", DOMAIN)], **KEY, check_hosts=True)
    _send(m, "INTERNET_NAME", "www.example.com")
    assert [urlsplit(u).path for u in m.calls] == [f"{BASE}/domain"]


def test_a_refused_token_stops_the_module():
    refused = {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}], "result": None}
    m = _module("sfp_cloudflare_intel", [("403", refused)], **KEY)
    assert _send(m) == [] and m.errorState
    _send(m, "IP_ADDRESS", "1.1.1.1")
    assert len(m.calls) == 1


USED_UP = {"success": False, "errors": [{"code": 10403, "message": "intel.api_domain_limit exceeded"}],
           "result": None}


def test_used_up_lookups_are_a_quota_not_a_refused_token_and_whois_goes_on():
    m = _module("sfp_cloudflare_intel", [("403", USED_UP), ("200", WHOIS)], **KEY)
    said = []
    m.error = said.append
    out = _send(m)
    assert _of(out, "DOMAIN_REGISTRAR") == ["IANA"] and not m.errorState
    assert len(said) == 1 and "quota exceeded" in said[0] and "refused" not in said[0]
    _send(m, "IP_ADDRESS", "1.1.1.1")
    assert [urlsplit(u).path for u in m.calls] == [f"{BASE}/domain", f"{BASE}/whois"]
    found = outcome("sfp_cloudflare_intel", m)
    assert (found["reason"], found["state"]) == ("quota", "partial")


def test_used_up_lookups_stop_the_module_when_whois_is_refused_too():
    m = _module("sfp_cloudflare_intel", [("403", USED_UP)], **KEY)
    assert _send(m) == [] and m.errorState and len(m.calls) == 2
    assert outcome("sfp_cloudflare_intel", m)["reason"] == "quota"
    m = _module("sfp_cloudflare_intel", [("403", USED_UP)], **KEY, whois=False)
    assert _send(m) == [] and m.errorState and len(m.calls) == 1


def test_the_key_test_tells_used_up_lookups_from_a_refused_token():
    m = _module("sfp_cloudflare_intel", [("403", USED_UP)], **KEY)
    assert m.testApiKey().status == "limited"
    bad = {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}], "result": None}
    for answer in (bad, "<html>blocked</html>"):
        m = _module("sfp_cloudflare_intel", [("403", answer)], **KEY)
        assert m.testApiKey().status == "refused"


def test_a_missing_account_id_stops_without_a_request():
    m = _module("sfp_cloudflare_intel", [("200", DOMAIN)], api_token="tok")
    assert _send(m) == [] and m.errorState and m.calls == []


def test_the_key_test_reads_an_asn_overview():
    m = _module("sfp_cloudflare_intel", [("200", _ok({"asn": 13335}))], **KEY)
    assert m.testApiKey().status == "ok"
    assert urlsplit(m.calls[0]).path == f"{BASE}/asn/13335"
    m = _module("sfp_cloudflare_intel", [("200", _ok({}))], api_token="tok")
    assert m.testApiKey().status == "no_key"
