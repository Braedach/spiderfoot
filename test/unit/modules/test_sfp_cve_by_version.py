"""sfp_cve_by_version: versions from banners or the owner's declared list, matched by the databases, reported with caveats."""
import json
import time
from unittest.mock import MagicMock

from spiderfoot import SpiderFootEvent
from modules.sfp_cve_by_version import (
    parse_software, parse_declared, version_matches, read_github_advisories, read_nvd_cve, read_osv, cvss_rating, sfp_cve_by_version,
)

NVD_ITEM = {"cve": {"id": "CVE-2026-114938", "cisaExploitAdd": "2026-11-01",
                    "descriptions": [{"lang": "en", "value": "Remote   code execution\nin the importer."}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}


def make(**opts):
    m = sfp_cve_by_version()
    m.sf = MagicMock()
    m.opts = dict(sfp_cve_by_version.opts, **opts)
    m.results = {}
    m._warned = set()
    m._lookups = 0
    m._declared = None
    m.errorState = False
    m.notifyListeners = MagicMock()
    m.__name__ = "sfp_cve_by_version"
    return m


def ev(etype, data):
    return SpiderFootEvent(etype, data, "sfp_test", None)


def sent(m):
    return [c.args[0] for c in m.notifyListeners.call_args_list]


def test_parse_software_reads_banners_and_skips_noise():
    assert parse_software("nginx/1.18.0 (Ubuntu)") == [("nginx", "1.18.0")]
    assert parse_software("Apache/2.4.49 OpenSSL/1.1.1k PHP/7.4.3") == [("apache", "2.4.49"), ("openssl", "1.1.1k"), ("php", "7.4.3")]
    assert parse_software("jQuery 3.4.1") == [("jquery", "3.4.1")]
    assert parse_software("TLSv1.3 HTTP/1.1 Mozilla/5.0") == []
    assert parse_software("no version here") == []


def test_parse_declared_ignores_comments_and_incomplete_lines():
    rows = parse_declared("# note\nGrimmory.Example.org | grimmory | 3.5.0 | | pkg:maven/org.grimmory/grimmory\nbroken | line\n")
    assert rows == [{"host": "grimmory.example.org", "product": "grimmory", "version": "3.5.0", "vendor": "", "purl": "pkg:maven/org.grimmory/grimmory"}]


def test_nvd_record_reduced_with_score_summary_and_kev():
    cve = read_nvd_cve(NVD_ITEM)
    assert cve["id"] == "CVE-2026-114938" and cve["score"] == 9.8 and cve["kev"] is True
    assert cve["summary"] == "Remote code execution in the importer."
    assert cvss_rating(9.8) == "CRITICAL" and cvss_rating(7.0) == "HIGH" and cvss_rating(4.0) == "MEDIUM" and cvss_rating(0.1) == "LOW"
    assert cvss_rating(None) is None


def test_osv_record_uses_cve_alias_and_lists_fixed_versions():
    cve = read_osv({"id": "GHSA-xxxx", "aliases": ["CVE-2026-114938"], "summary": "Importer RCE",
                    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.1"}]}]}]})
    assert cve["id"] == "CVE-2026-114938" and cve["fixed"] == ["3.5.1"] and cve["source"] == "OSV"


def test_declared_version_is_looked_up_and_reported_with_fix_and_caveat():
    m = make(declared_software="grimmory.example.org | grimmory | 3.5.0 | grimmory | pkg:maven/org.grimmory/grimmory")
    m.nvd_cves = MagicMock(return_value=[read_nvd_cve(NVD_ITEM)])
    m.osv_cves = MagicMock(return_value=[read_osv({"id": "GHSA-1", "aliases": ["CVE-2026-114938"],
                                                     "affected": [{"ranges": [{"events": [{"fixed": "3.5.1"}]}]}]})])
    m.handleEvent(ev("INTERNET_NAME", "grimmory.example.org"))
    events = sent(m)
    cves = [e for e in events if e.eventType == "VULNERABILITY_CVE_CRITICAL"]
    assert len(cves) == 1                     # NVD and OSV agree on one CVE: reported once
    text = cves[0].data
    assert "CVE-2026-114938" in text and "known to be exploited" in text and "grimmory 3.5.0" in text
    assert "declared by the owner" in text and "backported" in text
    m.nvd_cves.assert_called_once_with("grimmory", "grimmory", "3.5.0", "a")


def test_fixed_version_reports_nothing():
    m = make(declared_software="grimmory.example.org | grimmory | 3.5.1 | grimmory")
    m.nvd_cves = MagicMock(return_value=[])
    m.handleEvent(ev("INTERNET_NAME", "grimmory.example.org"))
    assert sent(m) == []


def test_declared_software_for_another_host_is_ignored():
    m = make(declared_software="other.example.org | grimmory | 3.5.0 | grimmory")
    m.nvd_cves = MagicMock(return_value=[read_nvd_cve(NVD_ITEM)])
    m.handleEvent(ev("INTERNET_NAME", "grimmory.example.org"))
    m.nvd_cves.assert_not_called()


def test_banner_version_looked_up_once_with_any_vendor():
    m = make()
    m.nvd_cves = MagicMock(return_value=[read_nvd_cve(NVD_ITEM)])
    m.handleEvent(ev("WEBSERVER_BANNER", "nginx/1.18.0"))
    m.handleEvent(ev("WEBSERVER_BANNER", "nginx/1.18.0"))
    m.nvd_cves.assert_called_once_with("*", "nginx", "1.18.0", "a")
    assert len([e for e in sent(m) if e.eventType == "VULNERABILITY_CVE_CRITICAL"]) == 1


def test_banner_names_are_mapped_to_nvd_products():
    m = make()
    m.nvd_cves = MagicMock(return_value=[])
    m.handleEvent(ev("WEBSERVER_BANNER", "Apache/2.4.49 (Unix)"))
    m.nvd_cves.assert_called_once_with("apache", "http_server", "2.4.49", "a")


def test_rate_limit_is_reported_once_not_silently_swallowed():
    m = make()
    m.error = MagicMock()
    m.sf.fetchUrl = MagicMock(return_value={"code": "403", "content": "rate limit"})
    assert m.github_cves("o/r", "r", "1.0") == [] and m.github_cves("o/r", "r", "1.0") == []
    m.error.assert_called_once()
    assert "rate limited" in m.error.call_args.args[0]


def test_lookup_budget_and_per_product_cap():
    m = make(max_lookups=1, max_per_product=2)
    many = [{"id": f"CVE-2026-{i}", "score": float(i), "summary": "", "kev": False, "source": "NVD"} for i in range(1, 6)]
    m.nvd_cves = MagicMock(return_value=many)
    m.handleEvent(ev("WEBSERVER_BANNER", "nginx/1.18.0"))
    m.handleEvent(ev("WEBSERVER_BANNER", "apache/2.4.1"))
    cve_events = [e for e in sent(m) if e.eventType.startswith("VULNERABILITY_CVE_")]
    assert [e.data.split()[0] for e in cve_events] == ["CVE-2026-5", "CVE-2026-4"]   # highest score first; second product skipped
    assert m.nvd_cves.call_count == 1


def test_unrecognised_event_data_does_nothing():
    m = make()
    m.nvd_cves = MagicMock()
    m.handleEvent(ev("WEBSERVER_TECHNOLOGY", "Angular"))
    m.nvd_cves.assert_not_called()


# advisories as GitHub publishes them for grimmory (trimmed)
GRIMMORY = [
    {"ghsa_id": "GHSA-mx77", "cve_id": None, "severity": "low", "summary": "ReDoS in epub parsing", "vulnerabilities": [
        {"package": {"ecosystem": "maven", "name": "org.grimmory:epub4j-core"}, "vulnerable_version_range": ">= 1.0.0", "patched_versions": "2.1.0"},
        {"package": {"ecosystem": "other", "name": "grimmory"}, "vulnerable_version_range": "<= 3.4.1", "patched_versions": "3.5.0"}]},
    {"ghsa_id": "GHSA-7f4w", "cve_id": None, "severity": "medium", "summary": "IDOR upload", "vulnerabilities": [
        {"package": {"ecosystem": "docker", "name": "ghcr.io/grimmory-tools/grimmory"}, "vulnerable_version_range": "<=3.4.1", "patched_versions": "3.5.0"}]},
    {"ghsa_id": "GHSA-frv6", "cve_id": "CVE-2026-42451", "severity": "medium", "summary": "Stored XSS", "vulnerabilities": [
        {"package": {"ecosystem": "docker", "name": "ghcr.io/grimmory-tools/grimmory"}, "vulnerable_version_range": "<=2.3.0", "patched_versions": "2.3.1"}]},
]


def test_version_ranges():
    assert version_matches("3.4.1", "<= 3.4.1") and not version_matches("3.5.0", "<= 3.4.1")
    assert version_matches("1.5", ">= 1.0.0, < 2.1.0") and not version_matches("2.1.0", ">= 1.0.0, < 2.1.0")
    assert version_matches("3.4", "= 3.4.0") and version_matches("3.5.0", "<=3.5.0")
    assert not version_matches("3.5.0", "garbled") and not version_matches("", "<= 1") and not version_matches("x", "<= 1")


def test_github_advisories_match_the_product_not_its_libraries():
    got = read_github_advisories(GRIMMORY, "grimmory", "3.4.1")
    assert [c["id"] for c in got] == ["GHSA-mx77", "GHSA-7f4w"]                 # the epub library range alone would match 3.4.1 too
    assert got[0]["fixed"] == ["3.5.0"] and got[0]["source"] == "GitHub advisories"
    assert read_github_advisories(GRIMMORY, "grimmory", "3.5.0") == []           # 3.5.0 is outside every published range
    assert [c["id"] for c in read_github_advisories(GRIMMORY, "grimmory", "2.0.0")] == ["GHSA-mx77", "GHSA-7f4w", "CVE-2026-42451"]


def test_declared_github_source_is_used_for_the_declared_version():
    m = make(declared_software="g.example.org | grimmory | 3.4.1 | | github:grimmory-tools/grimmory", use_nvd=False)
    m.github_cves = MagicMock(return_value=read_github_advisories(GRIMMORY, "grimmory", "3.4.1"))
    m.handleEvent(ev("INTERNET_NAME", "g.example.org"))
    m.github_cves.assert_called_once_with("grimmory-tools/grimmory", "grimmory", "3.4.1")
    assert len(sent(m)) == 3          # two advisories plus the summary record
    assert "Fixed in: 3.5.0" in sent(m)[0].data


# ---- GitHub advisories are kept between scans (a shared address allows only 60 requests an hour)
def cached(m, answers):
    """A dict-backed cache on the module's sf, and fetchUrl answering from ``answers`` in turn."""
    store = {}
    m.sf.cacheGet = lambda label, hrs: store.get(label)
    m.sf.cachePut = lambda label, data: store.__setitem__(label, data)
    m.sf.fetchUrl = MagicMock(side_effect=list(answers))
    m.error = MagicMock()
    return store


ROWS = json.dumps(GRIMMORY)


def test_second_scan_within_the_cache_time_makes_no_request():
    m = make()
    cached(m, [{"code": "200", "content": ROWS, "headers": {"ETag": 'W/"a"'}}])
    first = m.github_cves("o/r", "grimmory", "3.4.1")
    second = m.github_cves("o/r", "grimmory", "3.4.1")
    assert first and first == second
    assert m.sf.fetchUrl.call_count == 1


def test_many_scans_make_one_request():
    m = make()
    cached(m, [{"code": "200", "content": ROWS, "headers": {}}])
    for _ in range(20):
        m.github_cves("o/r", "grimmory", "3.4.1")
    assert m.sf.fetchUrl.call_count == 1


def test_after_the_cache_time_the_list_is_rechecked_with_its_etag_and_a_304_keeps_it(monkeypatch):
    m = make(github_cache_hours=12)
    store = cached(m, [{"code": "200", "content": ROWS, "headers": {"ETag": 'W/"a"'}},
                       {"code": "304", "content": "", "headers": {}}])
    m.github_cves("o/r", "grimmory", "3.4.1")
    now = time.time()
    monkeypatch.setattr("modules.sfp_cve_by_version.time.time", lambda: now + 13 * 3600)
    got = m.github_cves("o/r", "grimmory", "3.4.1")
    assert got == read_github_advisories(GRIMMORY, "grimmory", "3.4.1")
    assert m.sf.fetchUrl.call_args.kwargs["headers"]["If-None-Match"] == 'W/"a"'
    assert abs(json.loads(next(iter(store.values())))["fetched"] - (now + 13 * 3600)) < 5     # the clock restarts


def test_a_changed_list_replaces_the_copy(monkeypatch):
    m = make(github_cache_hours=12)
    cached(m, [{"code": "200", "content": ROWS, "headers": {"etag": "a"}}, {"code": "200", "content": "[]", "headers": {"etag": "b"}}])
    m.github_cves("o/r", "grimmory", "3.4.1")
    now = time.time()
    monkeypatch.setattr("modules.sfp_cve_by_version.time.time", lambda: now + 13 * 3600)
    assert m.github_cves("o/r", "grimmory", "3.4.1") == []


def test_when_github_refuses_the_last_copy_is_used_and_the_log_says_so(monkeypatch):
    m = make(github_cache_hours=12)
    cached(m, [{"code": "200", "content": ROWS, "headers": {}}, {"code": "403", "content": "rate limit"}])
    first = m.github_cves("o/r", "grimmory", "3.4.1")
    later = time.time() + 13 * 3600
    monkeypatch.setattr("modules.sfp_cve_by_version.time.time", lambda: later)
    assert m.github_cves("o/r", "grimmory", "3.4.1") == first and first
    assert "using the copy" in m.error.call_args.args[0]


def test_each_project_has_its_own_copy():
    m = make()
    cached(m, [{"code": "200", "content": ROWS, "headers": {}}, {"code": "200", "content": "[]", "headers": {}}])
    assert m.github_cves("o/one", "grimmory", "3.4.1")
    assert m.github_cves("o/two", "grimmory", "3.4.1") == []
    assert m.sf.fetchUrl.call_count == 2


def test_cache_time_zero_always_asks():
    m = make(github_cache_hours=0)
    cached(m, [{"code": "200", "content": ROWS, "headers": {}}, {"code": "200", "content": ROWS, "headers": {}}])
    m.github_cves("o/r", "grimmory", "3.4.1")
    m.github_cves("o/r", "grimmory", "3.4.1")
    assert m.sf.fetchUrl.call_count == 2


def test_a_damaged_cache_entry_is_ignored():
    m = make()
    store = cached(m, [{"code": "200", "content": ROWS, "headers": {}}])
    store["sf_cve_by_version_github:o/r"] = "{not json"
    assert m.github_cves("o/r", "grimmory", "3.4.1")


def test_a_refused_first_request_still_reports_and_returns_nothing():
    m = make()
    cached(m, [{"code": "403", "content": "x"}])
    assert m.github_cves("o/r", "grimmory", "3.4.1") == []
    assert "rate limited" in m.error.call_args.args[0]


def test_gateway_operating_systems_are_asked_as_os_cpes():
    """NVD files FortiOS, ASA, IOS XE and RouterOS as operating systems: an application CPE finds none of their CVEs."""
    m = make()
    m.nvd_cves = MagicMock(return_value=[])
    m.handleEvent(ev("SOFTWARE_USED", "Fortinet FortiOS 7.2.4"))
    m.handleEvent(ev("SOFTWARE_USED", "Cisco ASA 9.16.4.19"))
    m.handleEvent(ev("SOFTWARE_USED", "cisco ios_xe 17.9.4a"))
    m.handleEvent(ev("SOFTWARE_USED", "FortiProxy 7.0.10"))
    m.handleEvent(ev("SOFTWARE_USED", "MikroTik RouterOS 6.48.6"))
    calls = [c.args for c in m.nvd_cves.call_args_list]
    assert calls == [("fortinet", "fortios", "7.2.4", "o"),
                     ("cisco", "adaptive_security_appliance_software", "9.16.4.19", "o"),
                     ("cisco", "ios_xe", "17.9.4a", "o"),
                     ("fortinet", "fortiproxy", "7.0.10", "a"),
                     ("mikrotik", "routeros", "6.48.6", "o")]


def test_declared_gateway_uses_alias_unless_another_vendor_is_named():
    from modules.sfp_cve_by_version import nvd_name
    assert nvd_name("fortios", "fortinet") == ("o", "fortinet", "fortios")
    assert nvd_name("asa", "cisco") == ("o", "cisco", "adaptive_security_appliance_software")
    assert nvd_name("asa", "someoneelse") == ("a", "someoneelse", "asa")
    assert nvd_name("nginx") == ("a", "*", "nginx")


def _nvd_item(cve_id, *matches):
    return {"cve": {"id": cve_id, "descriptions": [{"lang": "en", "value": "x"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                    "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]}}


def test_version_keys_join_nvds_version_and_update():
    from modules.sfp_cve_by_version import version_key
    assert version_key("10.2.4-h4") == version_key("10.2.4h4") and version_key("22.7R2.3") == version_key("22.7r2.3")
    assert version_key("10.2.4") < version_key("10.2.4-h1") < version_key("10.2.4-h10") < version_key("10.2.5")
    assert version_key("13.1-49.13") < version_key("13.1-49.15") and version_key("17.9.4") < version_key("17.9.4a")


def test_versions_are_matched_against_ranges_and_listed_hotfixes_locally():
    """NVD's own version match ignores ranges (FortiOS 7.2.4 did not return CVE-2024-21762), so the module compares."""
    from modules.sfp_cve_by_version import read_nvd_matches
    rows = [
        _nvd_item("CVE-2024-21762", {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                                     "versionStartIncluding": "7.2.0", "versionEndExcluding": "7.2.7"}),
        _nvd_item("CVE-2024-3400", {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.4:h4:*:*:*:*:*:*"},
                  {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.4:-:*:*:*:*:*:*"}),
        _nvd_item("CVE-2023-4966", {"vulnerable": True,
                                    "criteria": "cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:-:*:*:*",
                                    "versionStartIncluding": "13.1", "versionEndExcluding": "13.1-49.15"}),
        _nvd_item("CVE-2000-0001", {"vulnerable": False, "criteria": "cpe:2.3:h:fortinet:fortigate:-:*:*:*:*:*:*:*"},
                  {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"}),   # no range: too broad
    ]

    def found(part, vendor, product, version):
        m = make()
        m.nvd_product = MagicMock(return_value=[{"id": r["cve"]["id"], "score": 9.8, "summary": "x", "kev": False,
                                                 "source": "NVD", "matches": read_nvd_matches(r, part)} for r in rows])
        return [c["id"] for c in m.nvd_cves(vendor, product, version, part)]

    assert found("o", "fortinet", "fortios", "7.2.4") == ["CVE-2024-21762"]
    assert found("o", "fortinet", "fortios", "7.2.7") == []
    assert found("o", "paloaltonetworks", "pan-os", "10.2.4-h4") == ["CVE-2024-3400"]
    assert found("o", "paloaltonetworks", "pan-os", "10.2.4") == ["CVE-2024-3400"]
    assert found("o", "paloaltonetworks", "pan-os", "10.2.4-h16") == []
    assert found("a", "citrix", "netscaler_application_delivery_controller", "13.1-49.13") == ["CVE-2023-4966"]
    assert found("a", "citrix", "netscaler_application_delivery_controller", "13.1-49.15") == []


def test_a_product_is_fetched_once_page_by_page_and_kept():
    m = make(nvd_cache_hours=24)
    m.sf.cacheGet.return_value = None
    pages = [{"totalResults": 3, "vulnerabilities": [_nvd_item("CVE-1", {"vulnerable": True, "criteria": "cpe:2.3:o:x:y:1.0:*:*:*:*:*:*:*"}),
                                                     _nvd_item("CVE-2", {"vulnerable": True, "criteria": "cpe:2.3:o:x:y:2.0:*:*:*:*:*:*:*"})]},
             {"totalResults": 3, "vulnerabilities": [_nvd_item("CVE-3", {"vulnerable": True, "criteria": "cpe:2.3:o:x:y:1.0:*:*:*:*:*:*:*"})]}]
    m._nvd = MagicMock(side_effect=pages)
    assert [c["id"] for c in m.nvd_cves("x", "y", "1.0", "o")] == ["CVE-1", "CVE-3"]
    assert "startIndex=2" in m._nvd.call_args_list[1].args[0]
    m.sf.cachePut.assert_called_once()


def test_new_gateway_names_map_to_nvd_products():
    from modules.sfp_cve_by_version import nvd_name
    assert nvd_name("pan-os") == ("o", "paloaltonetworks", "pan-os")
    assert nvd_name("connect_secure") == ("a", "ivanti", "connect_secure")
    assert nvd_name("netscaler") == ("a", "citrix", "netscaler_application_delivery_controller")
    assert nvd_name("sonicwall") == ("o", "sonicwall", "*")
    assert nvd_name("epmm") == ("a", "ivanti", "endpoint_manager_mobile")


def test_ubiquiti_products_follow_nvds_per_model_names_and_skip_other_lines():
    from modules.sfp_cve_by_version import nvd_name, product_matches, fetch_name
    part, vendor, spec = nvd_name("unifi_os")
    assert (part, vendor) == ("o", "ui") and fetch_name(spec) == "*"
    assert product_matches(spec, "unifi_dream_machine_pro_firmware")
    assert product_matches(spec, "unifi_cloud_gateway_ultra_firmware") and product_matches(spec, "unifi_cloudkey_firmware")
    assert not product_matches(spec, "unifi_switch_firmware") and not product_matches(spec, "unifi_uap_firmware")
    assert not product_matches(spec, "airos")
    assert nvd_name("airos") == ("o", "ui", "airos") and fetch_name("airos") == "airos"
    assert product_matches(nvd_name("edgeos")[2], "edgemax_edgerouter_firmware")
    assert nvd_name("unifi_network_application") == ("a", "ui", "unifi_network_application")


def test_a_unifi_os_version_is_matched_across_the_console_models():
    from modules.sfp_cve_by_version import read_nvd_matches
    item = _nvd_item("CVE-2026-34908",
                     {"vulnerable": True, "criteria": "cpe:2.3:o:ui:unifi_dream_machine_pro_firmware:*:*:*:*:*:*:*:*",
                      "versionEndExcluding": "5.1.12"})
    switch = _nvd_item("CVE-2021-44527", {"vulnerable": True, "criteria": "cpe:2.3:o:ui:unifi_switch_firmware:*:*:*:*:*:*:*:*",
                                           "versionEndExcluding": "5.76.6"})
    m = make()
    m.nvd_product = MagicMock(return_value=[{"id": r["cve"]["id"], "score": 9.8, "summary": "x", "kev": False, "source": "NVD",
                                             "matches": read_nvd_matches(r, "o")} for r in (item, switch)])
    m.handleEvent(ev("SOFTWARE_USED", "Ubiquiti unifi_os 4.1.13"))
    m.nvd_product.assert_called_once_with("o", "ui", "*")
    text = "\n".join(e.data for e in sent(m))
    assert "CVE-2026-34908" in text and "CVE-2021-44527" not in text


def test_the_new_gateway_vendors_map_to_nvds_names():
    from modules.sfp_cve_by_version import nvd_name, product_matches
    part, vendor, spec = nvd_name("email_security_gateway")
    assert (part, vendor) == ("o", "barracuda") and product_matches(spec, "email_security_gateway_300_firmware")
    assert nvd_name("web_application_firewall") == ("a", "barracuda", "web_application_firewall")
    part, vendor, spec = nvd_name("gaia_os")
    assert (part, vendor) == ("o", "checkpoint")
    assert product_matches(spec, "gaia_os") and product_matches(spec, "quantum_security_gateway_firmware")
    assert not product_matches(spec, "quantum_security_management")
    assert nvd_name("junos") == ("o", "juniper", "junos")
    assert nvd_name("sfos")[:2] == ("o", "sophos") and product_matches(nvd_name("sfos")[2], "xg_firewall_firmware")
    assert nvd_name("unified_threat_management") == ("a", "sophos", "unified_threat_management")
    assert nvd_name("fireware") == ("o", "watchguard", "fireware")
    part, vendor, spec = nvd_name("big-ip")
    assert (part, vendor) == ("a", "f5") and product_matches(spec, "big-ip_access_policy_manager")
    assert not product_matches(spec, "nginx")
    part, vendor, spec = nvd_name("zld")
    assert (part, vendor) == ("o", "zyxel")
    assert all(product_matches(spec, p) for p in ("zld", "usg_flex_200_firmware", "atp100_firmware", "vpn50_firmware",
                                                  "zywall_usg_310_firmware"))
    assert not product_matches(spec, "nas326_firmware") and not product_matches(spec, "gs1900-8_firmware")
    assert nvd_name("arrayos_ag") == ("o", "arraynetworks", "arrayos_ag")


def test_check_point_and_junos_versions_compare_with_nvds_entries():
    from modules.sfp_cve_by_version import entry_matches, parse_software
    cp = {"vendor": "checkpoint", "product": "gaia_os", "exact": "r81.20"}
    assert entry_matches(cp, "checkpoint", "gaia_os", "R81.20") and not entry_matches(cp, "checkpoint", "gaia_os", "R81.10")
    junos = {"vendor": "juniper", "product": "junos", "exact": "22.4r1-s2"}
    assert entry_matches(junos, "juniper", "junos", "22.4R1-S2")
    old = {"vendor": "juniper", "product": "junos", "exact": "", "versionEndExcluding": "20.4"}
    assert entry_matches(old, "juniper", "junos", "19.4R3") and not entry_matches(old, "juniper", "junos", "22.4R1")
    assert parse_software("Juniper junos 22.4R1-S2") == [("junos", "22.4R1-S2")]
    assert parse_software("Zyxel zld 5.37") == [("zld", "5.37")]
