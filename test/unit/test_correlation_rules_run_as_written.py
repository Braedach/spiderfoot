"""The shipped correlation rules, run by the real loader and engine over small made-up scans."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from spiderfoot.correlation.rule_executor import DefaultRuleExecutionStrategy, RuleExecutor, collect_blocks
from spiderfoot.correlation.rule_loader import RuleLoader, parse_rule
from spiderfoot.db.db_core import DbCore
from spiderfoot.helpers import SpiderFootHelpers

RULES_DIR = Path(__file__).resolve().parents[2] / "correlations"
RULES = {r["id"]: r for r in RuleLoader(str(RULES_DIR)).load_rules()}
EVENT_TYPES = {e[0] for e in DbCore.eventDetails}


class Scan:
    """A made-up scan: ``add`` returns the new result's hash, to use as the next one's source."""

    def __init__(self):
        self.events = [{"hash": "ROOT", "type": "ROOT", "data": "example.com", "module": "", "source_event_hash": "ROOT",
                        "scan_id": "s"}]
        self.domain = self.add("DOMAIN_NAME", "example.com", "ROOT")
        self.www = self.add("INTERNET_NAME", "www.example.com", self.domain, "sfp_dnsresolve")
        self.ip = self.add("IP_ADDRESS", "192.0.2.5", self.www, "sfp_dnsresolve")

    def add(self, etype, data, source, module="sfp_x"):
        key = f"h{len(self.events)}"
        self.events.append({"hash": key, "type": etype, "data": data, "module": module, "source_event_hash": source,
                            "scan_id": "s"})
        return key


class Dbh:
    def __init__(self):
        self.titles = []

    def correlationResultCreate(self, **kw):
        self.titles.append(kw["correlationTitle"])
        self.hashes = kw["eventHashes"]
        return "id"


def run(monkeypatch, scan, rule):
    reads = []
    monkeypatch.setattr(DefaultRuleExecutionStrategy, "_read_scan",
                        lambda self, dbh, scan_id: reads.append(scan_id) or scan.events)
    dbh = Dbh()
    rules = [RULES[rule]] if isinstance(rule, str) else rule
    RuleExecutor(dbh, rules, scan_ids=["s"]).run()
    dbh.reads = reads
    return dbh


def test_every_rule_file_loads_and_names_itself():
    loader = RuleLoader(str(RULES_DIR))
    rules = loader.load_rules()
    assert loader.get_errors() == []
    assert {r["id"] + ".yaml" for r in rules} == {p.name for p in RULES_DIR.glob("*.yaml")} - {"template.yaml"}
    assert "set_a_meaningful_id_here" not in {r["id"] for r in rules}


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_rules_use_only_what_the_engine_knows(rule_id):
    rule = RULES[rule_id]
    field = re.compile(r"^((source|child|entity)\.)?(type|data|module)$")
    # Plain YAML must read the same rule: a repeated key would lose a block in any other reader.
    assert collect_blocks(yaml.safe_load(rule["rawYaml"])) == collect_blocks(rule)
    for block in collect_blocks(rule):
        for method in block:
            assert method["method"] in ("exact", "regex") and field.match(method["field"])
            values = method["value"] if isinstance(method["value"], list) else [method["value"]]
            for value in (re.sub(r"^not\s+", "", str(v)) for v in values):
                if method["method"] == "regex":
                    re.compile(value)
                elif method["field"].endswith("type"):
                    assert value in EVENT_TYPES
    for analysis in rule.get("analysis", []):
        assert hasattr(DefaultRuleExecutionStrategy, "_" + analysis["method"])
    for name in re.findall(r"\{([^}]+)\}", rule["headline"]):
        assert name == "count" or field.match(name)


def test_a_repeated_collect_key_keeps_every_block():
    rule = parse_rule("collections:\n  collect:\n    - {method: exact, field: type, value: A}\n"
                      "  collect:\n    - {method: exact, field: type, value: B}\n")
    assert [b[0]["value"] for b in collect_blocks(rule)] == ["A", "B"]


def test_the_other_rule_reader_agrees():
    raw = {r["id"]: collect_blocks(r) for r in SpiderFootHelpers.loadCorrelationRulesRaw(str(RULES_DIR))}
    assert raw == {k: collect_blocks(r) for k, r in RULES.items()}


def test_malicious_by_multiple_sources_counts_modules(monkeypatch):
    scan = Scan()
    scan.add("MALICIOUS_IPADDR", "a [192.0.2.5]", scan.ip, "sfp_a")
    scan.add("BLACKLISTED_IPADDR", "a [192.0.2.5]", scan.ip, "sfp_a")
    assert run(monkeypatch, scan, "multiple_malicious").titles == []
    scan.add("BLACKLISTED_IPADDR", "b [192.0.2.5]", scan.ip, "sfp_b")
    assert run(monkeypatch, scan, "multiple_malicious").titles == [
        "Entity considered malicious by multiple sources: 192.0.2.5"]


def test_affiliates_are_left_to_their_own_rule(monkeypatch):
    scan = Scan()
    other = scan.add("AFFILIATE_IPADDR", "198.51.100.9", scan.www)
    for module in ("sfp_a", "sfp_b"):
        scan.add("MALICIOUS_AFFILIATE_IPADDR", module, other, module)
    assert run(monkeypatch, scan, "multiple_malicious").titles == []
    assert len(run(monkeypatch, scan, "multiple_malicious_affiliate").titles) == 1


def test_results_are_grouped_by_the_host_they_belong_to(monkeypatch):
    scan = Scan()
    dev = scan.add("INTERNET_NAME", "dev.example.com", scan.domain)
    for host in (scan.www, dev):
        page = scan.add("LINKED_URL_INTERNAL", f"https://{host}/", host)
        for n in (1, 2):
            scan.add("VULNERABILITY_CVE_CRITICAL", f"CVE-{n}", page)
    assert run(monkeypatch, scan, "vulnerability_critical").titles == [
        "Critical-rated vulnerability found on www.example.com", "Critical-rated vulnerability found on dev.example.com"]


def test_stale_host_needs_three_kinds_of_sign_on_one_host(monkeypatch):
    scan = Scan()
    page = scan.add("LINKED_URL_INTERNAL", "https://www.example.com/", scan.www)
    scan.add("HTTP_CODE", "500", page)
    scan.add("SSL_CERTIFICATE_EXPIRED", "2020", scan.www)
    scan.add("SSL_CERTIFICATE_EXPIRED", "2019", scan.www)
    assert run(monkeypatch, scan, "stale_host").titles == []
    scan.add("ERROR_MESSAGE", "PHP Warning", page)
    assert run(monkeypatch, scan, "stale_host").titles == ["Potentially stale/unmaintained host: www.example.com"]


def test_found_only_by_the_first_collection(monkeypatch):
    scan = Scan()
    scan.add("INTERNET_NAME", "hidden.example.com", scan.domain, "sfp_dnsbrute")
    scan.add("INTERNET_NAME", "www.example.com", scan.domain, "sfp_dnsbrute")
    assert run(monkeypatch, scan, "host_only_from_bruteforce").titles == [
        "Host found only through bruteforcing: hidden.example.com"]


def test_an_address_inside_the_targets_network(monkeypatch):
    scan = Scan()
    scan.add("NETBLOCK_OWNER", "192.0.2.0/24", scan.ip)
    outside = scan.add("IP_ADDRESS", "198.51.100.1", scan.domain)
    for ip in (scan.ip, outside):
        scan.add("WIKIPEDIA_PAGE_EDIT", "https://en.wikipedia.org/x", ip)
    assert run(monkeypatch, scan, "egress_ip_from_wikipedia").titles == [
        "Wikipedia edit from IP within target-owned network: 192.0.2.5"]


def test_not_values_and_children(monkeypatch):
    scan = Scan()
    raw = scan.add("BASE64_DATA", "Ym9iQGV4YW1wbGUuY29t", scan.www)
    scan.add("EMAILADDR", "bob@example.com", raw)
    scan.add("HASH", "d41d8", raw)
    assert run(monkeypatch, scan, "data_from_base64").titles == [
        "Interesting data was found within base64-encoded data: 'bob@example.com'"]


def test_cloud_buckets_by_how_they_were_found(monkeypatch):
    scan = Scan()
    link = scan.add("LINKED_URL_EXTERNAL", "https://a.s3.amazonaws.com/x", scan.www)
    for source, name in ((link, "https://a.s3.amazonaws.com"), (scan.domain, "https://b.s3.amazonaws.com")):
        scan.add("CLOUD_STORAGE_BUCKET_OPEN", "5 files", scan.add("CLOUD_STORAGE_BUCKET", name, source))
    assert run(monkeypatch, scan, "cloud_bucket_open").titles == [
        "Cloud storage bucket found open: https://a.s3.amazonaws.com"]
    assert run(monkeypatch, scan, "cloud_bucket_open_related").titles == [
        "Potentially relevant cloud storage bucket found open: https://b.s3.amazonaws.com"]


def test_outliers(monkeypatch):
    scan = Scan()
    for _ in range(19):
        scan.add("GEOINFO", "Perth, Australia", scan.ip)
    scan.add("GEOINFO", "Reykjavik, Iceland", scan.ip)
    assert run(monkeypatch, scan, "geo_outlier_hosting").titles == ["Infrastructure in unusual location: Reykjavik, Iceland"]


@pytest.mark.parametrize("host,found", [("dev.example.com", True), ("api-test2.example.com", True),
                                        ("testserver.example.com", True), ("mydevbox.example.com", True),
                                        ("stage.example.com", True), ("latest.example.com", True),
                                        ("backstage.example.com", False), ("www.example.com", False)])
def test_development_hosts(monkeypatch, host, found):
    scan = Scan()
    scan.add("INTERNET_NAME", host, scan.domain)
    assert bool(run(monkeypatch, scan, "dev_or_test_system").titles) is found


@pytest.mark.parametrize("ip,found", [("10.1.2.3", True), ("172.20.0.1", True), ("192.168.1.1", True),
                                      ("172.32.0.1", False), ("110.1.2.3", False)])
def test_internal_addresses(monkeypatch, ip, found):
    scan = Scan()
    scan.add("IP_ADDRESS", ip, scan.www, "sfp_dnsresolve")
    assert bool(run(monkeypatch, scan, "internal_host").titles) is found


def test_a_scan_is_read_once_for_all_rules(monkeypatch):
    dbh = run(monkeypatch, Scan(), list(RULES.values()))
    assert dbh.reads == ["s"]
    assert not [t for t in dbh.titles if "{" in t]


def test_a_loop_between_results_ends(monkeypatch):
    scan = Scan()
    a = scan.add("DNS_TEXT", "a", "h99")
    scan.events[-1]["source_event_hash"] = scan.add("DNS_TEXT", "b", a)
    assert run(monkeypatch, scan, "dns_txt_sensitive").titles == []


def test_accounts_are_one_finding_for_each_user_name_and_none_is_left_out(monkeypatch):
    scan = Scan()
    hashes = []
    for user, count in (("alice", 40), ("bob", 2)):
        name = scan.add("USERNAME", user, scan.domain, "sfp_accounts")
        hashes += [scan.add("ACCOUNT_EXTERNAL_OWNED", f"Site {n} (Category: social)", name, "sfp_accounts") for n in range(count)]
    hashes.append(scan.add("ACCOUNT_EXTERNAL_OWNED", "Straight from the target", "ROOT"))
    stored = []
    create = Dbh.correlationResultCreate
    monkeypatch.setattr(Dbh, "correlationResultCreate", lambda self, **kw: stored.extend(kw["eventHashes"]) or create(self, **kw))
    dbh = run(monkeypatch, scan, "account_external")
    assert sorted(dbh.titles) == ["External accounts found for alice: 40", "External accounts found for bob: 2",
                                  "External accounts found for example.com: 1"]
    assert sorted(stored) == sorted(hashes)


def test_leak_index_records_are_one_finding_for_each_search(monkeypatch):
    """25 Intelligence X records of a Dark Web scan led to no finding at all."""
    scan = Scan()
    for n in range(25):
        scan.add("LEAKSITE_URL", f"https://intelx.io/?did={n}", scan.domain, "sfp_intelx")
    dbh = run(monkeypatch, scan, "leak_index_mention")
    assert dbh.titles == ["Leak index records that mention example.com: 25"] and len(dbh.hashes) == 25
    assert RULES["leak_index_mention"]["meta"]["risk"] == "LOW"


def test_an_email_address_is_in_one_breach_finding_or_the_other(monkeypatch):
    scan = Scan()
    mail = scan.add("EMAILADDR", "a@example.com", scan.domain)
    scan.add("EMAILADDR_COMPROMISED", "a@example.com [One]", mail)
    assert run(monkeypatch, scan, "email_in_breach").titles == ["Email address reported in one breach: a@example.com [One]"]
    assert run(monkeypatch, scan, "email_in_multiple_breaches").titles == []
    scan.add("EMAILADDR_COMPROMISED", "a@example.com [Two]", mail)
    assert run(monkeypatch, scan, "email_in_breach").titles == []
    assert len(run(monkeypatch, scan, "email_in_multiple_breaches").titles) == 1


LEAK_TYPES = sorted(t for t in EVENT_TYPES if re.search("LEAK|COMPROMISED|DARKNET|DEFACED", t))


@pytest.mark.parametrize("event_type", LEAK_TYPES)
def test_every_leak_or_breach_record_reaches_a_finding(monkeypatch, event_type):
    scan = Scan()
    scan.add(event_type, "a record", scan.domain)
    rules = [r for r in RULES.values() if (r["meta"].get("scope") or "scan") != "workspace"]
    dbh = run(monkeypatch, scan, rules)
    assert dbh.titles, f"no rule reads {event_type}"


def test_a_thousand_internal_names_are_one_finding(monkeypatch):
    scan = Scan()
    for n in range(1000):
        name = scan.add("INTERNET_NAME", f"h{n}.example.com", scan.domain)
        scan.add("INTERNET_NAME_INTERNAL_ONLY", f"h{n}.example.com", name, "sfp_dnsresolve")
    found = run(monkeypatch, scan, "internal_only_name")
    assert found.titles == ["Names known only on the scanner's own network: 1000"] and len(found.hashes) == 1000


def test_a_recognised_product_is_not_counted_as_a_vulnerability(monkeypatch):
    scan = Scan()
    for module in ("sfp_ai_exposure", "sfp_edge_gateway"):
        scan.add("VULNERABILITY_GENERAL", f"Product seen by {module}. Version unknown.", scan.www, module)
    assert run(monkeypatch, scan, "vulnerability_mediumlow").titles == []
    for data in ("weak ciphers", "weak protocol"):
        scan.add("VULNERABILITY_GENERAL", data, scan.www, "sfp_tool_sslscan")
    assert run(monkeypatch, scan, "vulnerability_mediumlow").titles
