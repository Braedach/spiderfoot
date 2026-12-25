"""What code puts in an AI report: exact counts, sources from the data, and marks on CVE numbers the scan does not have."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

import spiderfoot.agents.report_generator as rg
from spiderfoot.agents import service
from spiderfoot.agents.base import AgentConfig, token_usage
from spiderfoot.agents.report_checks import cves_in, mark_foreign_cves, mark_listed_cves, render_facts
from spiderfoot.agents.report_digest import build_digest, render_appendix, render_digest, summarise_log


def row(etype, data, module="sfp_test", hash_=None, src="ROOT"):
    return (1, data, module, hash_ or f"{etype}{data}{module}", etype, src, 100, 100, 0)


ROOT = (1, "example.com", "", "ROOT", "ROOT", "ROOT", 100, 100, 0)


def scan(rows, **kw):
    return build_digest([ROOT, *rows], target="example.com", target_type="INTERNET_NAME", **kw)


def test_every_type_has_a_count_also_beyond_the_most_common():
    rows = [row(f"TYPE_{i}", f"v{n}") for i in range(40) for n in range(5)] + [row("RAW_DNS_RECORDS", str(n)) for n in range(4)]
    d = scan(rows)
    assert "RAW_DNS_RECORDS 4" in render_digest(d) and "| RAW_DNS_RECORDS | 4 | 4 |" in render_facts(d)


def test_the_same_value_from_two_modules_is_two_results_and_one_value():
    d = scan([row("TCP_PORT_OPEN", "www.example.com:443", m) for m in ("sfp_a", "sfp_b")])
    assert "TCP_PORT_OPEN 2 (1 different)" in render_digest(d) and "Open ports 1" in render_digest(d)


def test_the_module_counts_tell_switched_on_from_gave_results():
    rows = [row("INTERNET_NAME", f"h{i}.example.com", f"sfp_m{i}") for i in range(36)]
    outcomes = [{"module": f"sfp_m{i}", "source": f"S{i}", "state": "ran"} for i in range(114)]
    outcomes += [{"module": f"sfp_x{i}", "source": f"X{i}", "state": "stopped", "reason": "unreachable"} for i in range(2)]
    for text in (render_digest(scan(rows, outcomes=outcomes)), render_facts(scan(rows, outcomes=outcomes))):
        assert "116 modules were switched on; 36 gave results; 114 finished their work" in text
        assert "2 could not check their source" in text
    assert "sfp_m35 1" in render_digest(scan(rows))                     # every module, not the fifteen busiest


def test_an_older_scan_still_says_how_many_modules_were_switched_on():
    d = scan([row("INTERNET_NAME", "a.example.com")], switched_on=["sfp_a", "sfp_b", "sfp__stor_db", ""])
    assert "2 modules were switched on; 1 gave results." in render_facts(d)


def test_counts_inside_log_messages_stay_readable():
    log = [(1, "m", "WARNING", f"{n} of 689 account sites did not answer") for n in (54, 60, 65)]
    log += [(1, "m", "ERROR", f"No answer from 192.0.2.{n}") for n in (1, 2)]
    assert summarise_log(log) == [(3, "54 to 65 of 689 account sites did not answer"), (2, "No answer from 192.0.2.#")]


def test_log_messages_beyond_the_limit_are_counted():
    log = [(1, "m", "ERROR", f"failure {'x' * n} here") for n in range(1, 15)]
    assert summarise_log(log)[-1] == (2, "(other errors and warnings, of 2 further kinds: see the scan log)")


def test_the_facts_name_the_modules_that_reported_a_port():
    facts = render_facts(scan([row("TCP_PORT_OPEN", "www.example.com:53", "sfp_portscan_tcp")]))
    assert "TCP_PORT_OPEN: www.example.com:53 [sfp_portscan_tcp]" in facts


def test_a_cve_the_scan_does_not_have_is_marked_and_named_at_the_top():
    known = cves_in(["CVE-2024-1111 (score 9)"])
    text, foreign = mark_foreign_cves("# Report\n\ncve-2024-1111 and CVE\u20112023\u20112222, "
                                      "[CVE-2023-2222](https://nvd.nist.gov/vuln/detail/CVE-2023-2222).", known)
    assert foreign == ["CVE-2023-2222"]
    assert text.startswith("# Report\n\n> **Check:** the AI model named 1 CVE number(s)")
    assert "cve-2024-1111 and" in text and "detail/CVE-2023-2222)" in text      # a known one and an address stay as they are
    assert text.count("(not in this scan)") == 2


def test_a_report_with_only_known_cves_is_not_touched():
    assert mark_foreign_cves("# R\n\nCVE-2024-1111", {"CVE-2024-1111"}) == ("# R\n\nCVE-2024-1111", [])


@pytest.mark.parametrize("usage, expected", [
    ({"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}, (100, 20)),
    (SimpleNamespace(input_tokens=5, cache_creation_input_tokens=90, cache_read_input_tokens=None, output_tokens=7), (95, 7)),
    (None, (0, 0)),
])
def test_tokens_are_read_from_every_kind_of_provider(usage, expected):
    assert token_usage(usage) == expected


class _Agent(rg.ReportGeneratorAgent):
    """Fails once, after the provider has counted its tokens, then answers."""
    attempts = 0

    async def call_llm(self, messages, **kwargs):
        self.attempts += 1
        self._add_tokens({"prompt_tokens": 1000, "completion_tokens": 10 * self.attempts})
        if self.attempts == 1:
            raise RuntimeError("empty answer")
        return "# R\n\nCVE-2020-9999 and CVE-2024-1111"


def test_the_stored_report_has_its_tokens_and_the_marked_cves(monkeypatch):
    monkeypatch.setattr(rg, "_get_qdrant_context", lambda *a, **k: {"available": False})
    monkeypatch.setattr(rg, "_load_digest", lambda ids, target: {
        "text": "SCAN DIGEST", "appendix": "## Scan facts", "digests": [{"scan_id": "S1", "cves": ["CVE-2024-1111"]}]})

    async def no_wait(_):
        pass
    monkeypatch.setattr(asyncio, "sleep", no_wait)
    agent = _Agent(AgentConfig(name="report_generator", llm_model="m"))
    result = asyncio.run(agent.process_event({"scan_id": "S1", "target": "example.com", "stats": {"total_events": 7}})).to_dict()
    assert result["data"]["tokens"] == {"sent": 2000, "written": 30}
    assert result["data"]["cves_not_in_scan"] == ["CVE-2020-9999"]
    saved = []
    monkeypatch.setattr(service, "_get_report_store", lambda: SimpleNamespace(save_for_scans=lambda report, *a, **k: saved.append(report) or True))
    service._persist_report(service.ReportRequest(scan_id="S1", target="example.com"), result, 5.0)
    assert saved[0]["total_tokens_used"] == 2030 and saved[0]["metadata"]["cves_not_in_scan"] == ["CVE-2020-9999"]


def _breach(**outcome):
    return {"module": "sfp_hudsonrock", "source": "Hudson Rock", "state": "ran", **outcome}


@pytest.mark.parametrize("outcomes, switched_on, line, none_consulted", [
    ([_breach(answered=1)], (), "Asked and answered, nothing found: Hudson Rock (sfp_hudsonrock)", False),
    ([_breach(answered=0)], (), "no answered request was recorded", True),
    ([_breach(answered=0, state="partial", reason="unreachable")], (), "Not consulted, or no answer: Hudson Rock", True),
    ([_breach(answered=0, state="stopped", reason="key-missing")], (), "Not consulted, or no answer: Hudson Rock", True),
    ([_breach(answered=2, state="partial", reason="rate-limited")], (), "Asked, but not every request was answered", False),
    ([], ("sfp_hudsonrock",), "did not record whether they were asked: sfp_hudsonrock", False),
])
def test_a_breach_check_without_results_is_not_a_breach_check_never_made(outcomes, switched_on, line, none_consulted):
    d = scan([], outcomes=outcomes, switched_on=switched_on)
    assert line in d["breach_checks"][0] and line in render_digest(d)
    assert any("No breach or leak database was consulted" in said for said in d["not_tested"]) is none_consulted


def test_a_name_only_the_scanner_s_network_knows_is_marked_wherever_it_is_listed():
    rows = [row("INTERNET_NAME", "nas.example.com", "sfp_crt", "h1"), row("INTERNET_NAME", "old.example.com", "sfp_crt", "h2"),
            row("INTERNET_NAME", "www.example.com", "sfp_crt", "h3"),
            row("INTERNET_NAME_INTERNAL_ONLY", "nas.example.com", "sfp_dnsresolve", "h4", "h1"),
            row("INTERNAL_IP_ADDRESS", "10.0.0.5", "sfp_dnsresolve", "h5", "h2"),       # a scan from before the new type
            row("IP_ADDRESS", "203.0.113.4", "sfp_dnsresolve", "h6", "h3")]
    d = scan(rows)
    assert set(d["seen_only_inside"]) == {"nas.example.com", "old.example.com"}
    lines = render_digest(d).splitlines()
    for name, marked in (("nas", True), ("old", True), ("www", False)):
        line = next(x for x in lines if x.startswith(f"  - {name}.example.com  (source"))
        assert ("NOT CONFIRMED FROM OUTSIDE" in line) is marked
    assert "- nas.example.com: the public DNS has no address for it" in render_facts(d)
    assert "nas.example.com [sfp_crt] (not confirmed from outside)" in render_appendix(d)
    assert "never write that it \"might be reachable\"" in rg.SYSTEM_PROMPT


def test_an_address_the_public_dns_confirms_is_not_marked():
    d = scan([row("INTERNET_NAME", "vpn.example.com", "sfp_crt", "h1"),
              row("INTERNAL_IP_ADDRESS", "10.0.0.5", "sfp_dnsresolve", "h2", "h1"),
              row("INTERNAL_IP_IN_PUBLIC_DNS", "vpn.example.com resolves to 10.0.0.5", "sfp_dnsresolve", "h3", "h2")])
    assert d["seen_only_inside"] == {}


def test_leak_records_are_counted_by_what_they_matched():
    rows = [row("DOMAIN_NAME", "example.com", "sfp_x", "dom"), row("IP_ADDRESS", "203.0.113.9", "sfp_dnsresolve", "ip", "dom"),
            row("CO_HOSTED_SITE", "other.example.net", "sfp_y", "co", "ip")]
    rows += [row("LEAKSITE_URL", f"https://leaks.example/{n}", "sfp_intelx", f"a{n}", "ip") for n in range(5)]
    rows += [row("LEAKSITE_URL", f"https://leaks.example/d{n}", "sfp_intelx", f"b{n}", "dom") for n in range(2)]
    rows += [row("LEAKSITE_CONTENT", "text", "sfp_pastebin", "c", "b1")]        # below a record: what that record matched
    d = scan(rows)
    text = ("5 matched 203.0.113.9 (an address, not the name; 1 other site(s) were found on it); "
            "2 matched example.com (the scan's target)")
    assert f"LEAKSITE_URL: {text}" in render_digest(d) and f"what they matched: {text}" in render_digest(d)
    assert d["leaks_by_match"]["LEAKSITE_CONTENT"] == [{"value": "example.com", "note": "the scan's target", "count": 1}]
    assert "| LEAKSITE_URL | 203.0.113.9 (an address, not the name; 1 other site(s) were found on it) | 5 |" in render_facts(d)


def test_a_wildcard_in_the_internal_dns_does_not_fill_the_report():
    rows = [row("INTERNET_NAME", f"h{n}.example.com", "sfp_x", f"n{n}") for n in range(1000)]
    rows += [row("INTERNET_NAME_INTERNAL_ONLY", f"h{n}.example.com", "sfp_dnsresolve", f"i{n}", f"n{n}") for n in range(1000)]
    d = scan(rows)
    assert "and 850 more" in render_digest(d) and "and 850 more" in render_facts(d)
    assert render_appendix(d).count("(not confirmed from outside)") == 1000


def test_flaws_listed_for_a_recognised_product_are_not_presented_as_found():
    listing = "n8n exposed at flow.example.com.\nVersion unknown.\n - CVE-2025-1111: a\n - CVE-2025-2222: b"
    d = scan([row("VULNERABILITY_GENERAL", listing, "sfp_ai_exposure"),
              row("VULNERABILITY_CVE_HIGH", "CVE-2025-2222\nScore: 8", "sfp_cve_by_version")])
    assert d["cves_listed"] == ["CVE-2025-1111"]            # the other one was matched against a version as well
    assert "[PRODUCT RECOGNISED ONLY" in render_digest(d)
    assert "It did not find that the installed version has them: CVE-2025-1111." in render_facts(d)
    text, named = mark_listed_cves("CVE-2025-1111 is verified, CVE-2025-2222 too.", d["cves_listed"])
    assert text == "CVE-2025-1111 (listed for the product, not confirmed) is verified, CVE-2025-2222 too."
    assert named == ["CVE-2025-1111"] and mark_listed_cves(text, d["cves_listed"])[0] == text


def test_a_port_on_an_address_that_names_share_belongs_to_the_address():
    names = [row("INTERNET_NAME", f"{n}.example.com", hash_=n) for n in ("media", "wiki", "alone")]
    ips = [row("IP_ADDRESS", ip, "sfp_dnsresolve", hash_=f"ip{n}", src=n)
           for n, ip in (("media", "192.0.2.1"), ("wiki", "192.0.2.1"), ("alone", "192.0.2.9"))]
    ports = [row("TCP_PORT_OPEN", f"{n}.example.com:81", "sfp_tool_naabu", src=n) for n in ("media", "alone")]
    text = render_digest(scan(names + ips + ports))
    assert "media.example.com:81  (source: sfp_tool_naabu)  [ADDRESS SHARED BY 2 NAMES" in text
    assert "alone.example.com:81  (source: sfp_tool_naabu)\n" in text


def test_the_report_is_told_that_nobody_checked_for_redirects():
    assert "Whether plain HTTP is redirected to HTTPS was not checked" in render_digest(scan([row("INTERNET_NAME", "a.example.com")]))
