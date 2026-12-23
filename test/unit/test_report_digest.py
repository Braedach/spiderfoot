"""The AI report's digest, for every search type (domain, IP, netblock, ASN, email, phone, person name). Synthetic scans
only: documentation addresses (RFC 5737) and example names."""
from __future__ import annotations

from itertools import count

from spiderfoot.agents.report_digest import (
    build_digest, make_scope_check, not_tested, render_appendix, render_digest, summarise_log,
)

_n = count(1)


def row(etype, data, module="sfp_test", src="ROOT", risk=0):
    """An event row as SpiderFootDb.scanResultEvent() returns it."""
    return (1.0, data, module, f"h{next(_n)}", etype, src, 100, 100, risk)


def child(parent, etype, data, module="sfp_test"):
    return row(etype, data, module, src=parent[3])


def digest(rows, target, ttype, log=(), modules=None):
    return build_digest(rows, target=target, target_type=ttype, log_entries=log, modules_run=modules)


def types_of(d):
    return {g["type"]: g for g in d["findings"]}


def shown(d, etype):
    return [i["data"] for i in types_of(d)[etype]["shown"]]


# ------------------------------------------------------------------------------------------------ domain


def domain_scan():
    www = row("INTERNET_NAME", "www.example.com", "sfp_dnsresolve")
    other = row("INTERNET_NAME", "tenant.other.net", "sfp_rapiddns")
    ip = child(www, "IP_ADDRESS", "192.0.2.5", "sfp_dnsresolve")
    return [
        row("ROOT", "example.com"), www, other, ip, row("IP_ADDRESS", "192.0.2.99", "sfp_rapiddns"),
        row("TCP_PORT_OPEN", "192.0.2.5:443", "sfp_nmap"), row("TCP_PORT_OPEN", "192.0.2.99:22", "sfp_nmap"),
        row("SSL_CERTIFICATE_EXPIRED", "www.example.com: expired 2026-06-21", "sfp_tool_tlsx"),
        row("INTERESTING_FILE", "https://www.example.com/admin/clients.xls", "sfp_tool_nikto"),
        row("INTERESTING_FILE", "https://www.example.com/pr/report.pdf", "sfp_intfiles"),
        row("INTERESTING_FILE", "https://www.example.com/pr/report.pdf", "sfp_tool_nikto"),
        row("EMAILADDR", "staff@example.com", "sfp_email"), row("AFFILIATE_EMAILADDR", "person@other.net", "sfp_email"),
        row("HUMAN_NAME", "Pat Example", "sfp_names"), row("CO_HOSTED_SITE", "neighbour.example", "sfp_hackertarget"),
        row("SIMILARDOMAIN", "examp1e-lookalike.net", "sfp_tldsearch"),
    ]


def test_domain_scan_keeps_what_is_the_targets_and_counts_the_rest():
    d = digest(domain_scan(), "example.com", "INTERNET_NAME")
    assert shown(d, "INTERNET_NAME") == ["www.example.com"]
    assert shown(d, "IP_ADDRESS") == ["192.0.2.5"]                          # resolved from an in-scope name
    assert shown(d, "TCP_PORT_OPEN") == ["192.0.2.5:443"]
    assert shown(d, "SSL_CERTIFICATE_EXPIRED") == ["www.example.com: expired 2026-06-21"]
    assert d["context_counts"]["TCP_PORT_OPEN"] == 1 and d["context_counts"]["INTERNET_NAME"] == 1
    assert d["context_counts"]["CO_HOSTED_SITE"] == 1 and d["context_counts"]["SIMILARDOMAIN"] == 1


def _sections(text):
    """(in-scope part, context part) of the rendered digest."""
    head, _, rest = text.partition("── RELATED CONTEXT")
    return head, rest


def test_domain_scan_provides_other_peoples_details_but_only_in_their_own_labelled_section():
    """Provide the data, label it, let the model judge: nothing is withheld from the model."""
    text = render_digest(digest(domain_scan(), "example.com", "INTERNET_NAME"))
    findings, rest = _sections(text)
    context, _, third = rest.partition("── THIRD-PARTY PERSONAL DATA")
    assert "person@other.net" in third and "Pat Example" in third             # provided, to the model
    for private in ("person@other.net", "Pat Example"):
        assert private not in findings and private not in context, private    # never mixed into findings or context
    assert "NOT the target's exposure" in third
    for other in ("tenant.other.net", "192.0.2.99", "neighbour.example", "examp1e-lookalike.net"):
        assert other not in findings, other                                  # other hosts never in the findings
        assert other in context or other in third, other                     # but present, as context
    assert "NOT the target" in context
    assert "staff@example.com" in findings                                   # the target's own staff address


def test_a_file_one_heuristic_scanner_reported_alone_is_marked_unverified_and_a_corroborated_one_is_not():
    d = digest(domain_scan(), "example.com", "INTERNET_NAME")
    files = {i["data"]: i for i in types_of(d)["INTERESTING_FILE"]["shown"]}
    assert files["https://www.example.com/admin/clients.xls"]["verified"] is False
    assert files["https://www.example.com/pr/report.pdf"]["verified"] is True
    assert "UNVERIFIED" in render_digest(d)


def test_counts_are_for_the_whole_scan_not_a_sample():
    rows = domain_scan() + [row("LINKED_URL_INTERNAL", f"https://www.example.com/p{i}", "sfp_spider") for i in range(5000)]
    d = digest(rows, "example.com", "INTERNET_NAME")
    assert dict(d["by_type"])["LINKED_URL_INTERNAL"] == 5000 and d["total_events"] == len(rows) - 1   # minus ROOT
    assert dict(d["by_module"])["sfp_spider"] == 5000


# ------------------------------------------------------------------------------------------------ IP address


def ip_scan():
    root = row("ROOT", "203.0.113.10")
    ptr = child(root, "INTERNET_NAME", "host.isp.example", "sfp_dnsresolve")
    neighbour = row("IP_ADDRESS", "203.0.113.55", "sfp_internetdb")
    rows = [root, ptr, neighbour,
            child(neighbour, "GEOINFO", "Melbourne, Victoria, AU", "sfp_ipapico"),
            child(root, "GEOINFO", "Perth, Western Australia, AU", "sfp_ipapico"),
            row("TCP_PORT_OPEN", "203.0.113.10:8080", "sfp_nmap"), row("TCP_PORT_OPEN", "203.0.113.55:445", "sfp_internetdb"),
            row("TCP_PORT_OPEN_BANNER", "203.0.113.10:8080 - Apache Tomcat", "sfp_nmap"),
            row("PROVIDER_HOSTING", "Example ISP", "sfp_hosting"), row("BGP_AS_MEMBER", "64496", "sfp_ripe"),
            row("NETBLOCK_OWNER", "203.0.113.0/24", "sfp_ripe"), row("COUNTRY_NAME", "Australia", "sfp_countryname"),
            child(neighbour, "VULNERABILITY_CVE_HIGH", "CVE-2026-0001", "sfp_internetdb"),
            child(root, "VULNERABILITY_CVE_LOW", "CVE-2026-0002", "sfp_internetdb")]
    rows += [row("CO_HOSTED_SITE", f"tenant{i}.example", "sfp_rapiddns") for i in range(193)]
    rows += [row("INTERNET_NAME", f"stale{i}.example", "sfp_rapiddns") for i in range(40)]
    return rows


def test_ip_scan_reports_the_address_and_its_network_and_reduces_193_neighbours_to_a_count():
    """The rc.39 incident shape: the report was 95% about other organisations."""
    d = digest(ip_scan(), "203.0.113.10", "IP_ADDRESS")
    assert shown(d, "TCP_PORT_OPEN") == ["203.0.113.10:8080"]
    assert shown(d, "INTERNET_NAME") == ["host.isp.example"]                 # the reverse-DNS name only
    assert shown(d, "PROVIDER_HOSTING") == ["Example ISP"] and shown(d, "BGP_AS_MEMBER") == ["64496"]
    assert shown(d, "NETBLOCK_OWNER") == ["203.0.113.0/24"]
    assert d["context_counts"]["CO_HOSTED_SITE"] == 193 and d["context_counts"]["INTERNET_NAME"] == 40
    assert d["context_counts"]["TCP_PORT_OPEN"] == 1
    findings, context = _sections(render_digest(d))
    assert "tenant0.example" not in findings and "stale0.example" not in findings and "203.0.113.55" not in findings
    assert "tenant0.example" in context and "tenant99.example" in context     # the first 100 co-hosted sites are listed
    assert "… 93 more (see Appendix A)" in context                            # the rest are counted, and all are in the appendix
    assert "stale39.example" in context                                      # all 40 related names fit


def test_a_finding_is_judged_by_the_host_it_was_found_on_not_by_what_its_text_says():
    """The rc.39 IP report listed CVEs and locations of neighbouring organisations as the target's findings."""
    d = digest(ip_scan(), "203.0.113.10", "IP_ADDRESS")
    assert "VULNERABILITY_CVE_HIGH" not in types_of(d)                      # found on a neighbour: context
    assert shown(d, "VULNERABILITY_CVE_LOW") == ["CVE-2026-0002"]           # found on the target: a finding
    assert shown(d, "GEOINFO") == ["Perth, Western Australia, AU"]
    findings, context = _sections(render_digest(d))
    assert "Melbourne" not in findings and "CVE-2026-0001" not in findings
    assert "CVE-2026-0001" in context and "Melbourne" in context            # still available to mention as context


# ------------------------------------------------------------------------------------------------ netblock and ASN


def test_netblock_scan_scope_is_the_block():
    rows = [row("ROOT", "198.51.100.0/24"), row("TCP_PORT_OPEN", "198.51.100.7:22", "sfp_nmap"),
            row("TCP_PORT_OPEN", "198.51.101.7:22", "sfp_nmap"), row("IP_ADDRESS", "198.51.100.7", "sfp_dnsresolve")]
    d = digest(rows, "198.51.100.0/24", "NETBLOCK_OWNER")
    assert shown(d, "TCP_PORT_OPEN") == ["198.51.100.7:22"] and d["context_counts"]["TCP_PORT_OPEN"] == 1


def test_a_private_range_is_flagged_as_an_internal_scan_and_the_digest_says_so():
    rows = [row("ROOT", "10.20.30.0/24"), row("TCP_PORT_OPEN", "10.20.30.1:8443", "sfp_nmap")]
    d = digest(rows, "10.20.30.0/24", "NETBLOCK_OWNER")
    assert d["internal"] is True
    assert "SCAN TYPE: INTERNAL NETWORK SCAN" in render_digest(d)


def test_a_public_range_and_a_domain_are_not_internal_scans():
    d = digest([row("ROOT", "198.51.100.0/24")], "198.51.100.0/24", "NETBLOCK_OWNER")
    assert d["internal"] is False and "INTERNAL NETWORK SCAN" not in render_digest(d)
    assert digest(domain_scan(), "example.com", "INTERNET_NAME")["internal"] is False


def test_asn_scan_reports_registry_facts_as_the_targets_own_and_treats_every_host_as_context():
    rows = [row("ROOT", "AS64496"), row("BGP_AS_OWNER", "64496", "sfp_ripe"),
            row("NETBLOCK_OWNER", "192.0.2.0/24", "sfp_ripe"), row("NETBLOCK_OWNER", "198.51.100.0/24", "sfp_ripe"),
            row("NETBLOCK_WHOIS", "netname: EXAMPLE-NET country: AU", "sfp_whois"),
            row("COMPANY_NAME", "Example Networks Pty Ltd", "sfp_company"),
            row("TCP_PORT_OPEN", "192.0.2.9:80", "sfp_internetdb")]
    d = digest(rows, "AS64496", "BGP_AS_OWNER")
    assert shown(d, "NETBLOCK_OWNER") == ["192.0.2.0/24", "198.51.100.0/24"]
    assert shown(d, "COMPANY_NAME") == ["Example Networks Pty Ltd"] and shown(d, "BGP_AS_OWNER") == ["64496"]
    assert "TCP_PORT_OPEN" not in types_of(d) and d["context_counts"]["TCP_PORT_OPEN"] == 1
    assert any("application layer was not tested" in line for line in d["not_tested"])


# ------------------------------------------------------------------------------------------------ people


def email_scan():
    return [row("ROOT", "pat@example.com"), row("EMAILADDR", "pat@example.com", "SpiderFoot UI"),
            row("USERNAME", "patexample", "sfp_gravatar"), row("USERNAME", "pat", "sfp_tool_user_scanner"),
            row("ACCOUNT_EXTERNAL_OWNED", "Gravatar (Category: social)", "sfp_gravatar"),
            row("ACCOUNT_EXTERNAL_OWNED", "GitHub (Category: coding)", "sfp_accounts"),
            row("ACCOUNT_EXTERNAL_OWNED", "GitHub (Category: coding)", "sfp_tool_maigret"),
            row("RAW_RIR_DATA", '{"tool": "maigret", "site": "GitHub", "details": {"name": "Pat Example"}}', "sfp_tool_maigret"),
            row("RAW_RIR_DATA", '{"huge": "nmap blob"}', "sfp_nmap")]


def test_email_scan_lists_the_targets_accounts_usernames_and_the_structured_records():
    d = digest(email_scan(), "pat@example.com", "EMAILADDR")
    assert {a["data"] for a in d["own_addresses"]} == {"pat@example.com", "patexample", "pat"}
    assert shown(d, "ACCOUNT_EXTERNAL_OWNED") == ["Gravatar (Category: social)", "GitHub (Category: coding)"]
    assert [r["module"] for r in d["records"]] == ["sfp_tool_maigret"]       # a port scanner's blob is not a record
    text = render_digest(d)
    assert "STRUCTURED RECORDS" in text and "Pat Example" in text


def test_a_username_match_is_marked_unconfirmed_for_every_person_search():
    for ttype, target in (("EMAILADDR", "pat@example.com"), ("HUMAN_NAME", "Pat Example"), ("PHONE_NUMBER", "+61400000000"),
                          ("USERNAME", "patexample")):
        assert any("unconfirmed" in line for line in not_tested(set(), ttype)), ttype
        assert "unconfirmed" in render_digest(digest([row("ROOT", target)], target, ttype)).lower()


def test_phone_scan_keeps_the_phone_record_and_telco_facts():
    rec = ('{"number": "+61412345678", "valid": true, "line_type": "Mobile", "carrier": "Example Telco", '
           '"note": "original allocation"}')
    rows = [row("ROOT", "+61412345678"), row("PHONE_NUMBER", "+61412345678", "SpiderFoot UI"),
            row("PROVIDER_TELCO", "Example Telco", "sfp_phone"), row("PHONE_NUMBER_TYPE", "Mobile", "sfp_phone"),
            row("COUNTRY_NAME", "Australia", "sfp_countryname"), row("RAW_RIR_DATA", rec, "sfp_phone")]
    d = digest(rows, "+61412345678", "PHONE_NUMBER")
    assert shown(d, "PROVIDER_TELCO") == ["Example Telco"] and shown(d, "PHONE_NUMBER_TYPE") == ["Mobile"]
    assert d["records"][0]["module"] == "sfp_phone" and "original allocation" in d["records"][0]["data"]
    assert {a["data"] for a in d["own_addresses"]} == {"+61412345678"}


def test_name_scan_lists_every_account_up_to_the_cap_and_reports_the_exact_total_beyond_it():
    rows = [row("ROOT", "Pat Example")] + [row("ACCOUNT_EXTERNAL_OWNED", f"Site{i} (Category: social)", "sfp_accounts")
                                           for i in range(250)]
    d = digest(rows, "Pat Example", "HUMAN_NAME")
    group = types_of(d)["ACCOUNT_EXTERNAL_OWNED"]
    assert group["total"] == 250 and len(group["shown"]) == 200
    assert "and 50 more of this type (see Appendix A)" in render_digest(d)
    assert "Site249 (Category: social)" in render_appendix(d)                  # the appendix has all 250
    small = digest(rows[:114], "Pat Example", "HUMAN_NAME")                    # 113 accounts: all listed, none cut
    assert len(types_of(small)["ACCOUNT_EXTERNAL_OWNED"]["shown"]) == 113


def test_a_person_scans_hosts_are_all_context():
    rows = [row("ROOT", "Pat Example"), row("INTERNET_NAME", "pat-example.example", "sfp_accounts"),
            row("TCP_PORT_OPEN", "192.0.2.1:80", "sfp_internetdb")]
    d = digest(rows, "Pat Example", "HUMAN_NAME")
    assert "TCP_PORT_OPEN" not in types_of(d) and d["context_counts"]["TCP_PORT_OPEN"] == 1


# ------------------------------------------------------------------------------------------------ limitations, not tested


def test_the_scan_logs_failures_are_summarised_with_repeats_grouped():
    log = [(1, "plugin", "ERROR", f"No response from crt.sh for certificate {i}") for i in range(40)]
    log += [(2, "plugin", "WARNING", "Gobuster execution timed out after 300s")] * 3
    log += [(3, "core", "STATUS", "Scan initiated"), (4, "plugin", "ERROR", "Full traceback: Traceback ...")]
    assert summarise_log(log) == [(40, "No response from crt.sh for certificate #"),
                                  (3, "Gobuster execution timed out after #s")]
    text = render_digest(digest(domain_scan(), "example.com", "INTERNET_NAME", log=log))
    assert "40 x No response from crt.sh" in text and "COVERAGE AND LIMITATIONS" in text


def test_a_clean_log_says_so():
    assert "no errors or warnings were logged" in render_digest(digest(domain_scan(), "example.com", "INTERNET_NAME"))


def test_application_testing_is_reported_as_not_done_unless_a_tool_for_it_ran():
    assert any("application layer was not tested" in x for x in not_tested({"sfp_nmap"}, "INTERNET_NAME"))
    assert any("application layer was not tested" in x for x in not_tested({"sfp_nmap"}, "IP_ADDRESS"))
    assert not any("application layer" in x for x in not_tested({"sfp_tool_dalfox"}, "INTERNET_NAME"))
    assert not any("application layer" in x for x in not_tested(set(), "PHONE_NUMBER"))     # not a web target


def test_no_breach_source_is_reported_for_people_and_domains_but_not_when_one_ran():
    assert any("breach or leak database" in x for x in not_tested(set(), "EMAILADDR"))
    assert not any("breach or leak database" in x for x in not_tested({"sfp_hudsonrock"}, "EMAILADDR"))
    assert not any("breach or leak database" in x for x in not_tested(set(), "IP_ADDRESS"))


def test_junk_rows_and_the_root_event_are_ignored():
    d = digest([None, (), row("ROOT", "example.com"), row("INTERNET_NAME", "www.example.com")], "example.com", "INTERNET_NAME")
    assert d["total_events"] == 1


def test_an_unknown_target_type_treats_every_host_as_context_and_does_not_crash():
    d = digest([row("TCP_PORT_OPEN", "192.0.2.1:80")], "x", "SOMETHING_NEW")
    assert d["context_counts"]["TCP_PORT_OPEN"] == 1


def test_scope_check_for_a_domain_includes_subdomains_but_not_look_alikes():
    check = make_scope_check("example.com", "INTERNET_NAME", [])
    assert check("example.com") and check("a.b.example.com")
    assert not check("notexample.com") and not check("example.com.evil.test") and not check("")


def test_every_event_is_in_exactly_one_bucket_and_the_buckets_add_up_to_the_scan():
    for rows, target, ttype in ((domain_scan(), "example.com", "INTERNET_NAME"), (ip_scan(), "203.0.113.10", "IP_ADDRESS"),
                                (email_scan(), "pat@example.com", "EMAILADDR")):
        d = digest(rows, target, ttype)
        assert sum(d["accounting"].values()) == d["total_events"], (ttype, d["accounting"])


def test_the_digest_says_how_the_events_were_accounted_for():
    text = render_digest(digest(domain_scan(), "example.com", "INTERNET_NAME"))
    assert "ACCOUNTING" in text and "third-party personal data (labelled): 2" in text


def test_a_small_budget_drops_nothing_silently_it_counts_what_did_not_fit():
    d = digest(ip_scan(), "203.0.113.10", "IP_ADDRESS")
    small = render_digest(d, max_chars=3000)
    assert "SIZE LIMIT" in small and "did not fit in this digest" in small
    assert "ACCOUNTING" in small and "WHAT THIS SCAN DID NOT TEST" in small      # the mandatory parts always survive
    big = render_digest(d, max_chars=400000)
    assert "SIZE LIMIT" not in big and "tenant0.example" in big


def test_the_appendix_lists_every_in_scope_item_and_every_related_host():
    d = digest(ip_scan(), "203.0.113.10", "IP_ADDRESS")
    appendix = render_appendix(d)
    assert "203.0.113.10:8080" in appendix and "host.isp.example" in appendix
    assert all(f"tenant{i}.example" in appendix for i in range(193))         # all 193 neighbours, not a sample
    assert "left out of this appendix" not in appendix


def test_an_appendix_that_has_to_be_cut_says_exactly_how_much_was_cut():
    d = digest(ip_scan(), "203.0.113.10", "IP_ADDRESS")
    cut = render_appendix(d, max_lines=50)
    assert "were left out of this appendix for length" in cut and "still in the scan results" in cut


def test_the_appendix_never_lists_third_party_personal_data_and_says_it_was_withheld():
    appendix = render_appendix(digest(domain_scan(), "example.com", "INTERNET_NAME"))
    assert "person@other.net" not in appendix and "Pat Example" not in appendix
    assert "Withheld on purpose" in appendix and "remain in the scan results" in appendix


# ------------------------------------------------------------------------------------------------ nothing hidden: every other type


def web_scan():
    rows = [row("ROOT", "example.com"), row("INTERNET_NAME", "www.example.com", "sfp_dnsresolve")]
    rows += [row("HTTP_CODE", c, "sfp_spider") for c in ["200"] * 7 + ["404"] * 3 + ["302"]]
    rows += [row("WEBSERVER_HTTPHEADERS", '{"Server": "nginx", "Strict-Transport-Security": "max-age=1"}', "sfp_spider"),
             row("WEBSERVER_HTTPHEADERS", '{"Server": "nginx", "X-Frame-Options": "DENY"}', "sfp_spider"),
             row("WEBSERVER_HTTPHEADERS", "not json", "sfp_spider")]
    rows += [row("LINKED_URL_INTERNAL", f"https://www.example.com/p{i}", "sfp_spider") for i in range(40)]
    rows += [row("HASH", f"{i:032x}", "sfp_hashes") for i in range(5)]
    rows += [row("DNS_TEXT", "v=spf1 include:_spf.example.net ~all", "sfp_dnsraw"),
             row("URL_FORM", "https://www.example.com/login.jsp", "sfp_spider")]
    return rows


def test_every_other_event_type_gets_examples_and_exact_counts_so_nothing_is_only_a_number():
    d = digest(web_scan(), "example.com", "INTERNET_NAME")
    other = d["other_types"]
    assert [i["data"] for i in other["DNS_TEXT"]] == ["v=spf1 include:_spf.example.net ~all"]
    assert [i["data"] for i in other["URL_FORM"]] == ["https://www.example.com/login.jsp"]
    assert len(other["LINKED_URL_INTERNAL"]) == 15 and dict(d["by_type"])["LINKED_URL_INTERNAL"] == 40
    assert "HASH" not in other and dict(d["by_type"])["HASH"] == 5            # a hash says nothing: the count stands
    text = render_digest(d)
    assert "[DNS_TEXT] 1 events: v=spf1" in text and "[LINKED_URL_INTERNAL] 40 events:" in text


def test_status_codes_and_response_headers_are_aggregated_exactly():
    d = digest(web_scan(), "example.com", "INTERNET_NAME")
    assert dict(d["http_codes"]) == {"200": 7, "404": 3, "302": 1}
    present = dict(d["header_stats"]["present"])
    assert d["header_stats"]["responses"] == 2                                # the unparseable one is not counted as a response
    assert present["server"] == 2 and present["strict-transport-security"] == 1 and present["x-frame-options"] == 1
    text = render_digest(d)
    assert "200 x7" in text and "strict-transport-security 1" in text


def test_the_accounting_still_reconciles_with_the_other_types_included():
    for rows, target, ttype in ((web_scan(), "example.com", "INTERNET_NAME"), (domain_scan(), "example.com", "INTERNET_NAME")):
        d = digest(rows, target, ttype)
        assert sum(d["accounting"].values()) == d["total_events"], d["accounting"]
        assert "counted by type only" not in d["accounting"]


def test_other_types_found_on_another_host_are_context_not_the_targets():
    rows = [row("ROOT", "203.0.113.10"), row("IP_ADDRESS", "203.0.113.77", "sfp_rapiddns")]
    rows.append(child(rows[1], "URL_FORM", "https://other.example/login", "sfp_spider"))
    d = digest(rows, "203.0.113.10", "IP_ADDRESS")
    assert d["other_types"]["URL_FORM"][0]["data"] == "https://other.example/login"    # the example is kept either way
    assert d["context_counts"].get("URL_FORM") == 1


def test_a_record_found_on_another_host_is_context_and_a_name_scans_dozens_of_records_are_all_shown():
    root = row("ROOT", "203.0.113.10")
    neighbour = row("IP_ADDRESS", "203.0.113.77", "sfp_rapiddns")
    rows = [root, neighbour, child(neighbour, "RAW_RIR_DATA", '{"tool": "hudsonrock", "stealers": 3}', "sfp_hudsonrock"),
            child(root, "RAW_RIR_DATA", '{"tool": "hudsonrock", "stealers": 0}', "sfp_hudsonrock")]
    d = digest(rows, "203.0.113.10", "IP_ADDRESS")
    assert [r["data"] for r in d["records"]] == ['{"tool": "hudsonrock", "stealers": 0}']
    assert d["context_counts"]["RAW_RIR_DATA"] == 1
    many = [row("ROOT", "Pat Example")] + [row("RAW_RIR_DATA", f'{{"site": "Site{i}"}}', "sfp_tool_maigret") for i in range(39)]
    assert len(digest(many, "Pat Example", "HUMAN_NAME")["records"]) == 39


# ------------------------------------------------------------------------------------------------ account confidence in the digest


def person_scan_with_accounts():
    url = "https://social.example/jane.example"
    return [row("ROOT", "Jane Example"),
            row("ACCOUNT_EXTERNAL_OWNED", f"ExampleSocial (Category: social)\n<SFURL>{url}</SFURL>", "sfp_tool_maigret"),
            row("RAW_RIR_DATA", f'{{"tool": "maigret", "url": "{url}", "details": {{"fullname": "Jane Example"}}}}', "sfp_tool_maigret"),
            row("ACCOUNT_EXTERNAL_OWNED", "ExampleFilm (Category: movies)\n<SFURL>https://film.example/janeexample</SFURL>\n(site countries: PL)", "sfp_tool_maigret"),
            row("ACCOUNT_EXTERNAL_OWNED", "ExampleDocs (Category: hobby)\n<SFURL>https://docs.example/search?q=x</SFURL>\n(weak evidence: this check requests the site's search page, not a profile)", "sfp_accounts")]


def test_the_digest_scores_every_account_and_keeps_all_of_them_in_the_report_text():
    d = build_digest(person_scan_with_accounts(), target="Jane Example", target_type="HUMAN_NAME",
                     context={"country": "Australia", "region": ""})
    assert d["account_score_summary"] == {"Confirmed": 0, "Likely": 0, "Unconfirmed": 1, "Unlikely": 2}
    text = render_digest(d)
    assert "ACCOUNT CONFIDENCE" in text and "none is hidden" in text
    for site in ("ExampleSocial", "ExampleFilm", "ExampleDocs"):
        assert site in text                                                       # nothing is dropped
    assert "[Unconfirmed] ExampleSocial" in text and "[Unlikely] ExampleFilm" in text
    assert "country=Australia" in text
    appendix = render_appendix(d)
    assert "Accounts by confidence (3)" in appendix and "[Unlikely] ExampleDocs" in appendix


def test_without_a_context_the_digest_says_no_account_was_judged_by_where_it_is():
    d = build_digest(person_scan_with_accounts(), target="Jane Example", target_type="HUMAN_NAME")
    assert "no country or place was given" in render_digest(d)
    assert d["account_score_summary"]["Unlikely"] == 1                            # only the weak search-page check


def test_a_scan_with_no_accounts_has_no_confidence_section():
    d = digest(domain_scan(), "example.com", "INTERNET_NAME")
    assert d["account_scores"] == [] and "ACCOUNT CONFIDENCE" not in render_digest(d)


def test_the_accounting_still_reconciles_with_scoring_added():
    d = build_digest(person_scan_with_accounts(), target="Jane Example", target_type="HUMAN_NAME")
    assert sum(d["accounting"].values()) == d["total_events"]


# ------------------------------------------------------------------------------- large scans: which findings the model sees
def _nikto_scan(hosts=10, per_host=30):
    rows = [row("ROOT", "example.org")]
    for h in range(hosts):
        for i in range(per_host):
            rows.append(row("VULNERABILITY_GENERAL", f"https://h{h}.example.org/p{i}: finding {i}", "sfp_tool_nikto"))
    return rows


def test_over_the_cap_the_listed_findings_cover_every_host_not_just_the_first_reached():
    d = digest(_nikto_scan(), "example.org", "INTERNET_NAME")
    group = types_of(d)["VULNERABILITY_GENERAL"]
    assert group["total"] == 300 and len(group["shown"]) == 200
    hosts = {s["data"].split("/")[2] for s in group["shown"]}
    assert hosts == {f"h{h}.example.org" for h in range(10)}                  # all ten hosts appear (was: the first ~7)
    per_host = {h: sum(1 for s in group["shown"] if s["data"].split("/")[2] == h) for h in hosts}
    assert max(per_host.values()) - min(per_host.values()) <= 1               # and evenly


def test_over_the_cap_a_confirmed_finding_listed_late_still_beats_unconfirmed_ones():
    rows = _nikto_scan(hosts=4, per_host=60)                                  # 240 findings from the heuristic scanner alone
    late = row("VULNERABILITY_GENERAL", "https://h3.example.org/confirmed: expired", "sfp_tool_nikto")
    rows += [late, row("VULNERABILITY_GENERAL", "https://h3.example.org/confirmed: expired", "sfp_nuclei")]
    group = types_of(digest(rows, "example.org", "INTERNET_NAME"))["VULNERABILITY_GENERAL"]
    confirmed = [s for s in group["shown"] if "confirmed" in s["data"]]
    assert confirmed and confirmed[0]["verified"] is True
    assert group["shown"][0]["verified"] is True                              # confirmed items come first


def test_at_or_under_the_cap_nothing_is_reordered():
    rows = _nikto_scan(hosts=3, per_host=10)
    shown = types_of(digest(rows, "example.org", "INTERNET_NAME"))["VULNERABILITY_GENERAL"]["shown"]
    assert [s["data"] for s in shown] == [f"https://h{h}.example.org/p{i}: finding {i}" for h in range(3) for i in range(10)]


def test_a_truncated_type_says_how_many_findings_each_host_has():
    d = digest(_nikto_scan(), "example.org", "INTERNET_NAME")
    text = render_digest(d)
    assert "per host (all items of this type, not only those listed): " in text
    assert "h0.example.org 30" in text and "h9.example.org 30" in text
    small = render_digest(digest(_nikto_scan(hosts=2, per_host=5), "example.org", "INTERNET_NAME"))
    assert "per host (all items" not in small                                 # nothing was cut, so no rollup


def test_a_huge_account_list_cannot_crowd_the_other_sections_out_of_the_digest():
    d = digest(_nikto_scan(hosts=3, per_host=5) + [row("INTERNET_NAME", "www.example.org", "sfp_dnsresolve")],
               "example.org", "INTERNET_NAME")
    d["account_scores"] = [{"label": "Unconfirmed", "site": f"Site{i}", "url": f"https://s{i}.example.net/u", "modules": ["sfp_accounts"],
                            "reasons": ["a username match and nothing else"]} for i in range(5000)]
    d["account_score_summary"] = {"Unconfirmed": 5000}
    text = render_digest(d, max_chars=100000)
    assert len(text) <= 100000 + 200
    assert "ACCOUNT CONFIDENCE" in text and "RELATED CONTEXT" in text         # both present: related context was starved before
    assert "lines of account confidence did not fit" in text                  # and the cut is stated, with its count
    assert text.count("  [Unconfirmed]") < 5000


def test_the_default_digest_budget_is_900000_characters_and_the_loader_uses_it(monkeypatch):
    import spiderfoot.agents.report_digest as rd
    import spiderfoot.agents.report_generator as rg
    assert rd.DEFAULT_BUDGET_CHARS == 900000
    seen = {}
    monkeypatch.setenv("SF_POSTGRES_DSN", "postgresql://x")
    monkeypatch.delenv("SF_REPORT_DIGEST_MAX_CHARS", raising=False)

    class Db:
        def __init__(self, *a, **k): pass
        def scanResultEvent(self, sid): return []
        def scanLogs(self, sid, limit=0): return []
        def scanConfigGet(self, sid): return {}
        def close(self): pass

    monkeypatch.setattr("spiderfoot.db.SpiderFootDb", Db)
    monkeypatch.setattr(rd, "render_digest", lambda d, max_chars=None: seen.update(max=max_chars) or "text")
    monkeypatch.setattr(rg, "_subject_links_text", lambda *a, **k: "")
    rg._load_digest(["S1"], "example.org")
    assert seen["max"] == 900000
    monkeypatch.setenv("SF_REPORT_DIGEST_MAX_CHARS", "450000")                 # still settable
    rg._load_digest(["S1"], "example.org")
    assert seen["max"] == 450000


# ------------------------------------------------------------------------------------------------ username matches


def username_scan(root_type="INTERNET_NAME", root="example.com"):
    name = row("USERNAME", "sarahtran", "sfp_accounts")
    mail = row("EMAILADDR", "sarah@example.com", "sfp_email")
    return [row("ROOT", root), name, mail,
            child(name, "RAW_RIR_DATA", "Hudson Rock [sarahtran]: Date: 2025-01-01", "sfp_hudsonrock"),
            child(mail, "RAW_RIR_DATA", "Hudson Rock [sarah@example.com]: Date: 2025-02-02", "sfp_hudsonrock"),
            child(name, "PASSWORD_COMPROMISED", "sarahtran:hunter2", "sfp_dehashed"),
            child(mail, "EMAILADDR_COMPROMISED", "sarah@example.com [Hudson Rock]", "sfp_hudsonrock")], root, root_type


def lines_with(text, part):
    return [line for line in text.splitlines() if part in line]


def test_a_leak_record_found_by_username_is_marked_unverified():
    rows, target, kind = username_scan()
    d = digest(rows, target, kind, modules=["sfp_hudsonrock", "sfp_dehashed"])
    text = render_digest(d)
    for part in ("Date: 2025-01-01", "sarahtran:hunter2"):
        assert all("UNVERIFIED: username match only" in line for line in lines_with(text, part)) and lines_with(text, part)
    for part in ("Date: 2025-02-02", "sarah@example.com [Hudson Rock]"):
        assert not any("UNVERIFIED" in line for line in lines_with(text, part)) and lines_with(text, part)
    assert any("no evidence that the target was compromised" in line for line in d["not_tested"])


def test_a_username_that_is_the_target_is_not_doubted():
    rows, target, kind = username_scan("USERNAME", "sarahtran")
    assert "username match only" not in render_digest(digest(rows, target, kind, modules=["sfp_hudsonrock"]))


def test_a_second_source_that_does_not_rest_on_the_username_confirms_it():
    rows, target, kind = username_scan()
    rows.append(child(rows[2], "PASSWORD_COMPROMISED", "sarahtran:hunter2", "sfp_leakcheck"))
    text = render_digest(digest(rows, target, kind, modules=["sfp_dehashed"]))
    assert not any("UNVERIFIED" in line for line in lines_with(text, "sarahtran:hunter2"))
