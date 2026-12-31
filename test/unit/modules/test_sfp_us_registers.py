"""The two US registers: SEC EDGAR filers and FINRA BrokerCheck."""
from __future__ import annotations

import json

from modules.sfp_brokercheck import sfp_brokercheck
from modules.sfp_sec_edgar import filer_key, same_person, sfp_sec_edgar
from spiderfoot.scan import module_outcomes
from test.unit.modules.test_sfp_fork_modules import event, module, ok, reported


def sec_replies(*entities, record=None):
    def reply(url):
        if "search-index" in url:
            return ok({"hits": {"hits": [{"_id": str(n), "_source": {"entity": e}} for n, e in enumerate(entities, 1)]}})
        return ok(record or {
            "name": "Acme Corp", "tickers": ["ACME"], "formerNames": [{"name": "ACME WIDGETS INC"}],
            "addresses": {"business": {"street1": "1 Road", "city": "Austin", "stateOrCountry": "TX"}},
            "filings": {"recent": {"form": ["10-K"], "filingDate": ["2026-02-01"]}}})
    return reply


def test_sec_names_are_compared_whole():
    assert filer_key("Acme, Inc. (ACME, ACME-PA)") == filer_key("ACME CORP /DE/") == "acme"
    assert same_person("Timothy Cook", "Cook Timothy D") and not same_person("Timothy Cook", "Cook Timothy James")
    assert not same_person("Cook", "Cook Timothy")


def test_sec_reports_only_the_filer_of_that_name():
    m = module(sfp_sec_edgar, sec_replies("Acme, Inc. (ACME)", "Acme United Corp"))
    m.handleEvent(event("COMPANY_NAME", "Acme Pty Ltd"))
    [said] = reported(m, "RAW_RIR_DATA")
    assert "CIK: 1\n" in said and "10-K on 2026-02-01" in said and "ACME WIDGETS INC" in said
    assert reported(m, "PHYSICAL_ADDRESS") == ["1 Road, Austin, TX"]
    assert m.fetch_url.call_args_list[1].args[0] == "https://data.sec.gov/submissions/CIK0000000001.json"
    asked = m.fetch_url.call_count
    m.handleEvent(event("COMPANY_NAME", "ACME PTY LTD"))
    assert m.fetch_url.call_count == asked


def test_sec_sends_a_contact_email_only_when_one_is_set():
    m = module(sfp_sec_edgar, sec_replies(), contact_email="")
    m.handleEvent(event("COMPANY_NAME", "Acme"))
    assert m.fetch_url.call_args.kwargs["headers"] == {"User-Agent": "SpiderFoot"}
    m = module(sfp_sec_edgar, sec_replies(), contact_email="soc@example.com")
    m.handleEvent(event("COMPANY_NAME", "Acme"))
    assert m.fetch_url.call_args.kwargs["headers"] == {"User-Agent": "SpiderFoot soc@example.com"}


def test_a_refused_register_is_a_gap_not_a_clean_answer():
    for cls, name in ((sfp_sec_edgar, "sfp_sec_edgar"), (sfp_brokercheck, "sfp_brokercheck")):
        m = module(cls, lambda url: {"code": "403", "content": "no"})
        m.handleEvent(event("COMPANY_NAME", "Acme"))
        assert not reported(m) and m.errorState
        assert "not all checked" in module_outcomes.outcome(name, m)["detail"]
        m = module(cls, lambda url: ok({"message": "Internal server error"}))
        m.handleEvent(event("COMPANY_NAME", "Acme"))
        assert not reported(m) and "not checked" in module_outcomes.outcome(name, m)["detail"]


def finra_replies(total, *sources):
    return lambda url: ok({"hits": {"total": total, "hits": [{"_source": s} for s in sources]}})


def test_brokercheck_reads_a_firm():
    office = json.dumps({"officeAddress": {"street1": "200 West Street", "city": "New York", "state": "NY"}})
    m = module(sfp_brokercheck, finra_replies(2, {
        "firm_source_id": "361", "firm_name": "ACME & CO. LLC", "firm_other_names": [], "firm_scope": "ACTIVE",
        "firm_disclosure_fl": "Y", "firm_address_details": office,
    }, {"firm_source_id": "9", "firm_name": "ACME UNITED SECURITIES"}))
    m.handleEvent(event("COMPANY_NAME", "Acme"))
    [said] = reported(m, "RAW_RIR_DATA")
    assert "CRD number: 361" in said and "Disclosures on file: yes" in said and "/firm/summary/361" in said
    assert reported(m, "PHYSICAL_ADDRESS") == ["200 West Street, New York, NY"]


def test_brokercheck_reads_a_person_and_says_when_not_all_were_compared():
    person = {"ind_source_id": "7", "ind_firstname": "PAT", "ind_middlename": "Q.", "ind_lastname": "EXAMPLE",
              "ind_bc_scope": "Active", "ind_bc_disclosure_fl": "N",
              "ind_current_employments": [{"firm_name": "ACME", "branch_city": "Reno", "branch_state": "NV"}] * 2}
    m = module(sfp_brokercheck, finra_replies(316, person))
    m.handleEvent(event("HUMAN_NAME", "Pat Example"))
    [said] = reported(m, "RAW_RIR_DATA")
    assert "Works for: ACME, Reno, NV\n" in said and "Disclosures on file: none flagged" in said
    assert "/individual/summary/7" in said and "search/individual?" in m.fetch_url.call_args.args[0]
    assert "316 results" in module_outcomes.outcome("sfp_brokercheck", m)["detail"]


def test_one_failed_answer_is_asked_again():
    answers = iter([ok({"message": "Internal server error"}), ok({"hits": {"total": 0, "hits": []}})])
    m = module(sfp_brokercheck, lambda url: next(answers))
    m.handleEvent(event("COMPANY_NAME", "Acme"))
    assert m.fetch_url.call_count == 2 and not getattr(m, "not_checked", "")


def test_affiliate_company_names_only_when_asked():
    for cls in (sfp_sec_edgar, sfp_brokercheck):
        m = module(cls, finra_replies(0))
        m.handleEvent(event("AFFILIATE_COMPANY_NAME", "Acme"))
        assert not m.fetch_url.called
