"""Why a source was not fully checked, and what the AI is told about it (docs/design/module-outcomes.md)."""
from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from types import SimpleNamespace
from unittest import mock

import openpyxl
import pytest

from spiderfoot import SpiderFoot
from spiderfoot.agents import report_generator
from spiderfoot.agents.report_checks import render_facts
from spiderfoot.agents.report_digest import build_digest, render_digest
from spiderfoot.ai.rag_pipeline import MockRetriever, RAGConfig, RAGPipeline, RetrievedChunk
from spiderfoot.log_redaction import remember_values
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.scan import module_outcomes as mo

CFG = {"_useragent": "SpiderFoot", "_fetchtimeout": 5, "__logging": False}
URL = "https://api.example.com/v1"


class _Keyed(SpiderFootModernPlugin):
    meta = {"name": "Example Module", "dataSource": {"name": "Example Service"}}
    opts = {"api_key": ""}


class _ManySites(SpiderFootModernPlugin):
    meta = {"name": "Sites"}
    opts = {"depth": 1}


def _module(codes=(), cls=_Keyed, key="KEY", status=""):
    module = cls()
    module.__name__ = "sfp_example"
    module.setup(SpiderFoot(CFG), dict(CFG, api_key=key) if cls is _Keyed else dict(CFG))
    left = list(codes)

    def fetch(url, *a, **kw):
        code = left.pop(0)
        headers = code[1] if isinstance(code, tuple) else {}
        code = code[0] if isinstance(code, tuple) else code
        return {"code": str(code) if code else None, "content": "{}", "headers": headers, "realurl": "", "status": status}
    module.sf.fetchUrl = fetch
    for _ in codes:
        module.fetch_url(URL)
    return module


def _reason(module):
    found = mo.outcome("sfp_example", module)
    return found["state"], found.get("reason")


def test_a_module_that_finished_has_no_reason():
    assert _reason(_module([200, 404])) == ("ran", None)


def test_a_used_up_quota_is_named_with_the_time_it_resets():
    module = _module([200, (429, {"Retry-After": "7200"})])
    found = mo.outcome("sfp_example", module)
    assert (found["state"], found["reason"]) == ("stopped", "quota")
    hours = (datetime.fromisoformat(found["resets_at"]) - datetime.now(timezone.utc)).total_seconds() / 3600
    assert 1.9 < hours < 2.1
    assert "1 request(s)" in found["detail"]


@pytest.mark.parametrize("message, reason", [
    ("You enabled sfp_example but did not set an API key!", "key-missing"),
    ("Example API key seems to have been rejected or you have exceeded usage limits", "key-or-quota"),
    ("Example refused the API key (HTTP 401); nothing was checked", "key-refused"),
    ("You enabled sfp_example but did not set an API username/password!", "key-missing"),
    ("Example API usage limit exceeded.", "quota"),
    ("Example rate limit reached (a free key allows 50 requests a day)", "quota"),
    ("You enabled sfp_example but did not set key server URLs", "not-set-up"),
    ("nbtscan not found: /usr/bin/nbtscan. Set its path in the module's options.", "not-set-up"),
    ("Received no content from example.org", "unreachable"),
    ("Your monthly limit is reached", "quota"),
    ("Too many requests to Example", "rate-limited"),
    ("The tool timed out after 300 seconds", "timed-out"),
    ("Could not connect to the service", "unreachable"),
    ("Giving up: the answer had no list in it", "stopped"),
])
def test_the_module_s_own_message_gives_the_reason(message, reason):
    module = _module()
    module.error(message)
    module.errorState = True
    assert _reason(module) == ("stopped", reason)


def test_no_key_saved_and_nothing_sent_is_a_missing_key_whatever_the_message():
    module = _module(key="")
    module.error("Set me up first")
    module.errorState = True
    assert _reason(module) == ("stopped", "key-missing")


@pytest.mark.parametrize("code, status, reason", [
    (401, "", "key-refused"), (503, "", "unreachable"), (None, "Read timed out", "timed-out"), (None, "", "unreachable")])
def test_the_last_answer_gives_the_reason_when_the_message_does_not(code, status, reason):
    module = _module([code], status=status)
    module.error("Giving up")
    module.errorState = True
    assert _reason(module) == ("stopped", reason)


def test_a_module_that_stops_quietly_is_not_set_up():
    module = _module(cls=_ManySites)
    module.info("Web Search is off")
    module.errorState = True
    module.info("something said later")
    found = mo.outcome("sfp_example", module)
    assert (found["reason"], found["detail"]) == ("not-set-up", "Web Search is off")


def test_only_a_fault_in_the_code_is_called_an_error_in_the_module():
    module = _module(cls=_ManySites)
    for n in range(module.MAX_EVENT_FAILURES):
        module._handle_event_exception(KeyError("hosts"), SimpleNamespace(eventType="IP_ADDRESS"))
        assert _reason(module)[1] == "module-error"
    assert module.errorState and "switched off" in mo.outcome("sfp_example", module)["detail"]


def test_some_failed_requests_make_a_module_partial_only_when_it_asks_one_provider():
    assert _reason(_module([200, None, None])) == ("partial", "unreachable")
    assert "2 of 3 requests failed" in mo.outcome("x", _module([200, None, None]))["detail"]
    assert _reason(_module([200, None, None], cls=_ManySites)) == ("ran", None)
    assert _reason(_module([200, 403])) == ("ran", None)            # refused for one thing asked, not for the key


def test_a_saved_key_never_reaches_the_stored_reason():
    remember_values("s3cret-Value-123456")
    module = _module()
    module.error("Request to https://x.example/?k=s3cret-Value-123456 failed")
    module.errorState = True
    assert "s3cret" not in mo.outcome("sfp_example", module)["detail"]


def test_modules_that_did_not_start_are_listed_and_storage_is_not():
    found = mo.collect({"sfp_example": _module([200]), "sfp__stor_db": _module()}, ["sfp_example", "sfp_gone", "sfp__stor_db"])
    assert [(o["module"], o["state"], o.get("reason")) for o in found] == [
        ("sfp_example", "ran", None), ("sfp_gone", "stopped", "not-started")]


# ------------------------------------------------------------------------------------------------ the AI

OUTCOMES = [
    {"module": "sfp_dehashed", "name": "DeHashed", "source": "DeHashed", "state": "stopped", "reason": "quota",
     "detail": "The provider answered 4 request(s) before that.", "resets_at": "2027-01-01T00:00:00+00:00"},
    {"module": "sfp_shodan", "name": "Shodan", "source": "Shodan", "state": "stopped", "reason": "key-missing", "detail": "x"},
    {"module": "sfp_quiet", "name": "Quiet", "source": "Quiet", "state": "ran"},
]


def _digest(outcomes):
    return build_digest([], target="example.com", target_type="INTERNET_NAME", outcomes=outcomes)


def test_the_report_s_model_is_told_which_sources_were_not_checked_and_which_modules_ran():
    text = render_digest(_digest(OUTCOMES))
    assert "Quota used up (1)" in text and "DeHashed (sfp_dehashed: quota resets 2027-01-01 00:00 UTC" in text
    assert "not a fault or a design flaw of the module" in text
    assert "Modules that finished their work (1), whether or not they found anything: sfp_quiet" in text
    assert "H. SOURCES NOT FULLY CHECKED" in report_generator.SYSTEM_PROMPT


def test_the_list_survives_a_full_digest_and_is_in_the_report_itself():
    assert "Quota used up (1)" in render_digest(_digest(OUTCOMES), max_chars=10)
    assert "Quota used up (1)" in render_facts(_digest(OUTCOMES))
    dbh = mock.MagicMock()
    dbh.scanResultEvent.return_value, dbh.scanLogs.return_value, dbh.scanConfigGet.return_value = [], [], {}
    dbh.scanModuleOutcomesGet.return_value = OUTCOMES
    written_by_code = report_generator._scan_digest(dbh, "S1", "example.com", 50000)[1]
    assert "Quota used up (1)" in written_by_code and "DeHashed" in written_by_code


def test_a_scan_of_an_older_version_says_nothing_about_it():
    d = _digest([])
    assert "SOURCES NOT FULLY CHECKED" not in render_digest(d)
    assert "Not recorded for this scan" in render_facts(d)


def test_a_breach_source_whose_quota_ran_out_does_not_count_as_consulted():
    assert any("No breach or leak database" in line for line in _digest(OUTCOMES)["not_tested"])
    ran = [{**OUTCOMES[0], "state": "ran", "reason": None}]
    assert not any("No breach or leak database" in line for line in _digest(ran)["not_tested"])


def test_the_report_reads_the_outcomes_of_the_scan():
    dbh = mock.MagicMock()
    dbh.scanResultEvent.return_value, dbh.scanLogs.return_value, dbh.scanConfigGet.return_value = [], [], {}
    dbh.scanModuleOutcomesGet.return_value = OUTCOMES
    assert "Quota used up" in report_generator._scan_digest(dbh, "S1", "example.com", 50000)[0]
    dbh.scanModuleOutcomesGet.side_effect = RuntimeError("no such column")
    assert "SCAN DIGEST" in report_generator._scan_digest(dbh, "S1", "example.com", 50000)[0]


def test_search_answers_get_the_same_note():
    pipeline = RAGPipeline(config=RAGConfig())
    pipeline.set_retriever(MockRetriever([RetrievedChunk(id="1", text="an address", score=1.0, metadata={})]))
    llm = mock.MagicMock()
    llm.generate.return_value = ("answer", {})
    pipeline.set_llm(llm)
    pipeline.query("anything?", coverage=mo.coverage_text(OUTCOMES))
    assert "Quota used up (1)" in llm.generate.call_args.args[1]
    assert mo.coverage_text([OUTCOMES[2]]) == ""


# ------------------------------------------------------------------------------------------------ API and exports

class _Service:
    def get_scan(self, scan_id):
        return SimpleNamespace(scan_id=scan_id) if scan_id == "S1" else None

    def get_module_outcomes(self, scan_id):
        return OUTCOMES

    def get_events(self, scan_id, *a, **kw):
        return []


async def test_the_route_gives_the_reason_in_words():
    from fastapi import HTTPException
    from spiderfoot.api.routers import scan as router
    answer = await router.get_scan_modules("S1", api_key="", svc=_Service())
    assert (answer["total"], answer["not_fully_checked"]) == (3, 2)
    assert answer["modules"][0]["reason_title"] == "Quota used up"
    with pytest.raises(HTTPException):
        await router.get_scan_modules("NOPE", api_key="", svc=_Service())


async def test_the_excel_export_has_a_modules_sheet():
    from spiderfoot.api.routers import scan as router
    reply = await router.export_scan_event_results("S1", event_type=None, filetype="xlsx", dialect="excel", api_key="", svc=_Service())
    book = openpyxl.load_workbook(BytesIO(b"".join([part async for part in reply.body_iterator])))
    rows = list(book["Modules"].values)
    assert rows[1][:5] == ("sfp_dehashed", "DeHashed", "stopped", "Quota used up", "2027-01-01 00:00 UTC")


def test_the_route_has_its_own_permission():
    from spiderfoot.auth.route_policy import permission_for
    assert permission_for("GET", "/api/v1/scans/S1/modules") == ("scan:read", True)


def test_a_missing_or_incorrect_key_was_refused_when_a_saved_one_was_sent():
    module = _module([400])
    module.error("Missing or incorrect API key.")
    module.errorState = True
    assert _reason(module) == ("stopped", "key-refused")
