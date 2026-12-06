"""Cross-scan correlations: workspace-scope rules run across a workspace's scans, never inside one scan."""
from __future__ import annotations

import os

import pytest

from spiderfoot.correlation import workspace_correlations as wc
from spiderfoot.correlation.rule_executor import DefaultRuleExecutionStrategy, RuleExecutor

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "correlations")


def _rule(rule_id: str):
    os.environ["SF_CORRELATION_RULES_DIR"] = RULES_DIR
    return next(r for r in wc.load_rules() if r.get("id") == rule_id)


def _ev(scan, etype, data, i=0):
    return {"scan_id": scan, "type": etype, "data": data, "hash": f"{scan}{i}{data}", "module": "m"}


@pytest.fixture
def events(monkeypatch):
    box = {"events": []}
    monkeypatch.setattr(DefaultRuleExecutionStrategy, "_collect_events", lambda self, dbh, rule, ids: box["events"])
    return box


def test_workspace_rules_are_recognised():
    ids = wc.workspace_rule_ids(wc.load_rules() if os.environ.get("SF_CORRELATION_RULES_DIR") else None)
    os.environ["SF_CORRELATION_RULES_DIR"] = RULES_DIR
    ids = wc.workspace_rule_ids()
    assert "cross_scan_shared_domain" in ids and "outlier_country" in ids


def test_a_value_found_in_several_scans_is_a_finding(events):
    events["events"] = [_ev("a", "DOMAIN_NAME", "x.example", 1), _ev("b", "DOMAIN_NAME", "x.example", 2),
                        _ev("c", "DOMAIN_NAME", "x.example", 3)]
    out = wc.run_workspace_correlations(None, [_rule("cross_scan_shared_domain")], ["a", "b", "c"])
    assert len(out) == 1
    assert out[0]["scan_ids"] == ["a", "b", "c"] and "x.example" in out[0]["title"]


def test_a_value_found_many_times_in_one_scan_is_not(events):
    events["events"] = [_ev("a", "DOMAIN_NAME", "x.example", i) for i in range(5)]
    assert wc.run_workspace_correlations(None, [_rule("cross_scan_shared_domain")], ["a", "b"]) == []


def test_fewer_than_two_scans_give_nothing(events):
    events["events"] = [_ev("a", "DOMAIN_NAME", "x.example", i) for i in range(5)]
    assert wc.run_workspace_correlations(None, [_rule("cross_scan_shared_domain")], ["a"]) == []


def test_outlier_rule_flags_the_rare_value(events):
    common = [_ev("a" if i % 2 else "b", "COUNTRY_NAME", "Australia", i) for i in range(30)]
    events["events"] = common + [_ev("a", "COUNTRY_NAME", "Iceland", 99)]
    out = wc.run_workspace_correlations(None, [_rule("outlier_country")], ["a", "b"])
    assert [f["data"] for f in out] == ["Iceland"]


def test_a_scan_run_skips_workspace_rules():
    seen = []
    ex = RuleExecutor(None, [{"id": "ws", "meta": {"scope": "workspace"}}, {"id": "own", "meta": {}}], scan_ids=["a"])
    ex.process_rule = lambda rule: seen.append(rule["id"]) or {}
    ex.run()
    assert seen == ["own"]


def test_stored_findings_for_a_deleted_scan_are_not_shown():
    from spiderfoot.workspace import SpiderFootWorkspace
    ws = object.__new__(SpiderFootWorkspace)
    ws.scans = [{"scan_id": "a"}, {"scan_id": "b"}]
    ws.correlations = [{"scan_ids": ["a", "b"], "title": "keep"}, {"scan_ids": ["a", "gone"], "title": "drop"}]
    assert [c["title"] for c in ws.get_cross_scan_correlations()] == ["keep"]
