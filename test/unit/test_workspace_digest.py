"""Workspace report inputs (spiderfoot/agents/workspace_digest.py): one scan per target, what the targets share, and
what changed since each target's previous scan."""
from __future__ import annotations

from spiderfoot.agents import workspace_digest as wd


def scan(sid, target, ended, status="FINISHED"):
    return {"scan_id": sid, "target": target, "status": status, "started": ended - 60, "ended": ended}


def row(etype, data, module="sfp_test"):
    # (generated, data, module, hash, type, source_event_hash, confidence, visibility, risk)
    return (0, data, module, "h", etype, "ROOT", 100, 100, 0)


def test_the_newest_finished_scan_of_each_target_is_reported_and_the_one_before_is_compared():
    sel = wd.select_scans([
        scan("e1", "jane@example.com", 1000), scan("e2", "jane@example.com", 3000), scan("e3", "jane@example.com", 2000),
        scan("n1", '"Jane Example"', 1500), scan("n2", "Jane Example", 2500, status="ABORTED"),
        scan("p1", "+61491570156", 4000, status="RUNNING"),
    ])
    by = {t["target"].strip('"'): t for t in sel["targets"]}
    assert by["jane@example.com"]["current"]["scan_id"] == "e2"
    assert by["jane@example.com"]["previous"]["scan_id"] == "e3"
    assert by["jane@example.com"]["older"] == ["e1"]
    # the quoted and unquoted name are one target; a finished scan wins over a newer aborted one
    assert by["Jane Example"]["current"]["scan_id"] == "n1" and not by["Jane Example"]["partial"]
    assert by["Jane Example"]["previous"] is None and by["Jane Example"]["older"] == ["n2"]
    assert [s["scan_id"] for s in sel["running"]] == ["p1"]


def test_a_target_with_no_finished_scan_uses_its_newest_and_says_it_is_partial():
    sel = wd.select_scans([scan("a", "example.com", 10, "ERROR-FAILED"), scan("b", "example.com", 20, "ABORTED")])
    t = sel["targets"][0]
    assert t["current"]["scan_id"] == "b" and t["partial"] and t["previous"] is None


def test_diff_lists_new_and_gone_findings_and_ignores_noise():
    prev = [row("EMAILADDR", "jane@example.com"), row("ACCOUNT_EXTERNAL_OWNED", "Site A\n<SFURL>https://a.example/jane</SFURL>"),
            row("RAW_RIR_DATA", "{...old...}"), row("LINKED_URL_INTERNAL", "https://example.com/old")]
    cur = [row("EMAILADDR", "Jane@Example.com "), row("ACCOUNT_EXTERNAL_OWNED", "Site A (new title)\n<SFURL>http://www.a.example/jane/</SFURL>"),
           row("EMAILADDR_COMPROMISED", "jane@example.com [Breach 2026]"),
           row("RAW_RIR_DATA", "{...new...}"), row("LINKED_URL_INTERNAL", "https://example.com/new")]
    d = wd.diff_scans(cur, prev, {"_modulesenabled": "sfp_a,sfp_b"}, {"_modulesenabled": ["sfp_a"]})
    assert d["new"] == [("EMAILADDR_COMPROMISED", "jane@example.com [Breach 2026]")]
    assert d["gone"] == [] and d["same"] == 2               # same address and same account, written differently
    assert d["modules_added"] == ["sfp_b"] and d["modules_removed"] == []


def test_findings_shared_by_targets_are_listed_once_with_the_targets():
    per = [{"target": "example.com", "rows": [row("IP_ADDRESS", "192.0.2.10"), row("IP_ADDRESS", "192.0.2.11")]},
           {"target": "example.net", "rows": [row("IP_ADDRESS", "192.0.2.10"), row("EMAILADDR", "x@example.net")]}]
    shared = wd.shared_findings(per)
    assert shared == [{"type": "IP_ADDRESS", "value": "192.0.2.10", "targets": ["example.com", "example.net"]}]


def test_the_rendered_section_covers_coverage_links_and_changes():
    sel = wd.select_scans([scan("e1", "jane@example.com", 1_700_000_000), scan("e2", "jane@example.com", 1_701_000_000),
                           scan("n1", "Jane Example", 1_701_000_500), scan("r", "example.com", 0, "RUNNING")])
    per = [{"scan_id": "e2", "target": "jane@example.com", "target_type": "EMAILADDR",
            "rows": [row("USERNAME", "janeexample")]},
           {"scan_id": "n1", "target": "Jane Example", "target_type": "HUMAN_NAME",
            "rows": [row("USERNAME", "janeexample"), row("EMAILADDR", "jane@example.com")]}]
    diffs = {"e2": {"new": [("USERNAME", "janeexample")], "gone": [("PHONE_NUMBER", "+61491570156")], "same": 3}}
    text = wd.render_workspace("Pat", sel, diffs, wd.link_targets(per), wd.shared_findings(per))
    assert "WORKSPACE: Pat (2 targets)" in text
    assert "jane@example.com: scan e2, ended 2023-11-26" in text and "previous: scan e1" in text
    assert "Still running, not included: example.com (scan r)" in text
    assert "email address jane@example.com (a target here) was found by the scan of Jane Example" in text
    assert "username: janeexample  [found from: jane@example.com, Jane Example]" in text
    assert "jane@example.com (since 2023-11-14 22:13 UTC): 1 new, 1 no longer found, 3 unchanged" in text
    assert "no longer found: PHONE_NUMBER: +61491570156" in text
    assert "Jane Example: first finished scan, nothing to compare." in text


def test_long_change_lists_are_cut_and_counted():
    sel = wd.select_scans([scan("a", "example.com", 2), scan("b", "example.com", 1)])
    diffs = {"a": {"new": [("IP_ADDRESS", f"192.0.2.{i}") for i in range(60)], "gone": [], "same": 0}}
    text = wd.render_workspace("w", sel, diffs, None, [])
    assert text.count("    new: IP_ADDRESS") == wd.MAX_CHANGES_PER_DIRECTION and "(20 more new)" in text
