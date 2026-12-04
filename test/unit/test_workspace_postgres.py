"""Workspaces against a real PostgreSQL (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``; skipped without ``SF_POSTGRES_DSN``).

Covers what a workspace is used for: create and load, targets, adding finished scans (a scan is listed once, a missing
scan is an error, a name scan's unquoted target keeps its type), the summary, export, removal, cloning and deletion.
"""
from __future__ import annotations

import os
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from spiderfoot import SpiderFootDb
from spiderfoot.events.event import SpiderFootEvent
from spiderfoot.workspace import SpiderFootWorkspace


@pytest.fixture()
def config():
    return SpiderFootDb.build_config_from_env()


@pytest.fixture()
def db(config):
    d = SpiderFootDb(config, init=True)
    yield d
    d.close()


def make_scan(db, target, status="FINISHED", events=(("EMAILADDR", "jane@example.com"),)):
    sid = str(uuid.uuid4())
    db.scanInstanceCreate(sid, f"scan of {target}", target)
    root = SpiderFootEvent("ROOT", target, "", None)
    db.scanEventStore(sid, root)
    for etype, data in events:
        db.scanEventStore(sid, SpiderFootEvent(etype, data, "sfp_test", root))
    db.scanInstanceSet(sid, started="1700000000000", ended="1700000600000", status=status)
    return sid


def test_table_comes_with_the_schema(db):
    db.dbh.execute("SELECT to_regclass('tbl_workspaces')")
    assert db.dbh.fetchone()[0] is not None


def test_create_load_and_list(config):
    ws = SpiderFootWorkspace(config, name="Pat, own exposure")
    ws.description = "self check"
    ws.save_workspace()
    again = SpiderFootWorkspace(config, ws.workspace_id)
    assert (again.name, again.description, again.targets, again.scans) == ("Pat, own exposure", "self check", [], [])
    listed = {w["workspace_id"]: w for w in SpiderFootWorkspace.list_workspaces(config)}
    assert listed[ws.workspace_id]["name"] == "Pat, own exposure"
    ws.delete_workspace()
    with pytest.raises(ValueError):
        SpiderFootWorkspace(config, ws.workspace_id)


def test_targets(config):
    ws = SpiderFootWorkspace(config, name="targets")
    tid = ws.add_target("example.com")
    assert ws.get_targets()[0]["type"] == "INTERNET_NAME"
    with pytest.raises(ValueError):
        ws.add_target("%%%")
    assert ws.remove_target(tid) and not ws.get_targets()
    assert ws.remove_target("tgt_missing") is False
    ws.delete_workspace()


def test_adding_scans(config, db):
    ws = SpiderFootWorkspace(config, name="scans")
    email_scan = make_scan(db, "jane@example.com")
    name_scan = make_scan(db, "Jane Example")              # stored without the quote marks it was typed with
    assert ws.import_single_scan(email_scan) is True
    assert ws.import_single_scan(email_scan) is False      # listed once
    assert ws.import_single_scan(name_scan) is True
    with pytest.raises(LookupError):
        ws.import_single_scan(str(uuid.uuid4()))
    loaded = SpiderFootWorkspace(config, ws.workspace_id)
    assert loaded.get_scan_ids() == [email_scan, name_scan]
    assert {t["value"]: t["type"] for t in loaded.get_targets()} == {"jane@example.com": "EMAILADDR",
                                                                     "Jane Example": "HUMAN_NAME"}
    loaded.add_scan(email_scan)                             # adding again directly is a no-op too
    assert loaded.get_scan_ids().count(email_scan) == 1
    assert loaded.remove_scan(email_scan) and loaded.get_scan_ids() == [name_scan]
    ws.delete_workspace()


def test_summary_and_export(config, db):
    ws = SpiderFootWorkspace(config, name="summary")
    done = make_scan(db, "example.com", events=(("INTERNET_NAME", "www.example.com"), ("IP_ADDRESS", "192.0.2.10")))
    failed = make_scan(db, "198.51.100.7", status="ERROR-FAILED", events=())
    ws.import_single_scan(done)
    ws.import_single_scan(failed)
    s = ws.get_workspace_summary()["statistics"]
    assert (s["scan_count"], s["completed_scans"], s["failed_scans"], s["target_count"]) == (2, 1, 1, 2)
    assert s["total_events"] == 3 + 1                       # root + two findings, and the failed scan's root
    out = ws.export_data()
    assert {x["scan_id"] for x in out["scans"]} == {done, failed}
    assert {r["data"] for r in out["scan_results"][done]} >= {"www.example.com", "192.0.2.10"}
    ws.delete_workspace()


def test_clone_copies_targets_not_scans(config, db):
    ws = SpiderFootWorkspace(config, name="original")
    ws.import_single_scan(make_scan(db, "example.org"))
    copy = ws.clone_workspace("copy")
    loaded = SpiderFootWorkspace(config, copy.workspace_id)
    assert copy.workspace_id != ws.workspace_id
    assert [t["value"] for t in loaded.get_targets()] == ["example.org"] and loaded.get_scan_ids() == []
    copy.delete_workspace()
    ws.delete_workspace()


def test_workspace_report_digest_end_to_end(config, db, monkeypatch):
    """The report generator's digest over a workspace: newest scan per target, own-target scope, changes."""
    import spiderfoot.agents.report_generator as rg
    monkeypatch.setenv("SF_POSTGRES_DSN", config["__database"])
    old = make_scan(db, "jane@example.com", events=(("USERNAME", "janeexample"), ("PHONE_NUMBER", "+61491570156")))
    new = make_scan(db, "jane@example.com", events=(("USERNAME", "janeexample"),
                                                    ("EMAILADDR_COMPROMISED", "jane@example.com [Breach 2026]")))
    db.scanInstanceSet(new, ended="1700000900000")          # newer than the first
    name = make_scan(db, "Jane Example", events=(("USERNAME", "janeexample"), ("EMAILADDR", "jane@example.com")))
    d = rg._load_digest([old, new, name], "Pat, own exposure")
    assert set(d["scan_ids"]) == {new, name} and len(d["digests"]) == 2
    assert {x["target"] for x in d["digests"]} == {"jane@example.com", "Jane Example"}   # each scan's own target
    t = d["text"]
    assert "WORKSPACE: Pat, own exposure (2 targets)" in t
    assert "username: janeexample  [found from: Jane Example, jane@example.com]" in t or \
           "username: janeexample  [found from: jane@example.com, Jane Example]" in t
    assert "1 new, 1 no longer found" in t and "no longer found: PHONE_NUMBER: +61491570156" in t
    assert f"══ TARGET jane@example.com (scan {new}) ══" in t and old not in t.split("WHAT CHANGED")[1].split("══ TARGET")[1]
