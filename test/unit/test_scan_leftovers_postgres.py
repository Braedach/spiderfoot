"""Deleting a scan deletes what it left outside its own tables, and the clean-up finds older leftovers. On a real PostgreSQL
(``SF_TEST_POSTGRES=1 scripts/run-tests.sh``; skipped without ``SF_POSTGRES_DSN``)."""
from __future__ import annotations

import logging
import os
import threading
import time
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

import psycopg2

from spiderfoot import SpiderFootDb
from spiderfoot.ai.qdrant_client import QdrantClient, VectorPoint
from spiderfoot.correlation import vector_collection_manager as vcm
from spiderfoot.notifications import store as notify
from spiderfoot.reporting.report_storage import ReportStore, StoreConfig
from spiderfoot.scan import scan_leftovers
from spiderfoot.scan.scan_leftovers import clean_up


@pytest.fixture()
def db():
    d = SpiderFootDb(SpiderFootDb.build_config_from_env(), init=True)
    with notify.cursor() as cur:                    # creates the table
        cur.execute("DELETE FROM tbl_notify_event")
    ReportStore(StoreConfig()).close()              # creates the table
    sql("DELETE FROM reports")
    for row in d.scanInstanceList():
        d.scanInstanceDelete(row[0])
    yield d
    d.close()


@pytest.fixture()
def index(monkeypatch):
    client = QdrantClient()
    for name in ("osint_events", "index_state"):
        client.ensure_collection(name, vector_size=1)
    monkeypatch.setattr(vcm, "QdrantClient", lambda *_: client)
    return client


def sql(query, *params):
    conn = psycopg2.connect(os.environ["SF_POSTGRES_DSN"])
    try:
        with conn, conn.cursor() as cur:
            cur.execute(query, params)
            return cur.fetchall() if cur.description else cur.rowcount
    finally:
        conn.close()


def scan(db):
    sid = str(uuid.uuid4())
    db.scanInstanceCreate(sid, "leftovers", "example.com")
    return sid


def report(name, scan_id, workspace=None, covers=None, sources=None, created=None):
    data = {"report_id": name, "scan_id": scan_id, "workspace_id": workspace, "title": name, "status": "completed",
            "metadata": {k: v for k, v in (("scan_ids", covers), ("source_scan_ids", sources)) if v is not None}}
    if created is not None:
        data["created_at"] = created
    store = ReportStore(StoreConfig())
    store.save(data)
    store.close()


def notification(scan_id):
    notify.add_event({"dedup_key": f"scan:{scan_id}:1", "type": "scan.finished", "target": "example.com", "title": "t",
                      "message": "m"}, [])


def indexed(index, scan_id):
    index.upsert("osint_events", [VectorPoint(id=f"e-{scan_id}", vector=[1.0], payload={"scan_id": scan_id})])
    index.upsert("index_state", [VectorPoint(id=f"m-{scan_id}", vector=[0.0], payload={"scan_id": scan_id})])


def reports():
    return {r[0] for r in sql("SELECT report_id FROM reports")}


def notified():
    return {r[0].split(":")[1] for r in sql("SELECT dedup_key FROM tbl_notify_event WHERE dedup_key LIKE 'scan:%%'")}


def test_deleting_a_scan_deletes_its_reports_and_notifications_only(db):
    a, b = scan(db), scan(db)
    report("a1", a, covers=[a]), report("a2", a), report("b", b, covers=[b])
    report("both", a, "w1", [a, b], [a, b]), report("only-a", a, "w2", [a], [a]),
    report("compared-with-b", a, "w4", [a], [a, b]), report("unclear", a, "w3")
    notification(a), notification(b)
    db.scanInstanceDelete(a)
    assert reports() == {"b", "both", "compared-with-b", "unclear"}
    assert notified() == {b}
    db.scanInstanceDelete(b)                        # the last scan of the workspace report
    assert reports() == {"unclear"}


def test_the_clean_up_removes_only_what_has_no_scan(db, index, caplog):
    a = scan(db)
    report("kept", a, covers=[a]), report("some-gone", "GONE1", "w1", ["GONE1", a]), report("unclear", "GONE1", "w2")
    report("no-scan", "")
    report("gone", "GONE1", covers=["GONE1"]), report("gone-old", "GONE2"), report("all-gone", "GONE1", "w1", ["GONE1"], ["GONE1", "GONE2"])
    report("compared", "GONE1", "w1", ["GONE1"], ["GONE1", a])
    notification(a), notification("GONE1")
    notify.add_event({"dedup_key": "domain:example.com:1", "type": "domain.changed", "target": "x", "title": "t", "message": "m"}, [])
    indexed(index, a), indexed(index, "GONE3")
    index.ensure_collection("scan_GONE4", vector_size=1)
    with caplog.at_level(logging.WARNING):
        assert clean_up() == {"reports": 3, "notifications": 1, "indexed scans": 2}
    assert reports() == {"kept", "some-gone", "compared", "unclear", "no-scan"}
    assert notified() == {a}
    assert sql("SELECT COUNT(*) FROM tbl_notify_event")[0][0] == 2
    assert index.list_collections() == ["sf_osint_events", "sf_index_state"]
    assert index.payload_values("osint_events", "scan_id", set()) == index.payload_values("index_state", "scan_id", set()) == {a}
    assert "3 reports, 1 notifications, 2 indexed scans" in caplog.text and "Kept 2 reports" in caplog.text
    assert "GONE" not in caplog.text and "example.com" not in caplog.text
    assert clean_up() == {"reports": 0, "notifications": 0, "indexed scans": 0}


def test_an_older_workspace_report_stays_while_a_scan_it_may_have_used_exists(db, index, caplog):
    """Reports from before ``source_scan_ids`` do not name the scans they were compared with."""
    scan(db)
    report("after-the-scan", "GONE1", "w1", ["GONE1"]), report("before-the-scan", "GONE1", "w1", ["GONE1"], created=time.time() - 3600)
    with caplog.at_level(logging.WARNING):
        assert clean_up()["reports"] == 1
    assert reports() == {"after-the-scan"} and "Kept 1 reports" in caplog.text


def test_the_agents_service_stores_every_scan_a_workspace_report_was_given(db, monkeypatch):
    from spiderfoot.agents import service
    current, previous = scan(db), scan(db)
    monkeypatch.setattr(service, "_report_store", ReportStore(StoreConfig()))
    request = service.ReportRequest(scan_ids=[current, previous], workspace_id="w1", target="ws")
    service._persist_report(request, {"result_type": "scan_report", "scan_id": current,
                                      "data": {"report": "text", "scan_ids": [current]}}, 1.0)
    db.scanInstanceDelete(current)
    assert len(reports()) == 1
    db.scanInstanceDelete(previous)
    assert reports() == set()


def test_nothing_is_removed_when_there_are_no_scans(db, index, caplog):
    report("r", "GONE1", covers=["GONE1"]), indexed(index, "GONE1")
    with caplog.at_level(logging.WARNING):
        assert clean_up() is None
    assert reports() == {"r"} and index.count("osint_events") == 1
    assert "no scans" in caplog.text


def test_only_one_process_cleans_up(db, index):
    scan(db), report("r", "GONE1")
    conn = psycopg2.connect(os.environ["SF_POSTGRES_DSN"])
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (scan_leftovers._LOCK,))
        assert clean_up() is None and reports() == {"r"}
    conn.close()
    assert clean_up()["reports"] == 1


def test_an_unreachable_search_index_does_not_stop_the_rest(db, monkeypatch):
    scan(db), report("r", "GONE1")

    def broken(*_):
        raise OSError("no route")
    monkeypatch.setattr(vcm, "QdrantClient", broken)
    assert clean_up() == {"reports": 1, "notifications": 0, "indexed scans": 0}


def test_a_report_of_a_scan_deleted_meanwhile_is_not_saved(db):
    a, b = scan(db), scan(db)
    store = ReportStore(StoreConfig())
    db.scanInstanceDelete(a)
    assert not store.save_for_scans({"report_id": "late", "scan_id": a, "metadata": {"scan_ids": [a]}})
    assert store.save_for_scans({"report_id": "ws", "scan_id": a, "workspace_id": "w", "metadata": {"scan_ids": [a, b]}})
    assert store.save_for_scans({"report_id": "fine", "scan_id": b, "metadata": {}})
    assert reports() == {"ws", "fine"}
    db.scanInstanceDelete(b)
    assert store.get("fine") is None                # not served from memory
    store.close()


def test_a_report_saved_during_the_deletion_goes_too(db):
    """The save has locked the scan's row and not finished: the deletion waits for it and then sees the report."""
    a = scan(db)
    conn = psycopg2.connect(os.environ["SF_POSTGRES_DSN"])
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM tbl_scan_instance WHERE guid = %s FOR KEY SHARE", (a,))
    deletion = threading.Thread(target=db.scanInstanceDelete, args=(a,))
    deletion.start()
    time.sleep(0.5)
    assert deletion.is_alive()
    cur.execute("INSERT INTO reports (report_id, scan_id, created_at, updated_at) VALUES ('late', %s, 1, 1)", (a,))
    conn.commit()
    conn.close()
    deletion.join(10)
    assert not deletion.is_alive() and reports() == set() and db.scanInstanceGet(a) is None


def test_a_scan_can_be_deleted_before_the_other_tables_exist(db):
    a = scan(db)
    sql("ALTER TABLE reports RENAME TO reports_away")
    sql("ALTER TABLE tbl_notify_event RENAME TO notify_away")
    try:
        assert db.scanInstanceDelete(a) and db.scanInstanceGet(a) is None
        scan(db)
        assert clean_up() is not None
    finally:
        sql("ALTER TABLE reports_away RENAME TO reports")
        sql("ALTER TABLE notify_away RENAME TO tbl_notify_event")
