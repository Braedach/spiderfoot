"""Tags, notes, clearing results, paged results and simultaneous workspace changes on a real PostgreSQL
(``SF_TEST_POSTGRES=1 scripts/run-tests.sh``; skipped without ``SF_POSTGRES_DSN``)."""
from __future__ import annotations

import os
import threading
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


@pytest.fixture()
def scan(db):
    sid = str(uuid.uuid4())
    db.scanInstanceCreate(sid, "extras", "example.com")
    db.scanConfigSet(sid, {"_modulesenabled": "sfp_a,sfp_b"})
    root = SpiderFootEvent("ROOT", "example.com", "", None)
    db.scanEventStore(sid, root)
    for i in range(25):
        db.scanEventStore(sid, SpiderFootEvent("EMAILADDR", f"user{i:02d}_x@example.com", "sfp_test", root))
    yield sid
    db.scanInstanceDelete(sid)


def test_metadata_and_notes_are_kept_and_go_with_the_scan(db, scan):
    assert db.scanMetadataGet(scan) == {} and db.scanNotesGet(scan) == ""
    db.scanMetadataSet(scan, {"_tags": ["client"], "archived": True})
    db.scanNotesSet(scan, "call back")
    assert db.scanMetadataGet(scan) == {"_tags": ["client"], "archived": True}
    assert db.scanMetadataAll()[scan]["_tags"] == ["client"]
    assert db.scanNotesGet(scan) == "call back"
    assert db.scanModulesAll()[scan] == ["sfp_a", "sfp_b"]
    assert db.scanInstanceDelete(scan)
    assert db.scanMetadataGet(scan) == {} and scan not in db.scanMetadataAll()


def test_pages_cover_every_result_once(db, scan):
    seen, offset = [], 0
    while True:
        rows, total = db.scanResultEventPage(scan, "EMAILADDR", limit=10, offset=offset)
        assert total == 25
        if not rows:
            break
        seen += [r[1] for r in rows]
        offset += 10
    assert seen == [f"user{i:02d}_x@example.com" for i in range(25)]
    rows, total = db.scanResultEventPage(scan, query="USER1")
    assert total == 10 and all(r[10] == "example.com" for r in rows)      # the data of the result they came from
    assert db.scanResultEventPage(scan, query="%")[1] == 0                 # not a wildcard
    assert db.scanResultEventPage(scan, query="00_x")[1] == 1


def test_false_positives_and_correlations_filter_the_page(db, scan):
    hashes = [r[3] for r in db.scanResultEventPage(scan, "EMAILADDR")[0]]
    db.scanResultsUpdateFP(scan, hashes[:2], 1)
    assert db.scanResultEventPage(scan, "EMAILADDR", filterFp=True)[1] == 23
    db.correlationResultCreate(scan, hashes[0], "rule", "Rule", "descr", "HIGH", "logic", "title", hashes[3:6])
    cid = db.scanCorrelationList(scan)[0][0]
    rows, total = db.scanResultEventPage(scan, correlationId=cid)
    assert total == 3 and {r[3] for r in rows} == set(hashes[3:6])


def test_clear_removes_results_and_keeps_the_scan(db, scan):
    hashes = [r[3] for r in db.scanResultEventPage(scan, "EMAILADDR")[0]]
    db.correlationResultCreate(scan, hashes[0], "rule", "Rule", "descr", "HIGH", "logic", "title", hashes[:3])
    assert db.scanResultDelete(scan)
    assert db.scanResultEvent(scan) == [] and db.scanCorrelationList(scan) == []
    assert db.scanInstanceGet(scan)[1] == "extras"


def test_two_changes_at_once_are_both_kept(config):
    wid = SpiderFootWorkspace(config, name="busy").workspace_id
    copies = [SpiderFootWorkspace(config, wid) for _ in range(6)]       # each read the workspace before any change
    errors = []

    def add(i):
        try:
            copies[i].add_target(f"host{i}.example.com")
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=add, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    now = SpiderFootWorkspace(config, wid)
    assert not errors
    assert {t["value"] for t in now.targets} == {f"host{i}.example.com" for i in range(6)}
    with pytest.raises(ZeroDivisionError), now.editing():
        now.name = "half done"
        1 / 0
    again = SpiderFootWorkspace(config, wid)
    assert again.name == "busy"
    with again.editing():                                               # the failed change gave its lock back
        again.name = "renamed"
    assert SpiderFootWorkspace(config, wid).name == "renamed"
    again.delete_workspace()
