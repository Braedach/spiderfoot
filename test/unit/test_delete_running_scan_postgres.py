"""Deleting scans that are still going, against a real PostgreSQL (skipped without ``SF_POSTGRES_DSN``)."""
from __future__ import annotations

import asyncio
import multiprocessing as mp
import threading
import time
from types import SimpleNamespace

import pytest

from test.unit.test_stop_scan_postgres import config, db, new_scan, sfp_stub_tool, status  # noqa: F401  (skips without a database)

from fastapi import HTTPException

from spiderfoot import SpiderFootDb
from spiderfoot.api.graphql import resolvers
from spiderfoot.api.routers import scan as routes
from spiderfoot.db.repositories.scan_repository import ScanRepository
from spiderfoot.scan import liveness, scan_service_facade
from spiderfoot.scan.scan_service_facade import ScanNotEnded, ScanService
from spiderfoot.scan.scanner import startSpiderFootScanner


class FakeRedis:
    """The few calls that the heartbeat makes, within this process."""

    def __init__(self):
        self.keys = {}

    def ping(self):
        return True

    def set(self, key, value, **_):
        self.keys[key] = value

    def exists(self, key):
        return int(key in self.keys)

    def delete(self, *keys):
        [self.keys.pop(k, None) for k in keys]


@pytest.fixture(params=["with Redis", "without Redis"])
def redis(request, monkeypatch):
    client = FakeRedis() if request.param == "with Redis" else None
    monkeypatch.setattr(liveness, "_redis", lambda: client)
    monkeypatch.setattr(scan_service_facade, "purge_outside_database", lambda scan_id: None)
    monkeypatch.setattr(routes, "_unlink_deleted_scan", lambda scan_id: None)
    monkeypatch.setattr(routes, "_hooks", None)
    return client


@pytest.fixture()
def service(db, redis):  # noqa: F811
    return ScanService(ScanRepository(db), dbh=db)


def start(config, scan_id):  # noqa: F811
    thread = threading.Thread(target=startSpiderFootScanner, kwargs={"stored": True}, args=(
        mp.Queue(), "delete test", scan_id, "198.51.100.7", "IP_ADDRESS", ["sfp_stub_tool"], config))
    thread.start()
    return thread


def rows(db, scan_id):  # noqa: F811
    with db.dbhLock:
        found = 0
        for table, column in (("tbl_scan_instance", "guid"), ("tbl_scan_results", "scan_instance_id"),
                              ("tbl_scan_config", "scan_instance_id"), ("tbl_scan_log", "scan_instance_id")):
            db.dbh.execute(f"SELECT count(*) FROM {table} WHERE {column} = %s", (scan_id,))
            found += db.dbh.fetchone()[0]
        db.conn.commit()
    return found


@pytest.mark.parametrize("how", ["delete", "full", "graphql"])
def test_a_running_scan_is_stopped_before_it_is_deleted(config, db, service, monkeypatch, how):  # noqa: F811
    scan_id = new_scan(db)
    scan = start(config, scan_id)
    assert sfp_stub_tool.began.wait(20)
    if how == "delete":
        routes.delete_scan(scan_id, api_key="", svc=service)
    elif how == "full":
        routes.delete_scan_full(scan_id, api_key="", svc=service)
    else:
        monkeypatch.setattr(resolvers, "_get_db", lambda: db)
        assert asyncio.run(resolvers.Mutation().delete_scan(scan_id)).success
    scan.join(3)
    assert not scan.is_alive()                      # it had ended, not only lost its row
    assert len(sfp_stub_tool.runs) == 1
    assert rows(db, scan_id) == 0


def test_a_scan_that_does_not_end_is_not_deleted(config, db, service, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ScanService, "DELETE_WAIT", 1)
    monkeypatch.setattr(ScanService, "_still_going", lambda self, scan_id: scan_id == busy)
    busy, ended, queued = new_scan(db), new_scan(db), new_scan(db)
    for scan_id, state in ((busy, "RUNNING"), (ended, "FINISHED")):
        db.scanInstanceSet(scan_id, status=state)
    with pytest.raises(HTTPException) as refused:
        routes.delete_scan(busy, api_key="", svc=service)
    assert refused.value.status_code == 409 and "Delete it again" in refused.value.detail
    with pytest.raises(ScanNotEnded):
        service.delete_scan_full(busy)
    assert status(db, busy) == "ABORT-REQUESTED"

    began = time.monotonic()
    result = routes.bulk_delete_scans(SimpleNamespace(scan_ids=[busy, ended, queued, "GONE"]), api_key="", svc=service)
    assert time.monotonic() - began < 3             # one wait for all of them
    assert result["deleted"] == [ended, queued] and result["not_found"] == ["GONE"]
    assert [e["scan_id"] for e in result["errors"]] == [busy] and "Delete it again" in result["errors"][0]["error"]
    assert rows(db, busy) == 1 and rows(db, ended) == rows(db, queued) == 0


def test_a_scan_deleted_in_the_queue_does_not_start(config, db, service):  # noqa: F811
    scan_id = new_scan(db)
    began = time.monotonic()
    service.delete_scan(scan_id)
    assert time.monotonic() - began < 5             # nothing to wait for
    start(config, scan_id).join(20)
    assert sfp_stub_tool.runs == [] and rows(db, scan_id) == 0


@pytest.mark.parametrize("moment", ["while it loads", "while a tool runs"])
def test_a_scan_that_loses_its_row_stops_by_itself(config, db, redis, monkeypatch, moment):  # noqa: F811
    """Deleted by other means, such as directly in the database."""
    scan_id = new_scan(db)
    if moment == "while it loads":
        monkeypatch.setattr(sfp_stub_tool, "enrichTarget", lambda self, target: db.scanInstanceDelete(scan_id) and None)
    scan = start(config, scan_id)
    if moment != "while it loads":
        assert sfp_stub_tool.began.wait(20)
        db.scanInstanceDelete(scan_id)
    scan.join(30)
    assert not scan.is_alive()
    assert len(sfp_stub_tool.runs) == (0 if moment == "while it loads" else 1)
    assert rows(db, scan_id) == 0


def test_results_stored_during_the_deletion_do_not_stop_it(config, db):  # noqa: F811
    """The last log lines of a stopped scan are saved a few seconds after it has ended."""
    scan_id, other = new_scan(db), SpiderFootDb(config)
    going = threading.Event()

    def write():
        while not going.is_set():
            other.scanLogEvents([(scan_id, "STATUS", "late line", "test", time.time())])

    writer = threading.Thread(target=write)
    writer.start()
    time.sleep(0.3)
    try:
        db.scanInstanceDelete(scan_id)
    finally:
        going.set()
        writer.join(10)
        other.close()
    assert rows(db, scan_id) == 0
