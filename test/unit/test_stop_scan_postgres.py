"""Stopping real scans against a real PostgreSQL (skipped without ``SF_POSTGRES_DSN``)."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import types
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from spiderfoot import SpiderFootDb, SpiderFootEvent
from spiderfoot.db.db_core import DbCore
from spiderfoot.db.repositories.scan_repository import ScanRepository
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.scan import scanner as scanner_module
from spiderfoot.scan.scan_service_facade import ScanService, ScanServiceError
from spiderfoot.scan.scanner import SpiderFootScanner


class sfp_stub_tool(SpiderFootModernPlugin):  # noqa: N801
    """Runs an 'external tool' on every event, as the scanning modules do."""
    meta = {"name": "Stub"}
    opts: dict = {}
    seconds = "60"
    began = threading.Event()
    runs: list = []

    def watchedEvents(self):  # noqa: N802
        return ["ROOT", "IP_ADDRESS"]

    def producedEvents(self):  # noqa: N802
        return ["RAW_RIR_DATA"]

    def handleEvent(self, event):  # noqa: N802
        type(self).runs.append(event.eventType)
        type(self).began.set()
        subprocess.run([sys.executable, "-c", f"import time; time.sleep({self.seconds})"], check=False)
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", "done", self.__name__, event))


class sfp_stub_finish(SpiderFootModernPlugin):  # noqa: N801
    """Does its work when the scan is otherwise done, and takes its time."""
    meta = {"name": "Stub"}
    opts: dict = {}
    done = False

    def watchedEvents(self):  # noqa: N802
        return ["IP_ADDRESS"]

    def producedEvents(self):  # noqa: N802
        return ["RAW_RIR_DATA"]

    def handleEvent(self, event):  # noqa: N802
        self.event = event

    def finish(self):
        if not self.done:
            self.done = True
            time.sleep(2)
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", "last result", self.__name__, self.event))


class sfp_stub_source(SpiderFootModernPlugin):  # noqa: N801
    """Asks a service that is down when the scan starts, and stops at any answer it did not expect."""
    meta = {"name": "Stub"}
    opts: dict = {}
    rate_limit_wait = True
    RETRY_PAUSE = 0.01
    REST_SECONDS = (0.5,)
    failures = 3
    asked = 0

    def setup(self, sfc, userOpts=None):  # noqa: N803
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()

    def watchedEvents(self):  # noqa: N802
        return ["IP_ADDRESS"]

    def producedEvents(self):  # noqa: N802
        return ["RAW_RIR_DATA"]

    def _fetch_url_unrecorded(self, url, *_, **__):
        type(self).asked += 1
        return {"code": None if self.asked <= self.failures else "200", "content": "found", "headers": {}, "status": "Timeout"}

    def handleEvent(self, event):  # noqa: N802
        if self.errorState or event.data in self.results:
            return
        self.results[event.data] = True
        res = self.fetch_url("https://api.example.com/")
        if res["code"] != "200":
            self.error("Unexpected answer")
            self.errorState = True
            return
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", res["content"], self.__name__, event))


@pytest.fixture()
def config(monkeypatch):
    for cls in (sfp_stub_tool, sfp_stub_finish, sfp_stub_source):
        stub = types.ModuleType(f"modules.{cls.__name__}")
        setattr(stub, cls.__name__, cls)
        monkeypatch.setitem(sys.modules, f"modules.{cls.__name__}", stub)
    monkeypatch.setattr("spiderfoot.service_integration._wire_module_loader", lambda scanner: None)
    monkeypatch.setattr(SpiderFootScanner, "_loadTlds", lambda self: ["com"])
    monkeypatch.setattr(scanner_module.cdn_ranges, "refreshCdnRanges", lambda *a: {})
    monkeypatch.setattr(SpiderFootScanner, "_runEgressCanaries", lambda self: None)
    sfp_stub_tool.began.clear()
    sfp_stub_tool.runs = []
    base = SpiderFootDb.build_config_from_env()
    return {**base, "_useragent": "SpiderFoot", "_dnsserver": "", "_socks1type": "", "_fetchtimeout": 5, "_maxthreads": 3,
            "_internettlds": "", "_internettlds_cache": 72, "_genericusers": "", "__logging": False, "__outputfilter": None,
            "__correlationrules__": [],
            "__modules__": {n: {"opts": {}} for n in ("sfp_stub_tool", "sfp_stub_finish", "sfp_stub_source", "sfp__stor_db")}}


@pytest.fixture()
def db(config):
    handle = SpiderFootDb(config, init=True)
    yield handle
    handle.close()


def new_scan(db):
    scan_id = uuid.uuid4().hex[:12].upper()
    db.scanInstanceCreate(scan_id, "stop test", "198.51.100.7")
    return scan_id


def run(config, scan_id, module):
    SpiderFootScanner("stop test", scan_id, "198.51.100.7", "IP_ADDRESS", [module], config)


def status(db, scan_id):
    return db.scanInstanceGet(scan_id)[6]


@pytest.mark.parametrize("moment", ["before it is picked up", "while it loads its modules"])
def test_a_stop_while_the_scan_starts_is_kept(config, db, monkeypatch, moment):
    scan_id = new_scan(db)
    service = ScanService(ScanRepository(db), dbh=db)
    if moment.startswith("before"):
        service.stop_scan(scan_id)
    else:
        monkeypatch.setattr(sfp_stub_tool, "enrichTarget", lambda self, target: service.stop_scan(scan_id) and None)
    run(config, scan_id, "sfp_stub_tool")
    assert status(db, scan_id) == "ABORTED"
    assert sfp_stub_tool.runs == []                 # the target was never contacted


def test_a_stop_ends_the_running_tool_and_starts_no_other(config, db):
    scan_id = new_scan(db)
    scan = threading.Thread(target=run, args=(config, scan_id, "sfp_stub_tool"))
    scan.start()
    assert sfp_stub_tool.began.wait(20)
    assert ScanService(ScanRepository(db), dbh=db).stop_scan(scan_id) == "ABORT-REQUESTED"
    began = time.monotonic()
    scan.join(30)
    assert not scan.is_alive() and time.monotonic() - began < 20
    assert status(db, scan_id) == "ABORTED"
    assert len(sfp_stub_tool.runs) == 1             # the second waiting event was not worked on


def test_a_finished_scan_cannot_be_turned_into_a_stopped_one(db):
    scan_id = new_scan(db)
    db.scanInstanceSet(scan_id, status="RUNNING")
    service = ScanService(ScanRepository(db), dbh=db)
    service._get_machine(scan_id)                   # what the stop request read
    db.scanInstanceSet(scan_id, status="FINISHED")  # the scan ends at that moment
    with pytest.raises(ScanServiceError):
        service.stop_scan(scan_id)
    assert status(db, scan_id) == "FINISHED"


def test_a_result_found_while_a_module_finishes_is_stored(config, db):
    scan_id = new_scan(db)
    run(config, scan_id, "sfp_stub_finish")
    assert status(db, scan_id) == "FINISHED"
    assert "last result" in [row[1] for row in db.scanResultEvent(scan_id, "RAW_RIR_DATA")]


def test_two_scans_at_once_each_keep_their_own_results(config, db, monkeypatch):
    monkeypatch.setattr(sfp_stub_tool, "seconds", "1")
    scans = [new_scan(db), new_scan(db)]
    threads = [threading.Thread(target=run, args=(config, s, "sfp_stub_tool")) for s in scans]
    [t.start() for t in threads]
    [t.join(40) for t in threads]
    for scan_id in scans:
        assert status(db, scan_id) == "FINISHED"
        assert len(db.scanResultEvent(scan_id, "RAW_RIR_DATA")) == 2


def test_a_scan_stores_how_its_modules_ended(config, db, monkeypatch):
    monkeypatch.setattr(sfp_stub_tool, "seconds", "0")
    monkeypatch.setattr(sfp_stub_finish, "setup", lambda self, sf, opts=None: self.error("No API key is set") or setattr(
        self, "errorState", True))
    scan_id = new_scan(db)
    SpiderFootScanner("t", scan_id, "198.51.100.7", "IP_ADDRESS", ["sfp_stub_tool", "sfp_stub_finish"], config)
    db.scanMetadataSet(scan_id, {"tags": ["kept"]})
    assert [(o["module"], o["state"], o.get("reason")) for o in db.scanModuleOutcomesGet(scan_id)] == [
        ("sfp_stub_finish", "stopped", "key-missing"), ("sfp_stub_tool", "ran", None)]


def test_a_database_of_an_older_version_gets_the_column(config, db, monkeypatch):
    monkeypatch.setattr(DbCore, "_schema_ready", set())     # as in a process that has just started
    with db.dbhLock:
        db.dbh.execute("ALTER TABLE tbl_scan_metadata DROP COLUMN modules")
        db.conn.commit()
    SpiderFootDb(config, init=True).close()
    assert db.scanModuleOutcomesGet("NONE") == []


def test_a_scan_waits_for_a_service_that_comes_back(config, db):
    sfp_stub_source.asked = 0
    scan_id = new_scan(db)
    run(config, scan_id, "sfp_stub_source")
    assert status(db, scan_id) == "FINISHED"
    assert [row[1] for row in db.scanResultEvent(scan_id, "RAW_RIR_DATA")] == ["found"]
    assert [o["state"] for o in db.scanModuleOutcomesGet(scan_id) if o["module"] == "sfp_stub_source"] == ["ran"]
