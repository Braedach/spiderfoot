"""The loop that starts scheduled scans: what is due, one start per run, no overlap, and no invasive modules."""
from __future__ import annotations

import pytest

from spiderfoot.scan import schedules
from test.unit.utils.fake_redis import FakeRedis


@pytest.fixture
def redis(monkeypatch):
    fake = FakeRedis()
    monkeypatch.setattr(schedules, "get_redis", lambda: fake)
    return fake


def _schedule(**over):
    s = {"id": "s1", "name": "daily", "target": "example.com", "interval_hours": 24, "enabled": True, "max_runs": 0,
         "runs_completed": 0, "next_run_at": 1000.0, "created_at": 1.0, "last_scan_id": None}
    s.update(over)
    schedules.store(s)
    return s


@pytest.mark.parametrize("over,due", [
    ({}, True), ({"enabled": False}, False), ({"next_run_at": 5000.0}, False),
    ({"max_runs": 2, "runs_completed": 2}, False), ({"max_runs": 2, "runs_completed": 1}, True),
])
def test_is_due(redis, over, due):
    assert schedules.is_due(_schedule(**over), 2000.0) is due


def test_a_due_schedule_starts_one_scan_whichever_worker_looks_first(redis, monkeypatch):
    _schedule()
    started = []
    monkeypatch.setattr(schedules, "start_scan", lambda s: started.append(s["id"]) or "SCAN1")
    assert schedules.run_due(2000.0) == ["SCAN1"]
    assert schedules.run_due(2000.0) == []  # another worker, before the schedule was moved on
    assert started == ["s1"]


def test_a_run_is_skipped_while_the_previous_scan_is_going(redis, monkeypatch):
    _schedule(last_scan_id="OLD")
    monkeypatch.setattr(schedules, "_still_running", lambda scan_id: scan_id == "OLD")
    monkeypatch.setattr(schedules, "start_scan", lambda s: pytest.fail("started a second scan"))
    assert schedules.run_due(2000.0) == []
    after = schedules.get("s1")
    assert "previous scan" in after["last_error"]
    assert after["next_run_at"] > 2000.0 and after["runs_completed"] == 0


@pytest.mark.parametrize("status,going", [("RUNNING", True), ("FINISHED", False), (None, False)])
def test_still_running_reads_the_status_of_the_scan(monkeypatch, status, going):
    from spiderfoot.db import SpiderFootDb
    dbh = object.__new__(SpiderFootDb)
    dbh.close = lambda: None
    row = ("SCAN1", "daily (scheduled)", "example.com", 1, 2, 3, status, 0)
    dbh._scan = type("ScanManager", (), {"scanInstanceGet": lambda self, i: [row] if status else []})()
    monkeypatch.setattr(schedules, "_database", lambda: dbh)
    assert schedules._still_running("SCAN1") is going


def test_a_failure_is_shown_on_the_schedule_and_does_not_stop_the_others(redis, monkeypatch):
    _schedule()
    _schedule(id="s2", created_at=2.0)

    def start(s):
        if s["id"] == "s1":
            raise schedules.ScheduleError("Scan profile 'gone' does not exist")
        return "SCAN2"
    monkeypatch.setattr(schedules, "start_scan", start)
    assert schedules.run_due(2000.0) == ["SCAN2"]
    assert schedules.get("s1")["last_error"] == "Scan profile 'gone' does not exist"


def test_note_run_keeps_an_edit_made_meanwhile_and_ignores_a_deleted_schedule(redis):
    _schedule(name="renamed")
    schedules.note_run("s1", ran=True, last_scan_id="S")
    assert (schedules.get("s1")["name"], schedules.get("s1")["runs_completed"]) == ("renamed", 1)
    schedules.delete("s1")
    schedules.note_run("s1", ran=True)
    assert schedules.get("s1") is None and schedules.list_all() == []


def test_plan_leaves_invasive_modules_out_and_refuses_a_schedule_that_names_one(redis, monkeypatch):
    from spiderfoot.api import dependencies
    from spiderfoot.api.routers import scan
    monkeypatch.setattr(dependencies, "get_app_config", lambda: None)
    monkeypatch.setattr(dependencies, "with_fresh_settings", lambda c: {})
    monkeypatch.setattr(scan, "plan_scan", lambda req, cfg, sid: (req.modules or ["sfp_quiet", "sfp_loud"], {}))
    monkeypatch.setattr(scan, "invasive_modules", lambda mods: [m for m in mods if m == "sfp_loud"])
    assert schedules.plan(_schedule())[0] == ["sfp_quiet"]
    with pytest.raises(schedules.ScheduleError, match="sfp_loud"):
        schedules.plan(_schedule(modules=["sfp_loud"]))
    with pytest.raises(schedules.ScheduleError, match="not a target"):
        schedules.plan(_schedule(target="???"))


def test_the_loop_is_off_without_redis(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    assert schedules.start_schedule_thread() is None
