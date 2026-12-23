"""Scans that repeat: where the schedules are kept (Redis), and the loop in the API that starts the ones that are due.

Every API worker runs the loop; a claim in Redis lets one of them start each run. A run that came due while the API was
down starts once when it is back. A run is skipped while the previous one of the same schedule is still going.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from typing import Any

log = logging.getLogger("spiderfoot.schedules")

CHECK_SECONDS = 30
_INDEX = "sf:schedules:index"
_UNFINISHED = frozenset({"CREATED", "STARTING", "STARTED", "RUNNING"})


class ScheduleError(ValueError):
    """The schedule cannot be run as it is; ``reason`` is written for the person who made it."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def get_redis():
    """Redis connection for schedule storage."""
    import redis as redis_lib
    return redis_lib.from_url(os.environ.get("SF_REDIS_URL", "redis://redis:6379/0"))


def _key(schedule_id: str) -> str:
    return f"sf:schedule:{schedule_id}"


def store(data: dict[str, Any]) -> None:
    """Keep a schedule. No expiry: a schedule is something a person made."""
    r = get_redis()
    r.set(_key(data["id"]), json.dumps(data))
    r.sadd(_INDEX, data["id"])


def get(schedule_id: str) -> dict[str, Any] | None:
    raw = get_redis().get(_key(schedule_id))
    return json.loads(raw) if raw else None


def delete(schedule_id: str) -> None:
    r = get_redis()
    r.delete(_key(schedule_id))
    r.srem(_INDEX, schedule_id)


def list_all() -> list[dict[str, Any]]:
    ids = (i.decode() if isinstance(i, bytes) else i for i in get_redis().smembers(_INDEX))
    return sorted((s for s in map(get, ids) if s), key=lambda s: s.get("created_at") or 0)


def is_due(schedule: dict[str, Any], now: float) -> bool:
    runs, limit = int(schedule.get("runs_completed") or 0), int(schedule.get("max_runs") or 0)
    return bool(schedule.get("enabled")) and (schedule.get("next_run_at") or 0) <= now and not (limit and runs >= limit)


def plan(schedule: dict[str, Any], scan_id: str = "") -> tuple[list[str], dict[str, Any], str]:
    """The modules, configuration and target type of a schedule's scan.

    Nobody is there to confirm that the target may be tested when a scheduled scan starts, so invasive modules never run:
    an automatic selection leaves them out, and a schedule that names one is refused.
    """
    from fastapi import HTTPException

    from spiderfoot import SpiderFootHelpers
    from spiderfoot.api.dependencies import get_app_config, with_fresh_settings
    from spiderfoot.api.routers.scan import ScanRequest, invasive_modules, plan_scan

    target = str(schedule.get("target") or "").strip()
    target_type = SpiderFootHelpers.targetTypeFromString(target)
    if not target_type:
        raise ScheduleError(f"'{target}' is not a target that can be scanned")
    request = ScanRequest(name=str(schedule["name"]), target=target, engine=schedule.get("engine") or None,
                          profile=schedule.get("profile") or None, scope=schedule.get("scope") or "external",
                          modules=schedule.get("modules") or None)
    try:
        modules, config = plan_scan(request, with_fresh_settings(get_app_config()), scan_id)
    except HTTPException as e:
        raise ScheduleError(str(e.detail)) from e
    invasive = set(invasive_modules(modules))
    if invasive and (request.modules or request.engine):
        raise ScheduleError("A scheduled scan cannot run modules that probe the target for weaknesses, because each such "
                            f"scan must be confirmed when it starts: {', '.join(sorted(invasive))}")
    return [m for m in modules if m not in invasive], config, target_type


def start_scan(schedule: dict[str, Any]) -> str:
    """Start a schedule's scan now and note the run in the schedule. Returns the scan's id."""
    from spiderfoot import SpiderFootHelpers
    from spiderfoot.api.routers.scan import dispatch_scan

    scan_id = SpiderFootHelpers.genScanInstanceId()
    modules, config, target_type = plan(schedule, scan_id)
    name, target = f"{schedule['name']} (scheduled)", schedule["target"].strip()
    dbh = _database()
    try:
        dbh.scanInstanceCreate(scan_id, name, target)
        try:
            dispatch_scan(scan_id, name, target, target_type, modules, config)
        except Exception:
            dbh.scanInstanceSet(scan_id, status="ERROR-FAILED")
            raise
    finally:
        dbh.close()
    note_run(schedule["id"], last_scan_id=scan_id, last_run_at=time.time(), last_error="", ran=True)
    log.info("Schedule '%s' started scan %s", schedule["name"], scan_id)
    return scan_id


def note_run(schedule_id: str, ran: bool = False, **values: Any) -> None:
    """Record a run, on the schedule as it is now (it may have been edited or deleted meanwhile)."""
    current = get(schedule_id)
    if current is None:
        return
    current.update(values)
    if ran:
        current["runs_completed"] = int(current.get("runs_completed") or 0) + 1
    current["next_run_at"] = time.time() + float(current["interval_hours"]) * 3600
    store(current)


def _database():
    from spiderfoot.db import SpiderFootDb
    return SpiderFootDb({"__database": os.environ.get("SF_POSTGRES_DSN", ""), "__dbtype": "postgresql"})


def _still_running(scan_id: str | None) -> bool:
    if not scan_id:
        return False
    dbh = _database()
    try:
        scan = dbh.scanInstanceGet(scan_id)
    finally:
        dbh.close()
    return bool(scan) and str(scan[6]).upper() in _UNFINISHED


def run_due(now: float | None = None) -> list[str]:
    """Start the scan of every schedule that is due. Returns the ids of the scans started here."""
    now = time.time() if now is None else now
    started = []
    for schedule in list_all():
        if not is_due(schedule, now):
            continue
        # one worker takes each run
        if not get_redis().set(f"sf:schedule:claim:{schedule['id']}:{int(schedule['next_run_at'])}", "1", nx=True, ex=3600):
            continue
        try:
            if _still_running(schedule.get("last_scan_id")):
                note_run(schedule["id"], last_error="Skipped a run: the previous scan had not finished")
                log.warning("Schedule '%s' skipped a run: scan %s has not finished", schedule["name"],
                            schedule["last_scan_id"])
                continue
            started.append(start_scan(schedule))
        except Exception as e:
            why = str(e) if isinstance(e, ScheduleError) else f"The scan could not be started ({type(e).__name__})"
            log.error("Schedule '%s' could not start its scan: %s", schedule["name"], e)
            note_run(schedule["id"], last_error=why)
    return started


def start_schedule_thread() -> threading.Thread | None:
    """Look for due schedules every ``CHECK_SECONDS`` in a daemon thread. None when there is no Redis to keep them in."""
    if not os.environ.get("SF_REDIS_URL"):
        log.info("SF_REDIS_URL is not set: scheduled scans are off")
        return None

    def _loop() -> None:
        while True:
            time.sleep(CHECK_SECONDS)
            try:
                run_due()
            except Exception as e:
                log.warning("Could not look for due schedules: %s: %s", type(e).__name__, e)

    t = threading.Thread(target=_loop, daemon=True, name="scan-schedules")
    t.start()
    return t
