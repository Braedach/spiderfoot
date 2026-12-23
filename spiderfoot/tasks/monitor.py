# -*- coding: utf-8 -*-
# =============================================================================
# SpiderFoot — Celery Monitor Tasks
# =============================================================================
# Subdomain monitoring, change detection, recurring scan triggers.
# =============================================================================

from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

from spiderfoot.celery_app import celery_app

logger = logging.getLogger("sf.tasks.monitor")


@celery_app.task(
    name="spiderfoot.tasks.monitor.check_subdomain_changes",
    queue="monitor",
    bind=True,
    max_retries=0,
    soft_time_limit=1200,
    time_limit=1500,
)
def check_subdomain_changes(self, target: str) -> dict[str, Any]:
    """Check one watched domain (see ``spiderfoot.scan.subdomain_monitor``)."""
    from spiderfoot.scan import subdomain_monitor

    changes = subdomain_monitor.run_check(target, set(_get_current_subdomains(target)))
    logger.info("monitor.check domain=%s status=%s changes=%s", target, changes["status"], changes.get("changes", 0))
    return changes


@celery_app.task(
    name="spiderfoot.tasks.monitor.trigger_recurring_scans",
    queue="monitor",
    ignore_result=True,
)
def trigger_recurring_scans() -> dict[str, Any]:
    """Check for recurring scan schedules and trigger due scans.

    Queries the recurring scan configuration and submits scan tasks
    for any that are past their next_run time.
    """
    from spiderfoot.tasks.scan import run_scan

    import redis as redis_lib

    redis_url = os.environ.get("SF_REDIS_URL", "redis://redis:6379/0")
    r = redis_lib.from_url(redis_url)

    schedules_raw = r.smembers("sf:recurring:schedules")
    triggered = 0

    for schedule_bytes in schedules_raw:
        try:
            schedule = json.loads(schedule_bytes)
            next_run = schedule.get("next_run", 0)

            if time.time() >= next_run:
                run_scan.apply_async(
                    kwargs={
                        "scan_name": f"Recurring: {schedule.get('target', 'unknown')}",
                        "scan_target": schedule["target"],
                        "module_list": schedule.get("modules", []),
                        "type_list": schedule.get("types", []),
                        "global_opts": schedule.get("options", {}),
                    },
                    queue="scan",
                )
                triggered += 1

                # Update next_run
                interval = schedule.get("interval_seconds", 86400)
                schedule["next_run"] = time.time() + interval
                schedule["last_run"] = time.time()

                r.srem("sf:recurring:schedules", schedule_bytes)
                r.sadd("sf:recurring:schedules", json.dumps(schedule))

                logger.info(
                    "monitor.recurring_triggered",
                    extra={"target": schedule.get("target"), "next_run": schedule["next_run"]},
                )
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning(f"monitor.invalid_schedule: {e}")

    return {"triggered": triggered}


def _get_current_subdomains(target: str) -> list[str]:
    """Host names under a domain that finished and running scans found (false positives left out)."""
    try:
        from spiderfoot.db import SpiderFootDb

        dbh = SpiderFootDb({"__database": os.environ.get("SF_POSTGRES_DSN", ""), "__dbtype": "postgresql"})
        # Query for INTERNET_NAME type events for this target
        try:
            rows = dbh.execute(
                "SELECT DISTINCT data FROM tbl_scan_results WHERE type = 'INTERNET_NAME' AND false_positive = 0 "
                "AND data ILIKE %s LIMIT 5000", ("%." + target.replace("_", r"\_"),))
            return [str(row[0]).strip().lower() for row in rows or []]
        finally:
            dbh.close()
    except Exception as e:
        logger.warning(f"monitor.subdomain_query_failed: {e}")
        return []
