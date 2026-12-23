# -*- coding: utf-8 -*-
# =============================================================================
# SpiderFoot — Celery Monitor Tasks
# =============================================================================
# Subdomain monitoring, change detection.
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
