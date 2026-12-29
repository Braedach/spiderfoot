"""What the scan worker found about its machine, and the slowdowns it made, for Settings > Network Tuning.

The page is served by sf-api, which has other limits than the worker that runs the tools, so the worker writes its
figures to Redis. Nothing here changes how a scan runs, and a failure to write or read is never an error.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any

from spiderfoot import target_rate

log = logging.getLogger("spiderfoot.tuning")

WORKER_KEY = "sf:tuning:worker"
RECENT_KEY = "sf:tuning:recent"
KEEP_SECONDS = 30 * 24 * 3600
MOST_RECENT = 20


def publish_worker(facts: dict[str, Any]) -> None:
    try:
        client = target_rate._client()
        if client is not None:
            client.set(WORKER_KEY, json.dumps({**facts, "at": time.time()}), ex=KEEP_SECONDS)
    except Exception as e:
        log.debug("The worker's figures were not written: %s", e)


def note(text: str) -> None:
    """Keep one slowdown for the page."""
    try:
        client = target_rate._client()
        if client is not None:
            client.lpush(RECENT_KEY, json.dumps({"at": time.time(), "text": text}))
            client.ltrim(RECENT_KEY, 0, MOST_RECENT - 1)
            client.expire(RECENT_KEY, KEEP_SECONDS)
    except Exception as e:
        log.debug("A slowdown was not written: %s", e)


def status() -> dict[str, Any]:
    """``available`` is False without Redis; ``worker`` is None until a tool has run."""
    out: dict[str, Any] = {"available": False, "worker": None, "tools_running": 0, "lowered": [], "recent": []}
    try:
        client = target_rate._client()
        if client is None:
            return out
        now = time.time()
        worker = client.get(WORKER_KEY)
        out["worker"] = json.loads(worker) if worker else None
        out["tools_running"] = sum(1 for value in client.hvals("sf:tools") if float(value.split()[1]) >= now)
        out["lowered"] = [{"address": key.removeprefix("sf:slow:"), "ceiling": int(value.split()[0])}
                          for key in client.scan_iter("sf:slow:*", count=100) if (value := client.get(key))]
        out["recent"] = [json.loads(item) for item in client.lrange(RECENT_KEY, 0, MOST_RECENT - 1)]
        out["available"] = True
    except Exception as e:
        log.debug("The tuning figures could not be read: %s", e)
    return out
