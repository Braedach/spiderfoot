"""The figures of Settings > Network Tuning (spiderfoot/tuning.py)."""
from __future__ import annotations

from spiderfoot import target_rate, tuning
from spiderfoot.auth.route_policy import permission_for


def test_without_redis_nothing_is_claimed(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    target_rate.reset()
    tuning.publish_worker({"cores": 6})
    tuning.note("slower")
    assert tuning.status() == {"available": False, "worker": None, "tools_running": 0, "lowered": [], "recent": []}


def test_reading_the_figures_needs_the_right_to_read_settings():
    assert permission_for("GET", "/api/v1/tuning/status")[0] == "config:read"
