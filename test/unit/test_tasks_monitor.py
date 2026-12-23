"""Tests for spiderfoot.tasks.monitor — subdomain-change & recurring-scan tasks.

External dependencies (Redis, the DB lookup, and the run_scan task) are mocked
so the change-detection and schedule-triggering logic runs deterministically.
"""
from __future__ import annotations

import json
import time
from unittest.mock import MagicMock

import pytest

from test.unit.utils.fake_redis import FakeRedis

import spiderfoot.tasks.monitor as monitor


class TestCheckSubdomainChanges:
    def test_passes_the_names_scans_found_to_the_check(self, monkeypatch):
        from spiderfoot.scan import subdomain_monitor
        asked = {}
        monkeypatch.setattr(monitor, "_get_current_subdomains", lambda target: ["a.example.com", "a.example.com"])
        monkeypatch.setattr(subdomain_monitor, "run_check", lambda domain, names: asked.update(domain=domain, names=names)
                            or {"domain": domain, "status": "checked", "changes": 1})
        assert monitor.check_subdomain_changes(target="example.com")["status"] == "checked"
        assert asked == {"domain": "example.com", "names": {"a.example.com"}}


class TestTriggerRecurringScans:
    def test_triggers_due_and_skips_future(self, monkeypatch):
        fake = FakeRedis()
        now = time.time()
        fake.sadd("sf:recurring:schedules",
                  json.dumps({"target": "due.com", "next_run": now - 10,
                              "interval_seconds": 3600}))
        fake.sadd("sf:recurring:schedules",
                  json.dumps({"target": "future.com", "next_run": now + 10000}))
        monkeypatch.setattr("redis.from_url", lambda *a, **k: fake)

        run_scan_mock = MagicMock()
        monkeypatch.setattr("spiderfoot.tasks.scan.run_scan", run_scan_mock)

        result = monitor.trigger_recurring_scans()
        assert result["triggered"] == 1
        run_scan_mock.apply_async.assert_called_once()
        # The due schedule's target was passed through.
        kwargs = run_scan_mock.apply_async.call_args.kwargs["kwargs"]
        assert kwargs["scan_target"] == "due.com"

    def test_invalid_schedule_skipped(self, monkeypatch):
        fake = FakeRedis()
        fake.sadd("sf:recurring:schedules", "not-json")
        monkeypatch.setattr("redis.from_url", lambda *a, **k: fake)
        monkeypatch.setattr("spiderfoot.tasks.scan.run_scan", MagicMock())
        # Must not raise; nothing triggered.
        assert monitor.trigger_recurring_scans()["triggered"] == 0
