"""Tests for spiderfoot.tasks.monitor — subdomain-change task.

External dependencies (Redis and the DB lookup) are mocked
so the change detection runs deterministically.
"""
from __future__ import annotations

import json
import time
from unittest.mock import MagicMock

import pytest

from test.unit.utils.fake_redis import FakeRedis

import spiderfoot.tasks.monitor as monitor


class TestCheckSubdomainChanges:
    def test_detects_new_subdomains_from_empty_snapshot(self, monkeypatch):
        fake = FakeRedis()
        monkeypatch.setattr("redis.from_url", lambda *a, **k: fake)
        monkeypatch.setattr(monitor, "_get_current_subdomains",
                            lambda target: ["a.example.com", "b.example.com"])

        result = monitor.check_subdomain_changes(target="example.com")
        assert result["has_changes"] is True
        assert result["new"] == ["a.example.com", "b.example.com"]
        assert result["removed"] == []
        assert result["total_current"] == 2

    def test_detects_new_and_removed_against_previous(self, monkeypatch):
        monkeypatch.setattr("redis.from_url", lambda *a, **k: FakeRedis())
        monkeypatch.setattr(monitor, "_get_current_subdomains",
                            lambda target: ["a.example.com", "c.example.com"])

        prev = {"subdomains": ["a.example.com", "b.example.com"], "timestamp": 1}
        result = monitor.check_subdomain_changes(
            target="example.com", previous_snapshot=prev)
        assert result["new"] == ["c.example.com"]
        assert result["removed"] == ["b.example.com"]

    def test_no_changes(self, monkeypatch):
        monkeypatch.setattr("redis.from_url", lambda *a, **k: FakeRedis())
        monkeypatch.setattr(monitor, "_get_current_subdomains",
                            lambda target: ["a.example.com"])
        prev = {"subdomains": ["a.example.com"], "timestamp": 1}
        result = monitor.check_subdomain_changes(
            target="example.com", previous_snapshot=prev)
        assert result["has_changes"] is False

    def test_snapshot_persisted(self, monkeypatch):
        fake = FakeRedis()
        monkeypatch.setattr("redis.from_url", lambda *a, **k: fake)
        monkeypatch.setattr(monitor, "_get_current_subdomains",
                            lambda target: ["x.example.com"])
        monitor.check_subdomain_changes(target="example.com")
        # A snapshot should now be stored for the target.
        assert any("sf:monitor:subdomains:" in k for k in fake._store)
