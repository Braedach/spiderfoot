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
    def test_passes_the_names_scans_found_to_the_check(self, monkeypatch):
        from spiderfoot.scan import subdomain_monitor
        asked = {}
        monkeypatch.setattr(monitor, "_get_current_subdomains", lambda target: ["a.example.com", "a.example.com"])
        monkeypatch.setattr(subdomain_monitor, "run_check", lambda domain, names: asked.update(domain=domain, names=names)
                            or {"domain": domain, "status": "checked", "changes": 1})
        assert monitor.check_subdomain_changes(target="example.com")["status"] == "checked"
        assert asked == {"domain": "example.com", "names": {"a.example.com"}}
