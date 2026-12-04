from __future__ import annotations

"""Tests for sfp_dnsdumpster module."""

import pytest
import unittest

from modules.sfp_dnsdumpster import sfp_dnsdumpster
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleDnsDumpster(TestModuleBase):

    def test_opts(self):
        module = sfp_dnsdumpster()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_dnsdumpster()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_dnsdumpster()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_dnsdumpster()
        self.assertIsInstance(module.producedEvents(), list)

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        # Register event emitters if they exist
        if hasattr(self, 'module'):
            self.register_event_emitter(self.module)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()


import json as _json
from unittest import mock as _mock

from spiderfoot import SpiderFootEvent
from spiderfoot.target import SpiderFootTarget


class TestDnsDumpsterQuota(TestModuleBase):
    """A free key allows 50 requests a day: one request per target name, none for other names, stop on 429."""

    def _module(self, answers, target="example.com", aliases=()):
        m = sfp_dnsdumpster()
        m.__name__ = "sfp_dnsdumpster"
        m.setup(SpiderFoot(self.default_options), {"api_key": "test-key", "_useragent": "SpiderFoot"})
        t = SpiderFootTarget(target, "INTERNET_NAME")
        for alias in aliases:
            t.setAlias(alias, "INTERNET_NAME")
        m.setTarget(t)
        self.calls, self.emitted = [], []
        queue = list(answers)

        def fake_fetch(url, **kw):
            self.calls.append(url)
            return queue.pop(0) if queue else {"code": "200", "content": "{}"}
        m.fetch_url = fake_fetch
        m.resolve_host = lambda h: ["192.0.2.1"]
        m.resolve_host6 = lambda h: []
        m.notifyListeners = lambda e: self.emitted.append((e.eventType, e.data))
        m._MIN_INTERVAL = 0
        return m

    def _send(self, m, data, etype="INTERNET_NAME"):
        root = SpiderFootEvent("ROOT", "example.com", "", "")
        m.handleEvent(SpiderFootEvent(etype, data, "sfp_test", root))

    @staticmethod
    def _ok(*hosts):
        return {"code": "200", "content": _json.dumps({"a": [{"host": h} for h in hosts]})}

    def test_the_target_is_asked_once_and_its_subdomains_are_emitted(self):
        m = self._module([self._ok("www.example.com", "mail.example.com", "other.net")])
        with _mock.patch("modules.sfp_dnsdumpster.time.sleep"):
            self._send(m, "example.com", "DOMAIN_NAME")
            self._send(m, "example.com", "INTERNET_NAME")
        assert len(self.calls) == 1
        assert sorted(d for _, d in self.emitted) == ["mail.example.com", "www.example.com"]

    def test_subdomains_parents_and_other_names_spend_no_request(self):
        m = self._module([], target="www.example.com")
        with _mock.patch("modules.sfp_dnsdumpster.time.sleep"):
            for name in ("api.www.example.com", "example.com", "cdn.example.net", "other.org"):
                self._send(m, name, "DOMAIN_NAME" if name.count(".") == 1 else "INTERNET_NAME")
        assert self.calls == []

    def test_each_alias_of_the_target_is_asked_once(self):
        m = self._module([], aliases=("example.org",))
        with _mock.patch("modules.sfp_dnsdumpster.time.sleep"):
            for name in ("example.com", "example.org", "example.org", "unrelated.net"):
                self._send(m, name)
        assert len(self.calls) == 2

    def test_the_rate_limit_stops_the_module_for_the_scan(self):
        m = self._module([{"code": "429", "content": ""}], aliases=("example.org",))
        with _mock.patch("modules.sfp_dnsdumpster.time.sleep"):
            self._send(m, "example.com")
            self._send(m, "example.org")
        assert len(self.calls) == 1 and m.errorState is True
