from __future__ import annotations

"""Tests for sfp_maltiverse module."""

import pytest
import unittest

from modules.sfp_maltiverse import sfp_maltiverse
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleMaltiverse(TestModuleBase):

    def test_opts(self):
        module = sfp_maltiverse()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_maltiverse()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_maltiverse()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_maltiverse()
        self.assertIsInstance(module.producedEvents(), list)

    def test_a_used_up_daily_quota_is_said_once_and_stops_the_lookups(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_maltiverse()
        module.__name__ = "sfp_maltiverse"
        module.setup(sf, {"_useragent": "SpiderFoot"})
        calls, errors, events = [], [], []

        def answer(url, *args, **kwargs):
            calls.append(url)
            return {"code": "429", "content": '{"limit":20,"message":"API quota limit exceeded","status":"fail"}',
                    "headers": {"ratelimit-limit": "20", "ratelimit-consumed": "20", "ratelimit-reset": "28661"}}

        sf.fetchUrl = answer
        module.error = errors.append
        module.notifyListeners = events.append
        module.checkForStop = lambda: False

        for address in ("198.51.44.1", "198.51.44.65"):
            module.handleEvent(SpiderFootEvent("IP_ADDRESS", address, "test", None))

        self.assertEqual(len(calls), 1)
        self.assertEqual(len(errors), 1)
        self.assertIn("quota exceeded", errors[0])
        self.assertIn("in 7h 57m", errors[0])
        self.assertTrue(module.errorState)
        self.assertEqual(events, [])

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        # Register event emitters if they exist
        if hasattr(self, 'module'):
            self.register_event_emitter(self.module)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()
