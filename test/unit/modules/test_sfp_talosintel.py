from __future__ import annotations

"""Tests for sfp_talosintel module."""

import pytest
import unittest

from modules.sfp_talosintel import sfp_talosintel
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleTalosintel(TestModuleBase):

    def test_opts(self):
        module = sfp_talosintel()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_talosintel()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_talosintel()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_talosintel()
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


class TestTalosTermsPage(unittest.TestCase):
    """snort.org serves a terms page (HTTP 200) instead of the list: that must be said, not read as 'not listed'."""

    def _module(self, content):
        sf = SpiderFoot({'_fetchtimeout': 5, '_useragent': 'SpiderFoot', '_internettlds': 'com'})
        m = sfp_talosintel()
        m.setup(sf, {})
        m.opts.update({'_fetchtimeout': 5, '_useragent': 'SpiderFoot'})
        m.errors, m.cached = [], []
        m.error = lambda msg, *a, **k: m.errors.append(msg)
        m.debug = lambda *a, **k: None
        m.cache_get = lambda *a, **k: None
        m.cache_put = lambda k, v: m.cached.append(k)
        m.fetch_url = lambda *a, **k: {'code': '200', 'content': content}
        return m

    def test_terms_page_is_one_clear_error_and_not_cached(self):
        m = self._module("<!DOCTYPE html><html><title>Snort - Testing IP Block List Terms and Conditions</title></html>")
        self.assertIsNone(m.retrieveBlacklist())
        self.assertTrue(m.errorState)
        self.assertEqual(len(m.errors), 1)
        self.assertIn("Nothing was checked against Talos", m.errors[0])
        self.assertEqual(m.cached, [])

    def test_real_list_still_works(self):
        m = self._module("# list\n1.2.3.4\n5.6.7.8\n")
        self.assertEqual(m.retrieveBlacklist(), ["1.2.3.4", "5.6.7.8"])
        self.assertFalse(m.errorState)
        self.assertEqual(m.cached, ["talosintel"])

    def test_not_in_the_ip_profile(self):
        import inspect, spiderfoot.scan.scan_profile as sp
        self.assertNotIn('"sfp_talosintel"', inspect.getsource(sp))
