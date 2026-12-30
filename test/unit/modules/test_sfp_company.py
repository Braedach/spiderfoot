from __future__ import annotations

"""Tests for sfp_company module."""

import pytest
import unittest

from modules.sfp_company import sfp_company
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase


class TestModuleCompany(TestModuleBase):


    def setUp(self):
        """Enhanced setUp with ThreadReaper module tracking."""
        super().setUp()
        # ThreadReaper infrastructure is automatically initialized
        
    def tearDown(self):
        """Enhanced tearDown with ThreadReaper cleanup."""
        # ThreadReaper infrastructure automatically cleans up
        super().tearDown()
    def test_opts(self):
        module = sfp_company()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_company()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_company()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_company()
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

    def _names(self, text):
        module = sfp_company()
        module.__name__ = "sfp_company"
        module.setup(SpiderFoot(self.default_options), dict())
        found = []
        module.notifyListeners = lambda evt: found.append(evt.data)
        module.checkForStop = lambda: False
        root = SpiderFootEvent("ROOT", "example.org", "", None)
        module.handleEvent(SpiderFootEvent("DOMAIN_WHOIS", text, "sfp_cloudflare_intel", root))
        return set(found)

    def test_a_longer_name_is_never_cut_into_a_second_company(self):
        """A later suffix 36 to 50 characters on once cut "Tucows Domains Inc." and reported "Domains Inc."."""
        for gap in range(80):
            names = self._names("Domain: example.org\nRegistrar: Tucows Domains Inc.\n" + "x" * gap + " Registry Inc. end\n")
            self.assertEqual(names, {"Tucows Domains Inc.", "Registry Inc."}, gap)

    def test_a_long_line_without_a_break_still_reads_whole_names(self):
        for gap in range(400):
            names = self._names("Tucows Domains Inc. " + "word " * 80 + "x" * gap + " Registry Inc. end")
            self.assertIn("Tucows Domains Inc.", names, gap)
            self.assertNotIn("Domains Inc.", names, gap)
            self.assertFalse([n for n in names if n.startswith(("ucows", "omains"))], gap)

