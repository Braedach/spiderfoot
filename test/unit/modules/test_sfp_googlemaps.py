from __future__ import annotations

"""Tests for sfp_googlemaps module."""

import pytest
import unittest

from modules.sfp_googlemaps import sfp_googlemaps
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleGoogleMaps(TestModuleBase):
    """
    Test the sfp_googlemaps module
    """


    def setUp(self):
        """Enhanced setUp with ThreadReaper module tracking."""
        super().setUp()
        # ThreadReaper infrastructure is automatically initialized
        
    def tearDown(self):
        """Enhanced tearDown with ThreadReaper cleanup."""
        # ThreadReaper infrastructure automatically cleans up
        super().tearDown()
    def test_opts(self):
        module = sfp_googlemaps()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googlemaps()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_googlemaps()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_googlemaps()
        self.assertIsInstance(module.producedEvents(), list)

    @safe_recursion(max_depth=5)
    def test_handleEvent_no_api_key_should_set_errorState(self):
        """
        Test handleEvent(self, event) with no API key should set errorState
        """
        sf = SpiderFoot(self.default_options)

        module = sfp_googlemaps()
        module.setup(sf, dict())

        target_value = 'example target value'
        target_type = 'IP_ADDRESS'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data,
                              event_module, source_event)

        result = module.handleEvent(evt)

        self.assertIsNone(result)
        self.assertTrue(module.errorState)

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        # Register event emitters if they exist
        if hasattr(self, 'module'):
            self.register_event_emitter(self.module)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()

    def test_geocodes_with_v4_and_reads_address_and_coordinates(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googlemaps()
        module.setup(sf, {"api_key": "k", "_fetchtimeout": 5, "_useragent": "t"})
        module.__name__ = "sfp_googlemaps"
        seen, events = {}, []

        def fetch(url, **kwargs):
            seen.update(url=url, headers=kwargs["headers"])
            return {"code": "200", "content": '{"results": [{"formattedAddress": "1 Example St", '
                                              '"location": {"latitude": 0, "longitude": 2.5}}]}'}

        module.fetch_url = fetch
        module.notifyListeners = events.append
        root = SpiderFootEvent("ROOT", "x", "", None)
        module.handleEvent(SpiderFootEvent("PHYSICAL_ADDRESS", "1/2 Example St", "other", root))

        self.assertEqual(seen["url"], "https://geocode.googleapis.com/v4/geocode/address/1%202%20Example%20St")
        self.assertEqual(seen["headers"], {"X-Goog-Api-Key": "k"})
        found = {e.eventType: e.data for e in events}
        self.assertEqual(found["PHYSICAL_COORDINATES"], "0,2.5")
        self.assertEqual(found["PHYSICAL_ADDRESS"], "1 Example St")

    def test_a_refused_key_stops_the_module(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_googlemaps()
        module.setup(sf, {"api_key": "k", "_fetchtimeout": 5, "_useragent": "t"})
        module.fetch_url = lambda url, **kwargs: {"code": "403", "content": "{}"}
        self.assertIsNone(module.query("1 Example St"))
        self.assertTrue(module.errorState)

