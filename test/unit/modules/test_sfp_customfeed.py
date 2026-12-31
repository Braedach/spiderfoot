from __future__ import annotations

"""Tests for sfp_customfeed module."""

import pytest
import unittest
from unittest.mock import patch

from modules.sfp_customfeed import sfp_customfeed
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleCustomfeed(TestModuleBase):


    def setUp(self):
        """Enhanced setUp with ThreadReaper module tracking."""
        super().setUp()
        # ThreadReaper infrastructure is automatically initialized
        
    def tearDown(self):
        """Enhanced tearDown with ThreadReaper cleanup."""
        # ThreadReaper infrastructure automatically cleans up
        super().tearDown()
    def test_opts(self):
        module = sfp_customfeed()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_customfeed()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_customfeed()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_customfeed()
        self.assertIsInstance(module.producedEvents(), list)

    @safe_recursion(max_depth=5)
    def test_handleEvent_no_feed_url_should_set_errorState(self):
        """
        Test handleEvent(self, event) with no feed URL should set errorState
        """
        sf = SpiderFoot(self.default_options)

        module = sfp_customfeed()
        module.setup(sf, {'url': ''})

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

    def test_default_feed_is_ipsum_and_is_kept_for_a_day(self):
        module = sfp_customfeed()
        self.assertEqual(module.opts['url'], "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt")
        self.assertEqual(module.opts['cacheperiod'], 24)

        module.setup(SpiderFoot(self.default_options), {'_fetchtimeout': 5, '_useragent': 'test', '_internettlds': []})
        with patch.object(module.sf, 'cacheGet', return_value=None) as get, \
                patch.object(module.sf, 'cachePut') as put, \
                patch.object(module, 'fetch_url', return_value={'code': '200', 'content': "192.0.2.1\n192.0.2.2\n"}):
            self.assertIsNotNone(module.lookupItem('_customfeed', 'ip', '192.0.2.2'))
            self.assertIsNone(module.lookupItem('_customfeed', 'ip', '192.0.2.3'))
        self.assertEqual(get.call_args.args[1], 24)
        self.assertTrue(put.called)

        with patch.object(module.sf, 'cacheGet', return_value=None), \
                patch.object(module.sf, 'cachePut') as put, \
                patch.object(module, 'fetch_url', return_value={'code': '429', 'content': "slow down"}):
            self.assertIsNone(module.lookupItem('_customfeed', 'ip', '192.0.2.2'))
        self.assertFalse(put.called)
