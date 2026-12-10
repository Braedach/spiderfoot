from __future__ import annotations

"""Tests for sfp_myspace module."""

import pytest
import unittest

from modules.sfp_myspace import sfp_myspace
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleMyspace(TestModuleBase):


    def setUp(self):
        """Enhanced setUp with ThreadReaper module tracking."""
        super().setUp()
        # ThreadReaper infrastructure is automatically initialized
        
    def tearDown(self):
        """Enhanced tearDown with ThreadReaper cleanup."""
        # ThreadReaper infrastructure automatically cleans up
        super().tearDown()
    def test_opts(self):
        module = sfp_myspace()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_myspace()
        module.setup(sf, dict())
        self.assertTrue(hasattr(module, 'opts'))

    def test_watchedEvents_should_return_list(self):
        module = sfp_myspace()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        """
        Test producedEvents(self)
        """
        module = sfp_myspace()
        produced_events = module.producedEvents()
        self.assertIsInstance(produced_events, list)
        self.assertGreater(len(produced_events), 0)

    @safe_recursion(max_depth=5)
    def test_handleEvent_event_data_social_media_not_myspace_profile_should_not_return_event(self, depth=0):
        sf = SpiderFoot(self.default_options)

        module = sfp_myspace()
        module.setup(sf, dict())

        target_value = 'van1shland.io'
        target_type = 'INTERNET_NAME'
        target = SpiderFootTarget(target_value, target_type)
        module.setTarget(target)

        def new_notifyListeners(self, event):
            raise Exception(f"Raised event {event.eventType}: {event.data}")

        module.notifyListeners = new_notifyListeners.__get__(
            module, sfp_myspace)

        event_type = 'ROOT'
        event_data = 'example data'
        event_module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data,
                              event_module, source_event)

        event_type = 'SOCIAL_MEDIA'
        event_data = 'Not MySpace: example_username'
        event_module = 'example module'
        source_event = evt

        evt = SpiderFootEvent(event_type, event_data,
                              event_module, source_event)
        result = module.handleEvent(evt)

        self.assertIsNone(result)

    def _run(self, answer, email="pat+news@example.com"):
        module = sfp_myspace()
        module.setup(SpiderFoot(self.default_options), {'_useragent': 'x'})
        module.__name__ = 'sfp_myspace'
        module.setTarget(SpiderFootTarget(email, 'EMAILADDR'))
        calls, found, warnings, errors = [], [], [], []
        module.fetch_url = lambda url, **kw: calls.append((url, kw)) or answer
        module.notifyListeners = found.append
        module.warning = warnings.append
        module.error = errors.append
        root = SpiderFootEvent('ROOT', email, '', None)
        module.handleEvent(SpiderFootEvent('EMAILADDR', email, 'x', root))
        return calls, found, warnings, errors

    def test_waits_longer_than_the_global_timeout_and_encodes_the_address(self):
        calls, _, _, _ = self._run({'code': '200', 'content': ''})
        url, kwargs = calls[0]
        self.assertEqual(url, 'https://myspace.com/search/people?q=pat%2Bnews@example.com')
        self.assertEqual(kwargs['timeout'], 20)

    def test_a_timeout_or_unavailable_service_is_a_warning_not_an_error(self):
        for answer, reason in [({'code': None, 'status': 'Timeout', 'content': None}, 'Timeout'),
                               ({'code': '503', 'content': 'no healthy upstream'}, 'HTTP 503'),
                               (None, 'no response')]:
            _, found, warnings, errors = self._run(answer)
            self.assertEqual((found, errors), ([], []))
            self.assertIn(reason, warnings[0])

    def test_a_profile_named_with_the_address_is_reported(self):
        page = '<a href="/pat_x">(pat+news@example.com)</a></h6>'
        _, found, _, _ = self._run({'code': '200', 'content': page})
        self.assertEqual([e.data for e in found], ['MySpace: <SFURL>https://myspace.com/pat_x</SFURL>'])

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        # Register event emitters if they exist
        if hasattr(self, 'module'):
            self.register_event_emitter(self.module)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()
        """Clean up after each test."""
        super().tearDown()
