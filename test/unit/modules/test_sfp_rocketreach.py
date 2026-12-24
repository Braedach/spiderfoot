from __future__ import annotations

"""Tests for sfp_rocketreach module."""

# filepath: spiderfoot/test/unit/modules/test_sfp_rocketreach.py
import json
from unittest.mock import patch, MagicMock
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent
from modules.sfp_rocketreach import sfp_rocketreach
import unittest
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion
from spiderfoot.target import SpiderFootTarget


class TestModuleRocketreach(TestModuleBase):
    """Test Rocketreach module."""

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        self.sf = SpiderFoot(self.default_options)
        # Patch getTarget to return a real SpiderFootTarget with valid type
        self.sf.getTarget = lambda value, type_: SpiderFootTarget(value, "INTERNET_NAME" if type_ == "DOMAIN_NAME" else type_)
        # Create a mock for any logging calls
        self.log_mock = MagicMock()
        # Apply patches in setup to affect all tests
        patcher1 = patch('logging.getLogger', return_value=self.log_mock)
        self.addCleanup(patcher1.stop)
        self.mock_logger = patcher1.start()

        # Create module wrapper class dynamically
        module_attributes = {
            'descr': "Description for sfp_rocketreach",
            # Add module-specific options

        }

        self.module_class = self.create_module_wrapper(
            sfp_rocketreach,
            module_attributes=module_attributes
        )
        # Register event emitters if they exist
        if hasattr(self, 'module'):
            self.register_event_emitter(self.module)
        # Register mocks for cleanup during tearDown
        self.register_mock(self.mock_logger)
        # Register patchers for cleanup during tearDown
        if 'patcher1' in locals():
            self.register_patcher(patcher1)

    def test_opts(self):
        """Test the module options."""
        module = self.module_class()
        self.assertTrue(set(module.optdescs.keys()).issubset(set(module.opts.keys())))

    def test_setup(self):
        """
        Test setup(self, sfc, userOpts=dict())
        """
        sf = SpiderFoot(self.default_options)
        module = sfp_rocketreach()
        module.setup(sf, dict())
        self.assertIsNotNone(module.opts)
        self.assertTrue(hasattr(module, 'opts'))
        self.assertIsInstance(module.opts, dict)

    def test_watchedEvents_should_return_list(self):
        """Test the watchedEvents function returns a list."""
        module = self.module_class()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        """Test the producedEvents function returns a list."""
        module = self.module_class()
        self.assertIsInstance(module.producedEvents(), list)

    def _module(self, **opts):
        module = sfp_rocketreach()
        module.setup(self.sf, dict({'api_key': 'DUMMY', '_fetchtimeout': 1, 'delay': 0}, **opts))
        module.setTarget(self.sf.getTarget('example.com', 'DOMAIN_NAME'))
        return module

    @staticmethod
    def _serve(module, answers):
        """Each request gets the next answer; returns the (url, postData) of each request sent."""
        sent, queue = [], list(answers)

        def fake(url, *a, **kw):
            sent.append((url, kw.get('postData'), kw.get('headers') or {}))
            return queue.pop(0) if queue else {'code': '404', 'content': None, 'headers': {}}
        module.sf.fetchUrl = fake
        return sent

    @staticmethod
    def _ok(data, code='200', headers=None):
        return {'code': code, 'content': json.dumps(data), 'headers': headers or {}}

    def test_domain_search_posts_to_the_v2_search_and_emits_people(self):
        module = self._module()
        sent = self._serve(module, [self._ok({
            'profiles': [{'id': 1, 'name': 'John Doe', 'linkedin_url': 'https://linkedin.com/in/jd',
                          'links': {'twitter': 'https://twitter.com/jd'}, 'current_employer': 'Example'}],
            'pagination': {'start': 1, 'next': 11, 'total': 1}}, code='201')])
        events = []
        module.notifyListeners = events.append
        module.handleEvent(SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None))
        url, body, headers = sent[0]
        self.assertEqual(url, 'https://api.rocketreach.co/api/v2/person/search')
        self.assertEqual(json.loads(body)['query'], {'current_employer': ['example.com']})
        self.assertEqual(headers.get('Api-Key'), 'DUMMY')
        got = {(e.eventType, e.data) for e in events}
        self.assertIn(('PERSON_NAME', 'John Doe'), got)
        self.assertIn(('SOCIAL_MEDIA', 'linkedin: https://linkedin.com/in/jd'), got)
        self.assertIn(('SOCIAL_MEDIA', 'twitter: https://twitter.com/jd'), got)
        self.assertIn('RAW_RIR_DATA', {e.eventType for e in events})

    def test_email_lookup_emits_contacts_and_deduplicates(self):
        module = self._module()
        person = {'id': 2, 'status': 'complete', 'name': 'Jane Roe', 'current_work_email': 'Jane@example.com',
                  'emails': [{'email': 'jane@example.com'}, {'email': 'jr@gmail.com'}],
                  'phones': [{'number': '+61 8 5550 0000'}]}
        sent = self._serve(module, [self._ok(person)])
        events = []
        module.notifyListeners = events.append
        module.handleEvent(SpiderFootEvent('EMAILADDR', 'jane@example.com', 'test', None))
        self.assertIn('person/lookup?email=jane%40example.com', sent[0][0])
        got = [(e.eventType, e.data) for e in events]
        self.assertEqual(got.count(('EMAILADDR', 'jane@example.com')), 1)
        self.assertIn(('EMAILADDR', 'jr@gmail.com'), got)
        self.assertIn(('PHONE_NUMBER', '+61 8 5550 0000'), got)
        events.clear()
        module.handleEvent(SpiderFootEvent('EMAILADDR', 'jane@example.com', 'test', None))
        self.assertEqual(events, [])

    def test_lookup_limit(self):
        module = self._module(max_lookups=1)
        sent = self._serve(module, [self._ok({'id': 1, 'status': 'complete'})])
        module.notifyListeners = lambda e: None
        module.handleEvent(SpiderFootEvent('EMAILADDR', 'a@example.com', 'test', None))
        module.handleEvent(SpiderFootEvent('EMAILADDR', 'b@example.com', 'test', None))
        self.assertEqual(len(sent), 1)

    def test_refused_key_stops_the_module(self):
        module = self._module()
        self._serve(module, [{'code': '401', 'content': '{}', 'headers': {}}])
        module.handleEvent(SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None))
        self.assertTrue(module.errorState)

    @patch('time.sleep')
    def test_used_up_quota_stops_all_further_requests(self, _sleep):
        module = self._module()
        sent = self._serve(module, [{'code': '429', 'content': '{}', 'headers': {}}] * 2)
        module.notifyListeners = lambda e: self.fail('Should not emit event')
        module.handleEvent(SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None))
        module.handleEvent(SpiderFootEvent('EMAILADDR', 'a@example.com', 'test', None))
        self.assertTrue(module.errorState)
        self.assertEqual(len(sent), 2)          # nothing after the second refusal

    @patch('time.sleep')
    def test_short_rate_limit_is_waited_out(self, _sleep):
        module = self._module()
        module.RATE_LIMIT_WAITS = (0.01,)
        module._pause = lambda seconds: True
        sent = self._serve(module, [{'code': '429', 'content': '{}', 'headers': {'Retry-After': '3'}},
                                    self._ok({'profiles': [{'name': 'John Doe'}], 'pagination': {}}, code='201')])
        events = []
        module.notifyListeners = events.append
        module.handleEvent(SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None))
        self.assertFalse(module.errorState)
        self.assertEqual(len(sent), 2)
        self.assertIn('PERSON_NAME', {e.eventType for e in events})

    def test_handleEvent_no_api_key_sets_errorState(self):
        module = sfp_rocketreach()
        module.setup(self.sf, {'api_key': '', '_fetchtimeout': 1})
        module.setTarget(self.sf.getTarget('example.com', 'DOMAIN_NAME'))
        event = SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None)
        module.handleEvent(event)
        self.assertTrue(module.errorState)

    def test_nothing_found_emits_nothing(self):
        module = self._module()
        self._serve(module, [self._ok({'profiles': []}, code='201')])
        module.notifyListeners = lambda evt: self.fail('Should not emit event')
        module.handleEvent(SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None))
        self.assertFalse(module.errorState)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()
