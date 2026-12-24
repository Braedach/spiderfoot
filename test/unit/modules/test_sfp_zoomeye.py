from __future__ import annotations

"""Tests for sfp_zoomeye module."""

# filepath: spiderfoot/test/unit/modules/test_sfp_zoomeye.py
from unittest.mock import patch, MagicMock
from spiderfoot.sflib import SpiderFoot
from spiderfoot.events.event import SpiderFootEvent
from spiderfoot import SpiderFootTarget
from modules.sfp_zoomeye import sfp_zoomeye
import unittest
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion
import base64
import json


class TestModuleZoomeye(TestModuleBase):
    """Test Zoomeye module."""

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        self.sf = MagicMock()
        
        # Import and fix the module if needed
        import modules.sfp_zoomeye as zoomeye_module
        if not hasattr(zoomeye_module, 'sfp_zoomeye'):
            # Find the actual class in the module
            for attr_name in dir(zoomeye_module):
                attr = getattr(zoomeye_module, attr_name)
                if (isinstance(attr, type) and 
                    hasattr(attr, '__bases__') and
                    any('SpiderFootPlugin' in str(base) for base in attr.__bases__)):
                    setattr(zoomeye_module, 'sfp_zoomeye', attr)
                    if not hasattr(attr, '__name__'):
                        setattr(attr, '__name__', 'sfp_zoomeye')
                    break
        
        # Create a mock for any logging calls
        self.log_mock = MagicMock()
        # Apply patches in setup to affect all tests
        patcher1 = patch('logging.getLogger', return_value=self.log_mock)
        self.addCleanup(patcher1.stop)
        self.mock_logger = patcher1.start()

        # Create module wrapper class dynamically
        module_attributes = {
            'descr': "Description for sfp_zoomeye",
            # Add module-specific options
        }

        self.module_class = self.create_module_wrapper(
            sfp_zoomeye,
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
        module = sfp_zoomeye()
        module.setup(sf, dict())

    def test_producedEvents_should_return_list(self):
        """Test the producedEvents function returns a list."""
        module = self.module_class()
        self.assertIsInstance(module.producedEvents(), list)

    def _module(self, *replies):
        module = self.module_class()
        module.setup(self.sf, {'api_key': 'DUMMY', 'delay': 0, 'max_pages': 5, '_fetchtimeout': 5})
        module.sent = []
        pending = list(replies)

        def fetch(url, postData=None, headers=None, **kwargs):
            module.sent.append((url, json.loads(postData), headers))
            return pending.pop(0)

        module.fetch_url = fetch
        return module

    def test_query_sends_the_v2_search(self):
        module = self._module({'code': '200', 'content': json.dumps(
            {'code': 60000, 'message': 'success', 'total': 1, 'data': [{'domain': 'example.com'}]})})
        self.assertEqual(module.query('example.com', 'web'), [{'matches': [{'domain': 'example.com'}]}])
        url, body, headers = module.sent[0]
        self.assertEqual(url, 'https://api.zoomeye.ai/v2/search')
        self.assertEqual(base64.b64decode(body['qbase64']).decode(), 'domain="example.com"')
        self.assertEqual(headers['API-KEY'], 'DUMMY')

    def test_query_reads_every_page_and_stops_at_the_total(self):
        def page(n):
            return {'code': '200', 'content': json.dumps(
                {'code': 60000, 'total': 45, 'data': [{'ip': f'192.0.2.{n}'}]})}
        module = self._module(page(1), page(2), page(3))
        self.assertEqual(len(module.query('192.0.2.1', 'host')), 3)
        self.assertEqual([body['page'] for _, body, _ in module.sent], [1, 2, 3])

    def test_query_handles_rate_limit(self):
        module = self._module({'code': '429', 'content': 'Too Many Requests'})
        self.assertIsNone(module.query('example.com', 'web'))
        self.assertTrue(module.errorState)

    def test_query_handles_malformed_json(self):
        module = self._module({'code': '200', 'content': '<html>'})
        self.assertIsNone(module.query('example.com', 'web'))

    def test_query_handles_no_answer(self):
        module = self._module({'code': None, 'content': None})
        self.assertIsNone(module.query('example.com', 'web'))

    def test_handleEvent_partial_and_duplicate(self):
        sf = MagicMock()
        sf.urlFQDN.return_value = ''
        module = sfp_zoomeye()
        opts = dict(api_key='DUMMY_KEY', _fetchtimeout=15)
        module.setup(sf, opts)
        module.setTarget(SpiderFootTarget('example.com', 'INTERNET_NAME'))
        event = SpiderFootEvent('DOMAIN_NAME', 'example.com', 'test', None)
        # Simulate partial and duplicate data
        mock_response = [
            {'matches': [
                {'hostname': 'www.example.com'},
                {'hostname': 'www.example.com'},
                {'ip': '1.2.3.4'},
                {'domain': 'someone-else.com'}
            ]}
        ]
        events = []
        module.notifyListeners = lambda e: events.append(e)
        with unittest.mock.patch.object(module, 'query', return_value=mock_response):
            module.handleEvent(event)
        types = [e.eventType for e in events]
        # Only one INTERNET_NAME for 'www.example.com' should be emitted
        self.assertEqual(types.count('INTERNET_NAME'), 1)
        # For DOMAIN_NAME event, only INTERNET_NAME is emitted (not IP_ADDRESS or DOMAIN_NAME)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()
