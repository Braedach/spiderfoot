from __future__ import annotations

"""Tests for sfp_abusech module."""

import unittest
from test.unit.utils.test_module_base import TestModuleBase
from unittest.mock import patch

from spiderfoot import SpiderFootEvent, SpiderFootTarget
from modules.sfp_abusech import sfp_abusech
from spiderfoot.sflib import SpiderFoot


class BaseTestModuleIntegration(TestModuleBase):
    default_options = {"_useragent": "SpiderFootTestAgent"}

    def setUp(self):
        self.sf = SpiderFoot(self.default_options)
        self.module = self.module_class()
        self.module.setup(self.sf, self.default_options)
        self.module.__name__ = self.module.__class__.__name__

    def create_event(self, target_value, target_type, event_type, event_data=None, module_name=None):
        if not event_data:
            event_data = 'dummy_data'
        target = SpiderFootTarget(target_value, target_type)
        if module_name is None:
            module_name = self.module.__name__
        evt = SpiderFootEvent(event_type, event_data, module_name, None)
        return target, evt


class TestModuleIntegrationAbusech(BaseTestModuleIntegration):
    module_class = sfp_abusech

    def handle(self, hosts, address):
        target, evt = self.create_event(address, 'IP_ADDRESS', 'IP_ADDRESS', address)
        self.module.setTarget(target)
        events = []
        with patch.object(self.module, 'retrieveUrlHausBlacklist', return_value=hosts), \
                patch.object(self.module, 'notifyListeners', side_effect=events.append):
            self.module.handleEvent(evt)
        return events

    def test_handleEvent_malicious_ip(self):
        events = self.handle({'1.2.3.4'}, '1.2.3.4')
        self.assertEqual([e.eventType for e in events], ['MALICIOUS_IPADDR'])
        self.assertIn("1.2.3.4", events[0].data)

    def test_handleEvent_benign_ip(self):
        self.assertEqual(self.handle({'1.2.3.4'}, '192.168.1.1'), [])

    def test_handleEvent_no_list(self):
        self.assertEqual(self.handle(None, '1.2.3.4'), [])

    def test_handleEvent_invalid_target(self):
        """Test handleEvent() with an invalid target type."""
        target_value = 'example.com'
        target_type = 'INTERNET_NAME'  # Invalid target type for this module
        event_type = 'INTERNET_NAME'
        target, evt = self.create_event(target_value, target_type, event_type, 'example.com')

        self.module.setTarget(target)
        events = []
        import unittest.mock as mock_mod
        with mock_mod.patch.object(self.module, 'notifyListeners', side_effect=events.append):
            self.module.handleEvent(evt)

        # Check that no events were produced
        self.assertEqual(len(events), 0)
