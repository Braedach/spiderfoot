"""sfp_intelx: a result page with no records, or "records": null, must not crash or claim data was found."""
from __future__ import annotations

from modules.sfp_intelx import sfp_intelx
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase


class TestIntelxRecords(TestModuleBase):

    def _run(self, pages, event_type="PHONE_NUMBER", data="+61400000000"):
        m = sfp_intelx()
        m.__name__ = "sfp_intelx"
        m.setup(SpiderFoot(self.default_options), {"api_key": "k", "base_url": "free.intelx.io"})
        self.events, self.infos, self.errors = [], [], []
        m.notifyListeners = self.events.append
        m.info = self.infos.append
        m.error = self.errors.append
        m.checkForStop = lambda: False
        m.query = lambda qry, qtype: pages
        m.handleEvent(SpiderFootEvent(event_type, data, "sfp_x", None))
        return m

    def test_null_records_do_not_crash_and_are_not_reported_as_found(self):
        self._run([{"status": 1, "records": None}])
        self.assertEqual(self.errors, [])
        self.assertEqual(self.events, [])
        self.assertFalse([i for i in self.infos if "Found" in i])

    def test_an_empty_search_is_not_reported_as_found(self):
        self._run([{"status": 1, "records": []}, {"status": 1}])
        self.assertEqual(self.events, [])
        self.assertFalse([i for i in self.infos if "Found" in i])

    def test_real_records_are_still_reported_with_their_count(self):
        recs = [{"bucket": "pastes", "added": "2026-11-01T00:00:00.000Z", "keyvalues": [{"value": "https://paste.example/x"}]}]
        self._run([{"status": 1, "records": recs}])
        self.assertEqual([e.eventType for e in self.events], ["LEAKSITE_URL"])
        self.assertIn("Found 1 IntelligenceX record(s)", self.infos[0])

    def test_junk_pages_are_ignored(self):
        self._run([None, "text", {"status": 1, "records": None}])
        self.assertEqual(self.errors, [])
