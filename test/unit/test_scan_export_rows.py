"""The results download (events/export, search/export): each column holds what its heading says."""
from __future__ import annotations

from spiderfoot.api.routers.scan import _EXPORT_HEADINGS, _export_rows

# (generated, data, module, hash, type, source_event_hash, confidence, visibility, risk)
ROOT = (1796517890.0, "example.com", "", "ROOT", "ROOT", "ROOT", 100, 100, 0)
DOMAIN = (1796517891.0, "example.com", "SpiderFoot UI", "h-domain", "INTERNET_NAME", "ROOT", 100, 100, 0)
IP = (1796517895.0, "<SFURL>203.0.113.7</SFURL>", "sfp_dnsresolve", "h-ip", "IP_ADDRESS", "h-domain", 100, 100, 0)
ALL = [ROOT, DOMAIN, IP]


class FakeService:
    def __init__(self, events):
        self.events = events
        self.calls = []

    def get_events(self, scan_id, event_type="ALL", filter_fp=False):
        self.calls.append((scan_id, event_type))
        return self.events if event_type == "ALL" else [e for e in self.events if e[4] == event_type]


def test_headings():
    assert _EXPORT_HEADINGS == ["Updated", "Type", "Module", "Source", "F/P", "Data"]


def test_columns_hold_module_and_source_data():
    rows = _export_rows(FakeService(ALL), "S1", ALL, all_events=ALL)
    assert len(rows) == 2  # ROOT is left out
    ip = rows[1]
    assert ip[1] == "IP_ADDRESS"
    assert ip[2] == "sfp_dnsresolve"  # Module: the module, not the event hash
    assert ip[3] == "example.com"  # Source: the data of the result it came from
    assert ip[4] == ""
    assert ip[5] == "203.0.113.7"  # SFURL tags stripped
    assert rows[0][3] == "example.com"  # a first result's source is the target (ROOT)


def test_filtered_export_looks_sources_up_in_the_whole_scan():
    svc = FakeService(ALL)
    rows = _export_rows(svc, "S1", [IP])
    assert svc.calls == [("S1", "ALL")]
    assert rows[0][3] == "example.com"


def test_unknown_source_falls_back_to_its_hash():
    orphan = (1.0, "x", "sfp_x", "h-o", "RAW_DATA", "h-missing", 100, 100, 0)
    rows = _export_rows(FakeService([]), "S1", [orphan], all_events=[])
    assert rows[0][3] == "h-missing"
