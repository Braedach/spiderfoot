"""The results download (events/export, search/export): each column holds what its heading says."""
from __future__ import annotations

import time

from spiderfoot.api.routers.scan import _EXPORT_HEADINGS, _export_rows

# (generated, data, module, hash, type, source_event_hash, confidence, visibility, risk, false_positive); generated in ms
ROOT = (1796517890000, "example.com", "", "ROOT", "ROOT", "ROOT", 100, 100, 0, 0)
DOMAIN = (1796517891000, "example.com", "SpiderFoot UI", "h-domain", "INTERNET_NAME", "ROOT", 100, 100, 0, 0)
IP = (1796517895000, "<SFURL>203.0.113.7</SFURL>", "sfp_dnsresolve", "h-ip", "IP_ADDRESS", "h-domain", 100, 100, 0, 1)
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
    assert ip[4] == 1  # marked as a false positive
    assert rows[0][4] == 0
    assert ip[5] == "203.0.113.7"  # SFURL tags stripped
    assert rows[0][3] == "example.com"  # a first result's source is the target (ROOT)


def test_filtered_export_looks_sources_up_in_the_whole_scan():
    svc = FakeService(ALL)
    rows = _export_rows(svc, "S1", [IP])
    assert svc.calls == [("S1", "ALL")]
    assert rows[0][3] == "example.com"


def test_unknown_source_falls_back_to_its_hash():
    orphan = (1.0, "x", "sfp_x", "h-o", "RAW_DATA", "h-missing", 100, 100, 0, 0)
    rows = _export_rows(FakeService([]), "S1", [orphan], all_events=[])
    assert rows[0][3] == "h-missing"


def test_the_date_is_the_day_the_result_was_found():
    rows = _export_rows(FakeService(ALL), "S1", ALL, all_events=ALL)
    assert rows[1][0] == time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(1796517895))
    in_seconds = (1796517895, *IP[1:])  # as older scans were stored
    assert _export_rows(FakeService(ALL), "S1", [in_seconds], all_events=ALL)[0][0] == rows[1][0]


def test_excel_says_when_a_text_does_not_fit_in_a_cell():
    from io import BytesIO

    import openpyxl

    from spiderfoot.api.utils import excel_row
    book = openpyxl.Workbook()
    book.active.append(excel_row(["short", "x" * 32767, "y" * 81317, 0, None, "a\x1b[0m"]))
    file = BytesIO()
    book.save(file)
    cells = [c.value for c in openpyxl.load_workbook(file).active[1]]
    assert cells[0] == "short" and cells[1] == "x" * 32767 and cells[3:] == [0, None, "a\ufffd[0m"]
    assert len(cells[2]) == 32767
    assert "has 81,317. The CSV and JSON exports hold all of it.]" in cells[2][-150:]
