"""Workspace targets are matched ignoring quote marks and case (no database needed).

Found with a test workspace on 6 Dec 2026: a name scan stores its target with the quote marks it was typed with
("Pat Example"), the same target added to the workspace has none, and adding the scan added the name a second time.
"""
from __future__ import annotations

import contextlib

import pytest

from spiderfoot.workspace import SpiderFootWorkspace


@pytest.fixture()
def ws():
    w = SpiderFootWorkspace.__new__(SpiderFootWorkspace)
    w.workspace_id, w.targets, w.scans, w.metadata = "ws_test", [], [], {}
    w.log = __import__("logging").getLogger("test")
    w.editing = contextlib.nullcontext              # the lock and the reload need a database
    rows = {"s-name": ("name scan", '"Pat Example"', 1, 2, 3, "FINISHED"),
            "s-mail": ("mail scan", "Pat@Example.com", 1, 2, 3, "FINISHED")}
    w._get_scan_row = rows.get
    return w


def test_key_ignores_quotes_space_and_case():
    k = SpiderFootWorkspace._target_key
    assert k('"Pat Example"') == k(" pat example ") == "pat example"
    assert k('"') == '"' and k(None) == ""


def test_add_target_twice_returns_the_same_id(ws):
    tid = ws.add_target("Pat Example", "HUMAN_NAME")
    assert ws.add_target('"Pat Example"', "HUMAN_NAME") == tid
    assert ws.add_target("example.com") != tid
    assert len(ws.targets) == 2


def test_quoted_name_scan_uses_the_existing_target(ws):
    tid = ws.add_target("Pat Example", "HUMAN_NAME")
    ws.add_target("pat@example.com", "EMAILADDR")
    assert ws.import_single_scan("s-name") and ws.import_single_scan("s-mail")
    assert len(ws.targets) == 2
    assert ws.scans[0]["target_id"] == tid


def test_scan_alone_adds_its_target_without_quotes(ws):
    ws.import_single_scan("s-name")
    assert [(t["value"], t["type"]) for t in ws.targets] == [("Pat Example", "HUMAN_NAME")]
