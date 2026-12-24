"""Tests for the storage module: results go through the scan's own database handle."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from modules.sfp__stor_db import sfp__stor_db
from spiderfoot import SpiderFootEvent


@pytest.fixture
def module():
    m = sfp__stor_db()
    m.setup(SimpleNamespace(dbh=MagicMock()), {"maxstorage": 10})
    m.getScanId = MagicMock(return_value="scan1")
    m.error = MagicMock()
    with patch("modules.sfp__stor_db.time.sleep"):
        yield m


def event(data="192.0.2.1"):
    return SpiderFootEvent("IP_ADDRESS", data, "sfp_test", SpiderFootEvent("ROOT", "example.com", "", None))


def test_takes_every_event_and_makes_none():
    assert sfp__stor_db().watchedEvents() == ["*"]
    assert not sfp__stor_db().producedEvents()


def test_every_setting_is_described():
    assert {k for k in sfp__stor_db.opts if not k.startswith("_")} == set(sfp__stor_db.optdescs)


def test_stores_an_event(module):
    e = event()
    module.handleEvent(e)
    module.sf.dbh.scanEventStore.assert_called_once_with("scan1", e)


def test_a_large_event_is_cut_to_the_limit(module):
    e = event("x" * 11)
    module.handleEvent(e)
    module.sf.dbh.scanEventStore.assert_called_once_with("scan1", e, 10)


def test_storage_can_be_switched_off(module):
    module.opts["_store"] = False
    module.handleEvent(event())
    assert not module.sf.dbh.scanEventStore.called


def test_without_a_database_handle():
    m = sfp__stor_db()
    m.error = MagicMock()
    m.setup(SimpleNamespace(dbh=None), {})
    assert m.errorState and m.error.called


def test_a_failure_is_tried_again(module):
    module.sf.dbh.scanEventStore.side_effect = [OSError("gone"), None]
    module.handleEvent(event())
    assert module.sf.dbh.scanEventStore.call_count == 2 and not module.error.called


def test_a_lost_result_is_counted_and_does_not_stop_the_next(module):
    module.sf.dbh.scanEventStore.side_effect = OSError("gone")
    module.handleEvent(event())
    module.handleEvent(event("192.0.2.2"))
    assert "2 so far" in module.error.call_args.args[0]
    assert not module.errorState
    module.sf.dbh.scanEventStore.side_effect = None
    module.handleEvent(event("192.0.2.3"))
    assert module.lost == 2


def test_an_invalid_event_is_not_tried_again(module):
    module.sf.dbh.scanEventStore.side_effect = ValueError("empty")
    module.handleEvent(event())
    assert module.sf.dbh.scanEventStore.call_count == 1
