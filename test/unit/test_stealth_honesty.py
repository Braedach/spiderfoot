"""The stealth level chosen on the New Scan page: its name reaches the engine, and a failure is never silent."""
from __future__ import annotations

import logging
from unittest import mock

import pytest

from spiderfoot.recon.stealth_integration import create_stealth_context, engine_level
from spiderfoot.sflib.core import SpiderFoot


@pytest.mark.parametrize("page,engine", [("maximum", "paranoid"), ("MAXIMUM", "paranoid"), ("high", "high"),
                                          ("medium", "medium"), ("low", "low"), ("none", "none"), ("paranoid", "paranoid")])
def test_engine_level(page, engine):
    assert engine_level(page) == engine


def test_engine_level_blank():
    assert engine_level(None) is None and engine_level("") == ""


def test_every_page_level_builds_a_stealth_context_once_mapped():
    for lvl in ("low", "medium", "high", "maximum"):
        ctx = create_stealth_context(sf_options={"_stealth_level": engine_level(lvl)})
        assert ctx is not None


def test_unmapped_maximum_fails_in_the_engine():
    # the reason the mapping matters: the engine does not know "maximum"
    with pytest.raises(ValueError):
        create_stealth_context(sf_options={"_stealth_level": "maximum"})


def test_a_failed_stealth_setup_is_logged_once_not_swallowed(caplog):
    sf = SpiderFoot.__new__(SpiderFoot)
    sf.opts = {"_stealth_level": "maximum"}          # unmapped on purpose: the setup fails
    with caplog.at_level(logging.ERROR, logger="spiderfoot.sflib.core"):
        assert sf._get_or_create_stealth_context() is None
        assert sf._get_or_create_stealth_context() is None
    msgs = [r.getMessage() for r in caplog.records if "WITHOUT stealth" in r.getMessage()]
    assert len(msgs) == 1 and "maximum" in msgs[0]


def test_none_level_logs_nothing(caplog):
    sf = SpiderFoot.__new__(SpiderFoot)
    sf.opts = {"_stealth_level": "none"}
    with caplog.at_level(logging.ERROR, logger="spiderfoot.sflib.core"):
        assert sf._get_or_create_stealth_context() is None
    assert not caplog.records


def test_fallback_dispatch_maps_maximum():
    from spiderfoot.api.routers import scan as scan_router
    seen = {}
    with mock.patch("spiderfoot.celery_app.is_celery_available", return_value=False), \
         mock.patch.object(scan_router, "_spawn_isolated_scan", side_effect=lambda *a, **k: seen.update(config=a[5])):
        how = scan_router.dispatch_scan("sid", "n", "example.com", "INTERNET_NAME", [], {}, "maximum")
    assert how == "process"
    assert seen["config"]["_stealth_level"] == "paranoid"
