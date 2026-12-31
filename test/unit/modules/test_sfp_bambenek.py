from __future__ import annotations

"""Tests for sfp_bambenek module."""

from unittest.mock import MagicMock

import pytest

from modules.sfp_bambenek import sfp_bambenek
from spiderfoot.scan import module_outcomes
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent

FEED = ("## Domain feed of known DGA domains\n"
        "bad.example.com,Domain used by Cryptolocker,2026-12-30,http://osint.bambenekconsulting.com/manual/cl.txt\n")


def module(answer, cached=None, **opts):
    m = sfp_bambenek()
    options = {"_fetchtimeout": 5, "_useragent": "test", **opts}
    m.setup(SpiderFoot(options), options)
    m.fetch_url = MagicMock(return_value=answer)
    m.cache_get, m.cache_put = MagicMock(return_value=cached), MagicMock()
    m.notifyListeners = MagicMock()
    return m


def event(name, kind="INTERNET_NAME"):
    return SpiderFootEvent(kind, name, "test", SpiderFootEvent("ROOT", "example.com", "", None))


def reported(m):
    return [call.args[0].eventType for call in m.notifyListeners.call_args_list]


@pytest.mark.parametrize("kind, found", [
    ("INTERNET_NAME", "INTERNET_NAME"),
    ("AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME"),
    ("CO_HOSTED_SITE", "COHOST"),
])
def test_a_listed_name_is_reported(kind, found):
    m = module({"code": "200", "content": FEED})
    m.handleEvent(event("Bad.Example.com", kind))
    assert reported(m) == [f"BLACKLISTED_{found}", f"MALICIOUS_{found}"]
    assert "Bad.Example.com" in m.notifyListeners.call_args.args[0].data


def test_the_feed_is_asked_once_and_only_its_domains_are_kept():
    m = module({"code": "200", "content": FEED})
    m.fetch_url.assert_not_called()
    m.handleEvent(event("good.example.com"))
    m.handleEvent(event("other.example.com"))
    assert m.fetch_url.call_count == 1 and not reported(m)
    assert m.cache_put.call_args.args == ("bambenek_dga", "bad.example.com")


def test_a_cached_feed_is_not_downloaded_again():
    m = module(None, cached="bad.example.com")
    m.handleEvent(event("bad.example.com"))
    assert reported(m) and not m.fetch_url.called


@pytest.mark.parametrize("answer", [
    None,
    {"code": "403", "content": "* PERMISSION DENIED *"},
    {"code": "200", "content": "<html>\n<body>Please sign in.</body>\n</html>"},
])
def test_a_feed_that_cannot_be_read_is_named_and_not_kept(answer):
    m = module(answer)
    m.handleEvent(event("bad.example.com"))
    assert m.errorState and not reported(m)
    found = module_outcomes.outcome("sfp_bambenek", m)
    assert found["state"] == "stopped" and "no name was compared" in found["detail"]
    m.cache_put.assert_not_called()


def test_every_option_is_described():
    assert set(sfp_bambenek.opts) == set(sfp_bambenek.optdescs)
