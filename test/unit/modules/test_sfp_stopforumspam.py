from __future__ import annotations

"""Tests for sfp_stopforumspam module."""

import time
from email.utils import formatdate
from unittest.mock import MagicMock

import pytest

from modules.sfp_stopforumspam import sfp_stopforumspam
from spiderfoot.scan import module_outcomes
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent

LIST = "#\n# stopforumspam_7d\n#\n203.0.113.9\n198.51.100.7\n" + "".join(
    f"10.{n // 250}.{n % 250}.1\n" for n in range(1000))


def module(answer, cached=None, **opts):
    m = sfp_stopforumspam()
    options = {"_fetchtimeout": 5, "_useragent": "test", **opts}
    m.setup(SpiderFoot(options), options)
    m.fetch_url = MagicMock(return_value=answer)
    m.sf.cacheGet, m.sf.cachePut = MagicMock(return_value=cached), MagicMock()
    m.notifyListeners = MagicMock()
    return m


def event(data, kind="IP_ADDRESS"):
    return SpiderFootEvent(kind, data, "test", SpiderFootEvent("ROOT", "example.com", "", None))


def reported(m):
    return [call.args[0].eventType for call in m.notifyListeners.call_args_list]


@pytest.mark.parametrize("kind, data, found", [
    ("IP_ADDRESS", "203.0.113.9", "IPADDR"),
    ("AFFILIATE_IPADDR", "203.0.113.9", "AFFILIATE_IPADDR"),
    ("NETBLOCK_OWNER", "203.0.113.0/24", "NETBLOCK"),
    ("NETBLOCK_MEMBER", "198.51.100.0/24", "SUBNET"),
])
def test_a_listed_address_is_reported(kind, data, found):
    m = module({"code": "200", "content": LIST})
    m.handleEvent(event(data, kind))
    assert reported(m) == [f"MALICIOUS_{found}", f"BLACKLISTED_{found}"]


def test_the_list_is_downloaded_once():
    m = module({"code": "200", "content": LIST})
    m.fetch_url.assert_not_called()
    m.handleEvent(event("192.0.2.1"))
    m.handleEvent(event("192.0.2.2"))
    assert m.fetch_url.call_count == 1 and not reported(m)
    assert m.sf.cachePut.call_args.args[0] == "stopforumspam_7d"


def test_a_list_that_has_stopped_changing_is_used_and_named():
    m = module({"code": "200", "content": LIST, "headers": {"Last-Modified": formatdate(0, usegmt=True)}})
    m.handleEvent(event("203.0.113.9"))
    assert reported(m) and "has not changed" in m.not_checked


def test_a_failed_download_uses_the_last_copy():
    m = module(None, cached=f"{int(time.time()) - 3 * 86400}\n203.0.113.9")
    m.handleEvent(event("203.0.113.9"))
    assert reported(m) and "3 days ago" in m.not_checked


@pytest.mark.parametrize("answer", [
    None,
    {"code": "404", "content": "404: Not Found"},
    {"code": "200", "content": "<html>Contact us</html>"},
])
def test_a_list_that_cannot_be_read_is_named_and_not_kept(answer):
    m = module(answer)
    m.handleEvent(event("203.0.113.9"))
    assert m.errorState and not reported(m)
    found = module_outcomes.outcome("sfp_stopforumspam", m)
    assert found["state"] == "stopped" and "nothing was compared" in found["detail"]
    m.sf.cachePut.assert_not_called()


def test_every_option_is_described_and_the_refresh_is_daily():
    assert set(sfp_stopforumspam.opts) == set(sfp_stopforumspam.optdescs) and sfp_stopforumspam.opts["cacheperiod"] == 24
