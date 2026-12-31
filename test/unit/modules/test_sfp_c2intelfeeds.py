from __future__ import annotations

"""Tests for sfp_c2intelfeeds module."""

from unittest.mock import MagicMock

import pytest

from modules.sfp_c2intelfeeds import sfp_c2intelfeeds
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent

FEEDS = {"ip": "#ip,ioc\n203.0.113.9,Possible Cobaltstrike C2 IP\n" + "".join(f"10.0.0.{n},x\n" for n in range(30)),
         "name": "#domain,ioc\nc2.example.net,Possible Cobalt Strike C2 Domain\n"}


def module(code="200", **opts):
    m = sfp_c2intelfeeds()
    options = {"_fetchtimeout": 5, "_useragent": "test", **opts}
    m.setup(SpiderFoot(options), options)
    m.fetch_url = MagicMock(side_effect=lambda url, **kw: {
        "code": code, "content": FEEDS["ip" if "IPC2s" in url else "name"]})
    m.sf.cacheGet, m.sf.cachePut = MagicMock(return_value=None), MagicMock()
    m.notifyListeners = MagicMock()
    return m


def event(data, kind="IP_ADDRESS"):
    return SpiderFootEvent(kind, data, "test", SpiderFootEvent("ROOT", "example.com", "", None))


def reported(m):
    return [call.args[0].eventType for call in m.notifyListeners.call_args_list]


@pytest.mark.parametrize("kind, data, found", [
    ("IP_ADDRESS", "203.0.113.9", "IPADDR"),
    ("NETBLOCK_OWNER", "203.0.113.0/24", "NETBLOCK"),
    ("INTERNET_NAME", "C2.example.net", "INTERNET_NAME"),
    ("CO_HOSTED_SITE", "c2.example.net", "COHOST"),
])
def test_a_listed_server_is_reported(kind, data, found):
    m = module()
    m.handleEvent(event(data, kind))
    assert reported(m) == [f"MALICIOUS_{found}", f"BLACKLISTED_{found}"]


def test_each_feed_is_asked_once():
    m = module()
    for data in ("192.0.2.1", "192.0.2.2"):
        m.handleEvent(event(data))
    assert m.fetch_url.call_count == 1 and not reported(m)


def test_an_unreadable_feed_is_not_kept_or_asked_again():
    m = module(code="404")
    for data in ("203.0.113.9", "192.0.2.2"):
        m.handleEvent(event(data))
    assert m.fetch_url.call_count == 1 and not reported(m)
    m.sf.cachePut.assert_not_called()


def test_every_option_is_described():
    assert set(sfp_c2intelfeeds.opts) == set(sfp_c2intelfeeds.optdescs)
