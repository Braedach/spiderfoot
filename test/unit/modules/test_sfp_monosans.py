from __future__ import annotations

"""Tests for sfp_monosans module."""

import json
from unittest.mock import MagicMock

import pytest

from modules.sfp_monosans import sfp_monosans
from spiderfoot.scan import module_outcomes
from spiderfoot.sflib import SpiderFoot
from spiderfoot import SpiderFootEvent

LIST = json.dumps([
    {"protocol": "socks5", "host": "203.0.113.9", "port": 1080, "exit_ip": "198.51.100.7"},
    {"protocol": "http", "host": "not an address", "port": 80},
])


def module(answer, cached=None, **opts):
    m = sfp_monosans()
    options = {"_fetchtimeout": 5, "_useragent": "test", **opts}
    m.setup(SpiderFoot(options), options)
    m.fetch_url = MagicMock(return_value=answer)
    m.cache_get, m.cache_put = MagicMock(return_value=cached), MagicMock()
    m.notifyListeners = MagicMock()
    return m


def event(data, kind="IP_ADDRESS"):
    return SpiderFootEvent(kind, data, "test", SpiderFootEvent("ROOT", "example.com", "", None))


def reported(m):
    return [call.args[0].eventType for call in m.notifyListeners.call_args_list]


@pytest.mark.parametrize("kind, data, found", [
    ("IP_ADDRESS", "203.0.113.9", "IPADDR"),
    ("IP_ADDRESS", "198.51.100.7", "IPADDR"),           # where the proxy's traffic leaves from
    ("AFFILIATE_IPADDR", "203.0.113.9", "AFFILIATE_IPADDR"),
    ("NETBLOCK_OWNER", "203.0.113.0/24", "NETBLOCK"),
    ("NETBLOCK_MEMBER", "198.51.100.0/24", "SUBNET"),
])
def test_a_listed_address_is_reported(kind, data, found):
    m = module({"code": "200", "content": LIST})
    m.handleEvent(event(data, kind))
    assert reported(m) == [f"MALICIOUS_{found}", f"BLACKLISTED_{found}"]
    assert "monosans" in m.notifyListeners.call_args.args[0].data


def test_the_list_is_asked_once_and_only_its_addresses_are_kept():
    m = module({"code": "200", "content": LIST})
    m.fetch_url.assert_not_called()
    m.handleEvent(event("192.0.2.1"))
    m.handleEvent(event("192.0.2.2"))
    assert m.fetch_url.call_count == 1 and not reported(m)
    assert m.cache_put.call_args.args == ("monosans_proxies", "198.51.100.7\n203.0.113.9")


def test_a_cached_list_is_not_downloaded_again():
    m = module(None, cached="203.0.113.9")
    m.handleEvent(event("203.0.113.9"))
    assert reported(m) and not m.fetch_url.called


def test_a_check_that_is_switched_off_asks_nothing():
    m = module({"code": "200", "content": LIST}, checknetblocks=False)
    m.handleEvent(event("203.0.113.0/24", "NETBLOCK_OWNER"))
    assert not reported(m) and not m.fetch_url.called


@pytest.mark.parametrize("answer", [
    None,
    {"code": "404", "content": "404: Not Found"},
    {"code": "200", "content": "<html>Contact us</html>"},
    {"code": "200", "content": "[]"},
])
def test_a_list_that_cannot_be_read_is_named_and_not_kept(answer):
    m = module(answer)
    m.handleEvent(event("203.0.113.9"))
    assert m.errorState and not reported(m)
    found = module_outcomes.outcome("sfp_monosans", m)
    assert found["state"] == "stopped" and "no address was compared" in found["detail"]
    m.cache_put.assert_not_called()


def test_every_option_is_described():
    assert set(sfp_monosans.opts) == set(sfp_monosans.optdescs)
