"""An address that a setting leaves out (an affiliate, a co-hosted site) is still checked when it comes again as the target's own."""
from __future__ import annotations

import importlib
from unittest.mock import MagicMock

import pytest

from spiderfoot import SpiderFootEvent

# module -> the method that asks about an address
ASKS = {
    "abuseipdb": "queryBlacklist",
    "alienvault": "queryReputation",
    "intelx": "query",
    "maltiverse": "queryIPAddress",
    "pulsedive": "query",
    "spur": "queryIPAddress",
    "virustotal": "queryIp",
    "vxvault": "queryBlacklist",
    "zoneh": "fetch_url",
    "customfeed": "lookupItem",
}


def event(kind, data="192.0.2.5"):
    return SpiderFootEvent(kind, data, "sfp_dnsresolve", SpiderFootEvent("ROOT", "x", "", None))


@pytest.mark.parametrize("name", sorted(ASKS))
def test_an_affiliate_sighting_does_not_hide_the_own_address(name):
    cls = getattr(importlib.import_module(f"modules.sfp_{name}"), f"sfp_{name}")
    module = cls()
    module.__name__ = cls.__name__
    module.sf = MagicMock()
    module.opts = {**cls.opts, "checkaffiliates": False, "_fetchtimeout": 5, "_useragent": "SpiderFoot"}
    if "api_key" in module.opts:
        module.opts["api_key"] = "k"
    if name == "customfeed":
        module.opts["url"] = "https://feed.example.com/list"
    if name == "zoneh":
        module.opts["_useragent"] = "SpiderFoot"
        module.cache_get = lambda *a: None
    module.results = {}
    module.errorState = False
    module.checkForStop = lambda: False
    asked = []

    def ask(*args, **kwargs):
        asked.append(args)
        return {"content": None, "code": "404"} if name == "zoneh" else None
    assert hasattr(cls, ASKS[name]), ASKS[name]
    setattr(module, ASKS[name], ask)
    module.handleEvent(event("AFFILIATE_IPADDR"))
    assert not asked, "switched off: the affiliate is not looked up"
    module.handleEvent(event("IP_ADDRESS"))
    assert asked, "the own address is"
