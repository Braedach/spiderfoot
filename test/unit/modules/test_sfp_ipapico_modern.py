"""ipapi.co (modern): an optional API key, and what happens when the service says no."""
import json

import pytest

from spiderfoot import SpiderFoot, SpiderFootEvent, SpiderFootTarget
from modules.sfp_ipapico_modern import sfp_ipapico_modern

FOUND = {"city": "Perth", "country": "AU", "country_name": "Australia", "latitude": -31.95, "longitude": 115.86}


def _module(answer, **opts):
    module = sfp_ipapico_modern()
    module.setup(SpiderFoot({"_useragent": "SpiderFoot"}), {"delay": 0, "cacheperiod": 0, **opts})
    module.__name__ = "sfp_ipapico_modern"
    module.setTarget(SpiderFootTarget("192.0.2.1", "IP_ADDRESS"))
    module.asked, module.found = [], []

    def fetch(url, **kw):
        module.asked.append(url)
        code, body = answer
        return {"code": code, "content": json.dumps(body) if isinstance(body, dict) else body}

    module.fetch_url = fetch
    module.notifyListeners = module.found.append
    return module


def _look_up(module, ip="192.0.2.1"):
    root = SpiderFootEvent("ROOT", ip, "", "")
    module.handleEvent(SpiderFootEvent("IP_ADDRESS", ip, "test", root))
    return [e.eventType for e in module.found]


def test_without_a_key_the_address_is_plain():
    module = _module(("200", FOUND))
    assert "GEOINFO" in _look_up(module)
    assert module.asked == ["https://ipapi.co/192.0.2.1/json/"]


def test_a_saved_key_goes_with_the_lookup():
    module = _module(("200", FOUND), api_key=" abc/123 ")
    _look_up(module)
    assert module.asked == ["https://ipapi.co/192.0.2.1/json/?key=abc%2F123"]


@pytest.mark.parametrize("key, said", [("abc", "refused the API key"), ("", "refused the request")])
def test_a_refusal_stops_the_module_and_names_the_gap(key, said):
    module = _module(("403", "<html>Just a moment...</html>"), api_key=key)
    assert _look_up(module) == []
    assert module.errorState and said in module.not_checked


def test_a_rate_limit_is_not_read_as_an_answer():
    module = _module(("429", {"error": True, "reason": "RateLimited"}))
    assert _look_up(module) == []
    assert not module.errorState


def test_the_key_test_needs_a_key():
    assert _module(("200", FOUND)).testApiKey().status == "no_key"


@pytest.mark.parametrize("code, body, status", [
    ("200", FOUND, "ok"),
    ("403", {"error": True, "reason": "Invalid Key"}, "refused"),
    ("429", {"error": True, "reason": "RateLimited"}, "limited"),
])
def test_the_key_test_reads_the_answer(code, body, status):
    assert _module((code, body), api_key="abc").testApiKey().status == status
