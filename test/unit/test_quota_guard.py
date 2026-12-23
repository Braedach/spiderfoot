"""Quota guard: a used-up API quota stops a module's requests for the rest of the scan (docs/design/quota-guard.md)."""
from __future__ import annotations

import json
import time
import unittest.mock as mock
from datetime import datetime, timezone

import pytest

from spiderfoot import SpiderFoot, SpiderFootEvent, SpiderFootTarget
from spiderfoot.plugins import quota_guard
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin

NOW = datetime(2026, 12, 20, 11, 22, tzinfo=timezone.utc)
CFG = {"_useragent": "SpiderFoot", "_fetchtimeout": 5, "__logging": False}


def _res(code, headers=None, content="{}"):
    return {"code": str(code), "content": content, "headers": headers or {}, "realurl": "", "status": ""}


class _Keyed(SpiderFootModernPlugin):
    meta = {"name": "Example", "dataSource": {"name": "Example API"}}
    opts = {"api_key": ""}


def _plugin(cls=_Keyed, key="KEY"):
    plugin = cls()
    plugin.__name__ = "sfp_example"
    plugin.setup(SpiderFoot(CFG), dict(CFG, api_key=key))
    return plugin


def _serve(plugin, answers):
    """Patch the network so each request gets the next answer; returns the list of URLs actually sent."""
    sent = []
    queue = list(answers)

    def fake(url, *a, **kw):
        sent.append(url)
        return queue.pop(0) if queue else _res(200)
    plugin.sf.fetchUrl = fake
    return sent


# ---------------------------------------------------------------- pure helpers

def test_has_api_key():
    assert quota_guard.has_api_key({"api_key": "x"})
    assert quota_guard.has_api_key({"xforce_api_key": "x"})
    assert quota_guard.has_api_key({"github_token": "x", "api_key": ""})
    assert not quota_guard.has_api_key({"api_key": "", "keywords": "x", "_internal_key": "x"})
    assert not quota_guard.has_api_key({"retrieve_keys": "x"})


def test_calendar_resets():
    assert quota_guard.calendar_reset("daily-utc", NOW) == datetime(2026, 12, 21, tzinfo=timezone.utc)
    assert quota_guard.calendar_reset("monthly-utc", NOW) == datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert quota_guard.calendar_reset("hourly-utc", NOW) == datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
    assert quota_guard.calendar_reset(None, NOW) is None


def test_reset_from_headers():
    assert quota_guard.reset_from_headers(_res(429, {"Retry-After": "3600"}), NOW) == datetime(2026, 12, 20, 12, 22, tzinfo=timezone.utc)
    assert quota_guard.reset_from_headers(_res(429, {"Retry-After": "Mon, 21 Dec 2026 00:00:00 GMT"}), NOW) == \
        datetime(2026, 12, 21, tzinfo=timezone.utc)
    epoch = int(datetime(2026, 12, 21, tzinfo=timezone.utc).timestamp())
    assert quota_guard.reset_from_headers(_res(429, {"X-RateLimit-Reset": str(epoch)}), NOW) == \
        datetime(2026, 12, 21, tzinfo=timezone.utc)
    assert quota_guard.reset_from_headers(_res(429), NOW) is None


def test_describe_reset():
    assert quota_guard.describe_reset(datetime(2026, 12, 21, tzinfo=timezone.utc), NOW) == \
        "at 2026-12-21 00:00 UTC (in 12h 38m)"
    assert "did not say" in quota_guard.describe_reset(None, NOW)


# ---------------------------------------------------------------- the guard in fetch_url

def test_429_stops_all_further_requests_and_logs_once():
    plugin = _plugin()
    sent = _serve(plugin, [_res(429)])
    with mock.patch.object(plugin, "error") as err:
        first = plugin.fetch_url("https://api.example.com/a")
        second = plugin.fetch_url("https://api.example.com/b")
        third = plugin.fetch_url("https://api.example.com/c")
    assert first["code"] == "429"                      # the module still sees the real answer
    assert second["status"] == third["status"] == quota_guard.BLOCKED_STATUS
    assert sent == ["https://api.example.com/a"]       # nothing else left the box
    assert plugin.errorState
    assert err.call_count == 1
    assert "Example API quota exceeded (HTTP 429 Quota Exceeded)" in err.call_args[0][0]


def test_short_retry_after_is_a_rate_limit_not_a_quota():
    plugin = _plugin()
    sent = _serve(plugin, [_res(429, {"Retry-After": "2"}), _res(200)])
    plugin.fetch_url("https://api.example.com/a")
    assert plugin.fetch_url("https://api.example.com/b")["code"] == "200"
    assert len(sent) == 2 and not plugin.errorState


def test_long_retry_after_is_a_quota_and_its_reset_is_reported():
    plugin = _plugin()
    _serve(plugin, [_res(429, {"Retry-After": "7200"})])
    with mock.patch.object(plugin, "error") as err:
        plugin.fetch_url("https://api.example.com/a")
    assert plugin.errorState
    assert "resets at" in err.call_args[0][0] and ("(in 2h 0m)" in err.call_args[0][0] or "(in 1h 59m)" in err.call_args[0][0])


def test_keyless_modules_are_left_alone():
    plugin = _plugin(key="")
    sent = _serve(plugin, [_res(429), _res(429)])
    plugin.fetch_url("https://api.example.com/a")
    plugin.fetch_url("https://api.example.com/b")
    assert len(sent) == 2 and not plugin.errorState


def test_opt_out():
    class Off(_Keyed):
        quota_guard = False
    plugin = _plugin(Off)
    sent = _serve(plugin, [_res(429), _res(429)])
    plugin.fetch_url("https://api.example.com/a")
    plugin.fetch_url("https://api.example.com/b")
    assert len(sent) == 2 and not plugin.errorState


def test_strikes_let_a_module_retry_once():
    class Retry(_Keyed):
        quota_429_strikes = 2
    plugin = _plugin(Retry)
    _serve(plugin, [_res(429), _res(200), _res(429), _res(429)])
    plugin.fetch_url("https://api.example.com/a")      # 1 strike
    plugin.fetch_url("https://api.example.com/a")      # success clears it
    plugin.fetch_url("https://api.example.com/a")      # 1 strike
    assert not plugin.errorState
    plugin.fetch_url("https://api.example.com/a")      # 2 in a row: tripped
    assert plugin.errorState


def test_402_trips_at_once_when_listed():
    class Credits(_Keyed):
        quota_codes = ("402", "429")
        quota_429_strikes = 3
    plugin = _plugin(Credits)
    _serve(plugin, [_res(402)])
    plugin.fetch_url("https://api.example.com/a")
    assert plugin.errorState


def test_multi_provider_module_loses_only_that_host():
    class Multi(_Keyed):
        quota_stop_module = False
    plugin = _plugin(Multi)
    sent = _serve(plugin, [_res(429), _res(200)])
    plugin.fetch_url("https://one.example.com/a")
    assert plugin.fetch_url("https://one.example.com/b")["status"] == quota_guard.BLOCKED_STATUS
    assert plugin.fetch_url("https://two.example.com/a")["code"] == "200"
    assert sent == ["https://one.example.com/a", "https://two.example.com/a"]
    assert not plugin.errorState


def test_calendar_reset_used_when_headers_say_nothing():
    class Daily(_Keyed):
        quota_reset = "daily-utc"
    plugin = _plugin(Daily)
    _serve(plugin, [_res(429)])
    with mock.patch.object(plugin, "error") as err:
        plugin.fetch_url("https://api.example.com/a")
    assert "00:00 UTC" in err.call_args[0][0]


def test_setup_for_a_new_scan_clears_the_guard():
    plugin = _plugin()
    _serve(plugin, [_res(429)])
    plugin.fetch_url("https://api.example.com/a")
    plugin.setup(plugin.sf, dict(CFG, api_key="KEY"))
    plugin.errorState = False
    _serve(plugin, [_res(200)])
    assert plugin.fetch_url("https://api.example.com/a")["code"] == "200"


# ---------------------------------------------------------------- VirusTotal

def _vt():
    from modules.sfp_virustotal import sfp_virustotal
    module = sfp_virustotal()
    module.setup(SpiderFoot(CFG), dict(CFG, api_key="KEY", publicapi=False, _fetchtimeout=1))
    module.setTarget(SpiderFootTarget("192.0.2.0/30", "NETBLOCK_OWNER"))
    return module


def _quotas(daily_used, daily_allowed=500, monthly_used=1000, monthly_allowed=15500):
    return _res(200, content=json.dumps({"data": {
        "api_requests_daily": {"user": {"used": daily_used, "allowed": daily_allowed}},
        "api_requests_monthly": {"user": {"used": monthly_used, "allowed": monthly_allowed}},
        "api_requests_hourly": {"user": {"used": 3, "allowed": 240}}}}))


def test_virustotal_daily_quota_stops_a_netblock_sweep():
    """The case from 2026-12-20: daily allowance used up mid-scan. One 429, one quota lookup, then silence."""
    module = _vt()
    sent = _serve(module, [_res(429, content='{"error": {"code": "QuotaExceededError"}}'), _quotas(500)])
    event = SpiderFootEvent("NETBLOCK_OWNER", "192.0.2.0/30", "test", None)
    with mock.patch.object(module, "error") as err, mock.patch.object(time, "sleep"), \
            mock.patch.object(module, "notifyListeners"):
        module.handleEvent(event)
    assert module.errorState
    assert len(sent) == 2 and sent[1].endswith("/overall_quotas")   # 4 addresses in the block, only 1 queried
    quota_lines = [c[0][0] for c in err.call_args_list if "quota exceeded" in c[0][0]]
    assert len(quota_lines) == 1
    assert "VirusTotal API quota exceeded (HTTP 429 Quota Exceeded)" in quota_lines[0]
    assert "00:00 UTC" in quota_lines[0]


def test_virustotal_monthly_quota_reports_the_first_of_the_month():
    module = _vt()
    _serve(module, [_res(429), _quotas(10, monthly_used=15500)])
    with mock.patch.object(module, "error") as err, mock.patch.object(time, "sleep"):
        module.queryIp("192.0.2.1")
    assert module.errorState
    assert "-01 00:00 UTC" in err.call_args_list[0][0][0]


def test_virustotal_per_minute_limit_waits_and_carries_on():
    module = _vt()
    ok = _res(200, content=json.dumps({"data": {"attributes": {}}}))
    sent = _serve(module, [_res(429), _quotas(10), ok])
    with mock.patch.object(time, "sleep") as slept:
        info = module.queryIp("192.0.2.1")
    assert info == {"attributes": {}}
    assert not module.errorState
    assert len(sent) == 3
    slept.assert_any_call(module.PER_MINUTE_WAIT)


def test_virustotal_quota_lookup_failing_still_stops():
    module = _vt()
    _serve(module, [_res(429), _res(500)])
    with mock.patch.object(module, "error"), mock.patch.object(time, "sleep"):
        module.queryIp("192.0.2.1")
    assert module.errorState


@pytest.mark.parametrize("name", ["sfp_dehashed", "sfp_netlas", "sfp_abstractapi", "sfp_xforce", "sfp_blockchain_analytics"])
def test_module_settings_load(name):
    mod = __import__(f"modules.{name}", fromlist=[name])
    cls = getattr(mod, name)
    assert cls.quota_429_strikes >= 1
    assert all(str(c).isdigit() for c in cls.quota_codes)
