"""Regression tests for the defects the rc.61 verification scans found (fixed in rc.62)."""
from __future__ import annotations

from unittest import mock

from modules.sfp_hudsonrock import sfp_hudsonrock
from modules.sfp_stevenblack_hosts import sfp_stevenblack_hosts
from spiderfoot.scan.scan_profile import ScanProfile


def _mod(flags, model, opts, cats=("Social Media",), key=("none", ())):
    return {"meta": {"flags": list(flags), "categories": list(cats), "useCases": [], "dataSource": {"model": model}},
            "opts": dict(opts),
            "type": {"key": {"need": key[0], "options": list(key[1])}, "category": cats[0],
                     "traits": ["passive"] + (["keyed"] if key[0] == "required" else [])}}


ALL = {
    "sfp_keyed": _mod(["apikey"], "FREE_AUTH_LIMITED", {"bot_token": ""}, key=("required", ("bot_token",))),
    "sfp_keyoptional": _mod([], "FREE_NOAUTH_LIMITED", {"api_key": ""}, key=("optional", ("api_key",))),
    "sfp_free": _mod([], "FREE_NOAUTH_UNLIMITED", {"max_results": 10}),
    "sfp_flagged_no_cred_opt": _mod(["apikey"], "FREE_AUTH_LIMITED", {"api_id": "", "channels": ""}),
    "sfp_named": _mod(["apikey"], "COMMERCIAL_ONLY", {"api_key": ""}, cats=("Other",), key=("required", ("api_key",))),
    "sfp__stor_db": _mod([], "", {}, cats=("Storage",)),
}
PROFILE = ScanProfile(name="t", display_name="T", include_categories=["Social Media"], include_modules=["sfp_named"])


class TestKeyedCategoryModules:

    def test_a_keyed_module_picked_by_category_waits_for_its_key(self):
        mods = PROFILE.resolve_modules(ALL, set())
        assert "sfp_keyed" not in mods
        assert {"sfp_keyoptional", "sfp_free", "sfp_flagged_no_cred_opt"} <= set(mods)

    def test_it_joins_once_the_key_is_saved(self):
        assert "sfp_keyed" in PROFILE.resolve_modules(ALL, {"sfp_keyed"})

    def test_a_module_named_in_include_modules_is_always_kept(self):
        assert "sfp_named" in PROFILE.resolve_modules(ALL, set())

    def test_optional_candidates_lists_the_keyed_category_module(self):
        assert PROFILE.optional_candidates(ALL) == ["sfp_keyed"]


class TestStevenBlackParser:

    def test_blank_and_short_lines_are_skipped_not_fatal(self):
        module = sfp_stevenblack_hosts()
        text = "# comment\n0.0.0.0 Bad.Example\n   \n\r\n0.0.0.0\n0.0.0.0\tTabbed.example\n"
        assert module.parseBlocklist(text) == ["bad.example", "tabbed.example"]


class TestWhoisPrivateRange:

    def test_a_private_netblock_is_skipped_without_an_error(self):
        from modules.sfp_whois import sfp_whois
        from spiderfoot import SpiderFootEvent
        module = sfp_whois()
        module.errorState = False
        module.results = {}
        module.checkForStop = lambda: False
        root = SpiderFootEvent("ROOT", "192.168.20.0/24", "", "")
        evt = SpiderFootEvent("NETBLOCK_OWNER", "192.168.20.0/24", "sfp_test", root)
        with mock.patch("modules.sfp_whois.ipwhois.IPWhois") as lookup, mock.patch.object(module, "error") as err, \
                mock.patch.object(module, "info") as info:
            module.handleEvent(evt)
        lookup.assert_not_called()
        err.assert_not_called()
        assert "private or reserved" in info.call_args[0][0]


class TestHudsonRockRateLimit:

    def _module(self):
        module = sfp_hudsonrock()
        module.opts = {**module.opts, "delay": 0}
        module.RETRY_WAITS = (0, 0, 0)
        module.checkForStop = lambda: False
        return module

    def test_a_rate_limited_lookup_is_retried(self):
        module = self._module()
        replies = [{"code": "429", "headers": {}}, {"code": "200", "content": '{"stealers": []}'}]
        with mock.patch.object(module, "fetch_url", side_effect=replies) as fetch, \
                mock.patch.object(module, "error") as err:
            assert module._fetch("https://x", "q") == {"stealers": []}
        assert fetch.call_count == 2
        err.assert_not_called()

    def test_it_reports_once_after_the_retries_run_out(self):
        module = self._module()
        with mock.patch.object(module, "fetch_url", return_value={"code": "429", "headers": {}}) as fetch, \
                mock.patch.object(module, "error") as err:
            assert module._fetch("https://x", "q") is None
        assert fetch.call_count == 4
        assert err.call_count == 1 and "not checked" in err.call_args[0][0]
