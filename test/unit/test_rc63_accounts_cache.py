"""sfp_accounts crashed on every event of a name scan ('list' object has no attribute 'split') when an earlier scan had
cached its list of distrusted sites as a list: the modern cache hands back the type it was given. With sfp_accounts
down, no USERNAME events were made, so maigret found nothing either (a name scan fell from 307 events to 12)."""
from __future__ import annotations

from modules.sfp_accounts import sfp_accounts
from spiderfoot import SpiderFootEvent


def _module(cached):
    mod = sfp_accounts()
    mod.__name__ = "sfp_accounts"
    mod.opts = dict(sfp_accounts.opts, _genericusers="admin,root")
    mod.errorState = False
    mod.results = {}
    mod.reportedUsers = []
    mod.distrustedChecked = False
    mod.commonNames = set()
    mod.words = set()
    mod.sites = [{"name": "Trusted"}, {"name": "Noisy"}, {"name": "Flaky"}]
    store = {"sfaccounts_state_v3": cached} if cached is not None else {}
    mod.cache_get = lambda key, ttl=0: store.get(key)
    mod.cache_put = lambda key, value, ttl=0: store.__setitem__(key, value)
    seen = []
    mod.notifyListeners = lambda e: seen.append((e.eventType, e.data))
    return mod, seen, store


def _name_event():
    root = SpiderFootEvent("ROOT", "Pat Example", "", "")
    return SpiderFootEvent("HUMAN_NAME", "Pat Example", "sfp_names", root)


def test_a_list_left_in_the_cache_by_an_older_build_is_read_not_crashed_on():
    mod, seen, _ = _module(["Noisy", "Flaky"])
    mod.handleEvent(_name_event())
    assert [s["name"] for s in mod.sites] == ["Trusted"]
    assert ("USERNAME", "patexample") in seen and ("USERNAME", "pat.example") in seen


def test_the_newline_text_form_still_works():
    mod, seen, _ = _module("Noisy\nFlaky\n")
    mod.handleEvent(_name_event())
    assert [s["name"] for s in mod.sites] == ["Trusted"]
    assert seen


def test_none_means_no_site_is_distrusted():
    mod, _, _ = _module("None")
    mod.handleEvent(_name_event())
    assert len(mod.sites) == 3


def test_what_is_cached_is_text_so_the_next_scan_can_read_it():
    mod, _, store = _module(None)
    mod.checkSites = lambda user: ["Noisy (Category: social)", "Flaky (Category: misc)"]
    mod.handleEvent(_name_event())
    assert store["sfaccounts_state_v3"] == "Noisy\nFlaky"
    nxt, seen, _ = _module(store["sfaccounts_state_v3"])
    nxt.handleEvent(_name_event())
    assert [s["name"] for s in nxt.sites] == ["Trusted"] and seen
