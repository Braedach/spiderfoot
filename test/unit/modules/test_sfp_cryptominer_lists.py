from __future__ import annotations

"""Tests for sfp_cryptominer_lists, the ThreatFox hostname check and the kept copy of a list they share."""

import time
from email.utils import formatdate
from unittest.mock import MagicMock

import pytest

from modules.sfp_cryptominer_lists import sfp_cryptominer_lists
from modules.sfp_threatfox import sfp_threatfox
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.scan import module_outcomes
from spiderfoot.sflib import SpiderFoot

UT1 = "\n".join(["pool.example", "miner.test"] + [f"n{i}.example" for i in range(5000)])
NOCOIN = "\n".join(["! a comment", "||coin.test^", "||x.test/path^"] + [f"||c{i}.test^" for i in range(120)])


def module(cls, replies, saved=None, **opts):
    """A module whose downloads answer from ``replies`` (address part to reply) and whose kept copies are ``saved``."""
    m = cls()
    options = {"_fetchtimeout": 5, "_useragent": "test", **opts}
    m.setup(SpiderFoot(options), options)
    m.fetch_url = MagicMock(side_effect=lambda url, **_: next((r for part, r in replies.items() if part in url), None))
    store = dict(saved or {})
    m.sf.cacheGet = lambda label, hours: store.get(label)
    m.sf.cachePut = store.__setitem__
    m.store = store
    m.notifyListeners = MagicMock()
    return m


def ok(content, **headers):
    return {"code": "200", "content": content, "headers": headers}


def lists(**opts):
    return module(sfp_cryptominer_lists, {"firebog": ok(UT1), "adguardteam": ok(NOCOIN)}, **opts)


def event(data, kind="INTERNET_NAME"):
    return SpiderFootEvent(kind, data, "test", SpiderFootEvent("ROOT", "example.com", "", None))


def reported(m):
    return [call.args[0].eventType for call in m.notifyListeners.call_args_list]


def copy_of(names, hours_old):
    return "\n".join([str(int(time.time() - hours_old * 3600))] + names)


@pytest.mark.parametrize("name", ["pool.example", "Deep.Pool.Example.", "coin.test"])
@pytest.mark.parametrize("kind, found", [("INTERNET_NAME", "INTERNET_NAME"),
                                         ("AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME"),
                                         ("CO_HOSTED_SITE", "COHOST")])
def test_a_listed_name_and_its_subdomains_are_reported(name, kind, found):
    m = lists()
    m.handleEvent(event(name, kind))
    assert reported(m) == [f"MALICIOUS_{found}", f"BLACKLISTED_{found}"]


@pytest.mark.parametrize("name", ["example", "notpool.example.org", "x.test"])
def test_an_unlisted_name_is_not_reported(name):
    m = lists()
    m.handleEvent(event(name))
    assert not reported(m)


def test_lists_are_fetched_before_the_first_check_and_once():
    m = lists()
    m.fetch_url.assert_not_called()
    m.handleEvent(event("a.org"))
    m.handleEvent(event("b.org"))
    assert m.fetch_url.call_count == 2


@pytest.mark.parametrize("hours_old, period, downloads", [(23, 24, 0), (25, 24, 1), (25, 48, 0), (2, 1, 1)])
def test_the_module_setting_says_when_to_fetch_again(hours_old, period, downloads):
    m = module(sfp_cryptominer_lists, {"firebog": ok(UT1)}, {"cryptomining_ut1": copy_of(["pool.example"], hours_old)},
               cacheperiod=period)
    assert kept_list.load(m, "cryptomining_ut1", "UT1", ["https://firebog"], period, 1)
    assert m.fetch_url.call_count == downloads


def test_the_second_address_is_used_when_the_first_fails():
    m = module(sfp_cryptominer_lists, {"olbat": ok(UT1), "adguardteam": ok(NOCOIN)})
    m.handleEvent(event("pool.example"))
    assert reported(m) and not getattr(m, "not_checked", "")


@pytest.mark.parametrize("reply", [None, {"code": "404", "content": "Not Found"}, ok("<html>down</html>"),
                                   ok("only.example")])
def test_a_failed_download_uses_the_last_copy_and_says_its_age(reply):
    m = module(sfp_cryptominer_lists, {"firebog": reply}, {"ut1": copy_of(["pool.example"], 72)})
    assert kept_list.load(m, "ut1", "The list", ["https://firebog"], 24, 100) == {"pool.example"}
    assert "3 days ago" in m.not_checked


def test_a_list_that_lost_half_its_names_is_not_taken():
    old = copy_of([f"n{i}.example" for i in range(1000)], 30)
    m = module(sfp_cryptominer_lists, {"firebog": ok("\n".join(f"n{i}.example" for i in range(400)))}, {"ut1": old})
    assert len(kept_list.load(m, "ut1", "The list", ["https://firebog"], 24, 100)) == 1000
    assert m.store["ut1"] == old


def test_with_no_copy_at_all_nothing_reads_as_clean():
    m = module(sfp_cryptominer_lists, {})
    m.handleEvent(event("pool.example"))
    assert m.errorState and not reported(m) and not m.store
    found = module_outcomes.outcome("sfp_cryptominer_lists", m)
    assert found["state"] == "stopped" and "nothing was compared" in found["detail"]


def test_one_list_failing_leaves_the_other_working():
    m = module(sfp_cryptominer_lists, {"adguardteam": ok(NOCOIN)})
    m.handleEvent(event("coin.test"))
    assert reported(m) and "Toulouse" in m.not_checked


def test_a_source_that_stopped_changing_is_named():
    old = formatdate(time.time() - 40 * 86400, usegmt=True)
    m = module(sfp_cryptominer_lists, {"firebog": ok(UT1, **{"last-modified": old}), "adguardteam": ok(NOCOIN)})
    m.handleEvent(event("a.org"))
    assert "has not changed for 40 days" in m.not_checked


FOX = "# ThreatFox\n" + "\n".join(["127.0.0.1\tbad.example"] + [f"127.0.0.1\tt{i}.example" for i in range(5000)])


def fox(replies=None, **opts):
    return module(sfp_threatfox, replies if replies is not None else {"hostfile": ok(FOX)},
                  api_key="k" * 48, **opts)


@pytest.mark.parametrize("kind, found", [("INTERNET_NAME", "INTERNET_NAME"),
                                         ("AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME"),
                                         ("CO_HOSTED_SITE", "COHOST")])
def test_threatfox_hostnames_are_compared_with_its_domain_file(kind, found):
    m = fox()
    m.handleEvent(event("bad.example", kind))
    m.handleEvent(event("www.bad.example", kind))       # exact names only
    assert reported(m) == [f"MALICIOUS_{found}", f"BLACKLISTED_{found}"]
    assert m.fetch_url.call_count == 1


def test_threatfox_domain_file_that_cannot_be_read_is_named_once():
    m = fox({})
    m.handleEvent(event("bad.example"))
    m.handleEvent(event("other.example"))
    assert m.fetch_url.call_count == 1 and not reported(m)
    assert "ThreatFox domain file" in m.not_checked and "k" * 48 not in m.not_checked


def test_a_refused_address_lookup_does_not_stop_the_hostname_check():
    m = fox()
    m.errorState = True
    m.handleEvent(event("bad.example"))
    assert reported(m)


@pytest.mark.parametrize("cls", [sfp_cryptominer_lists, sfp_threatfox])
def test_every_option_is_described_and_the_refresh_is_daily(cls):
    assert set(cls.opts) == set(cls.optdescs) and cls.opts["cacheperiod"] == 24
