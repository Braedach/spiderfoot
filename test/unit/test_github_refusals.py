"""sfp_github when GitHub refuses requests: only useful lists are asked for, nothing answered is asked twice, one line in
the log, and an optional key."""
from __future__ import annotations

import json
from unittest.mock import MagicMock

from modules.sfp_github import sfp_github
from spiderfoot import SpiderFootEvent

ROOT = SpiderFootEvent("ROOT", "root", "", None)
USERS = [{"login": name, "repos_url": f"https://api.github.com/users/{name}/repos"}
         for name in ["sarahtran"] + [f"sarahtran{i}" for i in range(29)]]


def reply(body, code="200"):
    return {"code": code, "content": json.dumps(body), "headers": {}}


def answer(url, **_kw):
    if "/search/repositories" in url:
        return reply({"total_count": 0, "items": []})
    if "/search/users" in url:
        return reply({"total_count": len(USERS), "items": USERS})
    owner = url.split("/")[-2]
    return reply([{"name": owner, "html_url": f"https://github.com/{owner}/{owner}", "description": "d"}])


def module(fetch, **opts):
    mod = sfp_github()
    mod.sf = MagicMock()
    mod.setup(mod.sf, {})
    mod.opts.update({"_fetchtimeout": 5, "_useragent": "test", "_internettlds": "com", **opts})
    mod.results = mod.tempStorage()
    mod.fetch_url = MagicMock(side_effect=fetch)
    mod.error, mod.debug, mod.notifyListeners = MagicMock(), MagicMock(), MagicMock()
    return mod


def asked(mod):
    return [c[0][0] for c in mod.fetch_url.call_args_list]


def event(etype, data):
    return SpiderFootEvent(etype, data, "sfp_accounts", ROOT)


def test_a_user_name_asks_only_for_the_list_that_can_give_a_result():
    mod = module(answer)
    mod.handleEvent(event("USERNAME", "sarahtran"))

    assert len(asked(mod)) == 3 and asked(mod)[-1].endswith("/users/sarahtran/repos")
    assert mod.notifyListeners.call_count == 1


def test_a_domain_still_asks_for_every_list():
    mod = module(answer)
    mod.sf.domainKeyword.return_value = "sarahtran"
    mod.handleEvent(event("DOMAIN_NAME", "sarahtran.com"))

    assert len(asked(mod)) == 2 + len(USERS)
    assert mod.notifyListeners.call_count == 1


def test_only_what_was_not_answered_is_asked_again():
    refuse = {"on": True}

    def fetch(url, **kw):
        if refuse["on"] and url.endswith("/repos"):
            return reply({}, "429")
        return answer(url)

    mod = module(fetch)
    mod.handleEvent(event("USERNAME", "sarahtran"))
    refuse["on"] = False
    mod.fetch_url.reset_mock()
    mod.results = mod.tempStorage()                 # as for an event that is handled again
    mod.handleEvent(event("USERNAME", "sarahtran"))
    mod.finish()

    assert asked(mod) == ["https://api.github.com/users/sarahtran/repos"]
    assert mod.notifyListeners.call_count == 1
    mod.error.assert_not_called()


def test_what_stays_unanswered_is_one_line_in_the_log():
    mod = module(lambda url, **kw: reply({}, "429"))
    for name in ("one", "two", "three"):
        mod.handleEvent(event("USERNAME", name))
    mod.fetch_url.side_effect = lambda url, **kw: {"code": None, "content": None, "status": "service-down"}
    mod.handleEvent(event("USERNAME", "four"))
    mod.sayUnchecked()
    mod.error.assert_not_called()
    mod.finish()

    assert mod.error.call_count == 1
    line = mod.error.call_args[0][0]
    assert "8 request(s)" in line and "6 rate limited" in line and "2 not sent" in line and "API key" in line


def test_a_key_goes_only_to_github_and_a_refused_one_is_dropped():
    def fetch(url, **kw):
        return reply({}, "401") if "headers" in kw else answer(url)

    mod = module(fetch, api_key="k3y")
    mod.handleEvent(event("USERNAME", "sarahtran"))

    sent = [c for c in mod.fetch_url.call_args_list if "headers" in c[1]]
    assert len(sent) == 1 and sent[0][1]["headers"] == {"Authorization": "Bearer k3y"}
    assert mod.notifyListeners.call_count == 1 and mod.error.call_count == 1
    assert "k3y" not in str(mod.error.call_args)

    mod = module(answer, api_key="k3y")
    mod._ask("https://example.com/users/x/repos")
    assert "headers" not in mod.fetch_url.call_args[1]


def test_no_key_sends_no_header():
    mod = module(answer)
    mod.handleEvent(event("USERNAME", "sarahtran"))

    assert not any("headers" in c[1] for c in mod.fetch_url.call_args_list)
