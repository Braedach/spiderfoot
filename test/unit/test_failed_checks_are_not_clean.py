"""A check that failed is never read as "nothing there": DNS without an answer, a refused request (docs/design/failed-checks.md)."""
from __future__ import annotations

import queue
from unittest.mock import MagicMock

import dns.exception
import dns.resolver
import pytest

from modules.sfp_accounts import sfp_accounts
from modules.sfp_github import sfp_github
from modules.sfp_spamcop import sfp_spamcop
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.scan.module_outcomes import outcome
from spiderfoot.sflib import dns_retry

ROOT = SpiderFootEvent("ROOT", "example.com", "", None)


def lookup(name, error):
    def ask():
        if error:
            raise error
        return ["127.0.0.2"]
    try:
        return dns_retry.ask(name, ask)
    except Exception:
        return []


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(dns_retry, "PAUSES", ())
    dns_retry.reset()
    yield
    dns_retry.reset()


def spamcop(answers):
    """SpamCop as the scan runs it, with a DNS that gives ``answers`` one after the other (an error or None)."""
    mod = sfp_spamcop()
    mod.__name__ = "sfp_spamcop"
    mod.sf = MagicMock()
    mod.sf.validIP.return_value = True
    mod.sf.resolveHost.side_effect = lambda name: lookup(name, answers.pop(0) if answers else None)
    mod.setup(mod.sf, {})
    mod.results = mod.tempStorage()
    mod.outgoingEventQueue, mod.incomingEventQueue = queue.Queue(), queue.Queue()
    found = []
    mod.notifyListeners = found.append
    return mod, found


def address():
    return SpiderFootEvent("IP_ADDRESS", "192.0.2.1", "sfp_dns", ROOT)


def test_a_block_list_that_got_no_answer_is_asked_again_and_not_read_as_clean():
    mod, found = spamcop([dns.exception.Timeout()])
    mod._handle(address())

    assert not found
    said = outcome("sfp_spamcop", mod)
    assert said["state"] == "partial" and said["reason"] == "unreachable"
    assert "DNS gave no answer" in said["detail"]

    late = mod._missed.popleft()
    mod._handle(late.event, late)

    assert [e.eventType for e in found] == ["BLACKLISTED_IPADDR", "MALICIOUS_IPADDR"]
    assert outcome("sfp_spamcop", mod)["state"] == "ran"


def test_an_answer_that_the_name_is_not_listed_is_no_gap():
    mod, found = spamcop([dns.resolver.NXDOMAIN()])
    mod._handle(address())

    assert not found and not mod._missed
    assert outcome("sfp_spamcop", mod)["state"] == "ran"


class sfp_hosts(SpiderFootModernPlugin):  # noqa: N801
    __name__ = "sfp_hosts"
    meta = {"name": "Hosts"}
    opts = {}

    def handleEvent(self, event):
        self.sf.resolveHost(event.data)


def test_a_module_that_does_not_ask_again_still_says_which_names_were_not_checked():
    mod = sfp_hosts()
    mod.sf = MagicMock()
    mod.sf.resolveHost.side_effect = lambda name: lookup(name, dns.exception.Timeout())
    mod.setup(mod.sf, {})
    mod._handle(SpiderFootEvent("INTERNET_NAME", "a.example.com", "sfp_dns", ROOT))

    assert not mod._missed
    assert "a.example.com" in outcome("sfp_hosts", mod)["detail"]


@pytest.mark.parametrize("headers", [{"x-ratelimit-remaining": "0"}, {"Retry-After": "60"}, {}])
def test_a_403_that_is_a_rate_limit_counts_as_one(headers):
    mod = sfp_github()
    result = {"code": "403", "headers": headers, "content": '{"message": "API rate limit exceeded for 192.0.2.1."}'}

    assert mod._as_rate_limit(result)["code"] == "429"


def test_a_403_that_is_a_refusal_stays_one():
    mod = sfp_github()
    result = {"code": "403", "headers": {}, "content": '{"message": "Forbidden"}'}

    assert mod._as_rate_limit(result)["code"] == "403"


def test_github_does_not_read_a_refused_search_as_no_account():
    mod = sfp_github()
    mod.sf = MagicMock()
    mod.setup(mod.sf, {})
    mod.opts.update({"_fetchtimeout": 5, "_useragent": "test"})
    mod.results = mod.tempStorage()
    mod.fetch_url = MagicMock(return_value={"code": "403", "content": '{"message": "Forbidden"}', "headers": {}})
    mod.error, mod.debug = MagicMock(), MagicMock()
    mod.handleEvent(SpiderFootEvent("USERNAME", "someone", "sfp_accounts", ROOT))

    mod.finish()
    assert mod.error.call_count == 1 and "not checked" in mod.error.call_args[0][0]
    assert not any("No Github information" in str(c) for c in mod.debug.call_args_list)


GITHUB = {"name": "GitHub", "cat": "coding", "uri_check": "https://api.github.com/users/{account}",
          "e_code": 200, "e_string": '"login":', "m_code": 404, "m_string": "Not Found"}


@pytest.mark.parametrize("code,content,checked", [
    ("403", '{"message":"API rate limit exceeded"}', False),
    ("429", "", False),
    ("200", "<html><title>Just a moment...</title></html>", False),
    ("404", '{"message":"Not Found"}', True),
    ("200", '{"login": "someone"}', True),
])
def test_an_account_site_that_refuses_the_question_has_not_said_there_is_no_account(code, content, checked):
    mod = sfp_accounts()
    mod.sf = MagicMock()
    mod.fetch_url = MagicMock(return_value={"code": code, "content": content, "headers": {}})
    mod.cache_get = MagicMock(return_value='{"sites": []}')
    mod.setup(mod.sf, {})
    mod.opts.update({"_fetchtimeout": 5, "_useragent": "test"})

    said = mod.checkSite("someone", GITHUB)

    assert (said == "") is checked
    assert ("GitHub" in mod.unreachable) is not checked
