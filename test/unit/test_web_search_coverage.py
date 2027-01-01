"""Web searches through SearXNG when some of its engines refuse: shared, slowed down, asked again, and accounted for."""
from __future__ import annotations

import json
import queue
import threading
import time
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlsplit

import pytest

from modules.sfp_ipapico_modern import sfp_ipapico_modern
from modules.sfp_ipapicom import sfp_ipapicom
from modules.sfp_ipstack import sfp_ipstack
from modules.sfp_isc import sfp_isc
from modules.sfp_numverify import sfp_numverify
from modules.sfp_searxng import sfp_searxng
from modules.sfp_tiktok_osint import sfp_tiktok_osint
from spiderfoot import SpiderFootEvent, SpiderFootTarget, web_search
from spiderfoot.plugins import shared_rate
from spiderfoot.scan.module_outcomes import outcome
from spiderfoot.scan.scan_state_map import DB_STATUS_FINISHED

ROOT = SpiderFootEvent("ROOT", "pat@example.com", "", None)
NOBODY = {"code": None, "content": None, "headers": None, "status": "Timeout"}


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    monkeypatch.setattr(web_search.WebSearch, "AGAIN_AFTER", (0.05, 0.05, 0.05))
    monkeypatch.setattr(web_search.WebSearch, "LEAST_BETWEEN", 0.0)
    shared_rate.reset()
    web_search._scans.clear()
    yield
    shared_rate.reset()


def ok(body):
    return {"code": "200", "content": body if isinstance(body, str) else json.dumps(body), "headers": {}, "status": "OK"}


def hit(n, engine):
    return {"url": f"https://site.example/{n}", "title": "pat@example.com", "content": "", "engines": [engine]}


class SearXNG:
    """A server whose engine Google refuses for the first searches."""

    def __init__(self, refusals=0, why="too many requests"):
        self.refusals, self.why, self.asked = refusals, why, []

    def __call__(self, url):
        q = parse_qs(urlsplit(url).query)
        self.asked.append((q["q"][0], q.get("engines", [""])[0]))
        results = [] if q.get("engines") else [hit(1, "duckduckgo")]
        if self.refusals:
            self.refusals -= 1
            return ok({"results": results, "unresponsive_engines": [["google", self.why]]})
        return ok({"results": [*results, hit(1, "google"), hit(2, "google")], "unresponsive_engines": []})


def scan(cls, fetch, *events, scan_id="S1", target=("pat@example.com", "EMAILADDR"), **opts):
    """Run a module's own worker thread over the events, to the end of the scan."""
    module = type(cls.__name__, (cls,), {"RETRY_PAUSE": 0.01, "RATE_LIMIT_WAITS": (0.01,), "REST_SECONDS": (0.05, 0.05, 0.1),
                                         "PATIENCE": 0.4, "http": None})()    # no HttpService an earlier test left
    module.__name__ = cls.__name__
    module.sf = MagicMock()
    module.sf.fetchUrl = MagicMock(side_effect=lambda url, **_: dict(fetch(url)))
    module.setup(module.sf, {"_searxng_enabled": True, "_searxng_url": "http://searx.example:8080", "_searxng_delay": 0,
                             "_fetchtimeout": 5, "_useragent": "t", **opts})
    module.setTarget(SpiderFootTarget(*target))
    module.setScanId(scan_id)
    module.lines = []
    module.info = module.lines.append
    log_error = module.error                                        # it is remembered as the reason of the outcome
    module.error = lambda text: (module.lines.append(text), log_error(text))
    module.sharedThreadPool = MagicMock(countQueuedTasks=lambda _: 0)
    module.incomingEventQueue, module.outgoingEventQueue = queue.Queue(), queue.Queue()
    thread = threading.Thread(target=module.threadWorker, daemon=True)
    thread.start()

    def idle():
        until = time.monotonic() + 15
        while not module.errorState and (not module.incomingEventQueue.empty() or module.running):
            assert time.monotonic() < until, "the scan does not end"
            time.sleep(0.005)
    for etype, data in events:
        module.incomingEventQueue.put(SpiderFootEvent(etype, data, "test", ROOT))
    idle()
    module.incomingEventQueue.put(DB_STATUS_FINISHED)
    idle()
    module.incomingEventQueue.put(None)
    thread.join(5)
    module.sent = [(e.eventType, e.data) for e in module.outgoingEventQueue.queue]
    return module


MAIL = ("EMAILADDR", "pat@example.com")


def test_an_engine_that_refused_is_asked_again_alone_and_its_results_are_added():
    server = SearXNG(refusals=1)
    module = scan(sfp_searxng, server, MAIL)
    assert server.asked == [('"pat@example.com"', ""), ('"pat@example.com"', "google")]
    assert [d.split("<SFURL>")[1].split("</")[0] for _, d in module.sent] == ["https://site.example/1", "https://site.example/2"]
    assert outcome("sfp_searxng", module)["state"] == "ran"


def test_an_engine_that_keeps_refusing_is_named_with_the_search():
    server = SearXNG(refusals=99, why="Suspended: too many requests")
    module = scan(sfp_searxng, server, MAIL)
    assert len(server.asked) == 4                                   # once, and three times later
    ended = outcome("sfp_searxng", module)
    assert (ended["state"], ended["reason"]) == ("partial", "rate-limited")
    assert ended["detail"] == ('1 of 1 web searches got no answer from google (too many requests). Searches: "pat@example.com".')
    assert len(module.sent) == 1                                    # what the other engine found is reported once


def test_a_captcha_lasts_too_long_to_ask_more_than_once():
    server = SearXNG(refusals=99, why="CAPTCHA")
    assert outcome("sfp_searxng", scan(sfp_searxng, server, MAIL))["reason"] == "rate-limited"
    assert len(server.asked) == 2


def test_a_broken_engine_is_not_asked_again():
    server = SearXNG(refusals=99, why="parsing error")
    ended = outcome("sfp_searxng", scan(sfp_searxng, server, MAIL))
    assert len(server.asked) == 1
    assert ended["reason"] == "unreachable" and "google (parsing error)" in ended["detail"]      # but it is named


def test_the_same_search_is_sent_once_in_a_scan_and_again_in_another():
    server = SearXNG()
    first, second = scan(sfp_searxng, server, MAIL), scan(sfp_searxng, server, MAIL)
    assert len(server.asked) == 1 and first.sent == second.sent
    scan(sfp_searxng, server, MAIL, scan_id="S2")
    assert len(server.asked) == 2


def test_searches_over_the_limit_are_reported_and_asking_again_does_not_count():
    server = SearXNG(refusals=1)
    module = scan(sfp_searxng, server, MAIL, ("EMAILADDR", "kim@example.com"), _searxng_max_queries=1)
    assert {q for q, _ in server.asked} == {'"pat@example.com"'} and len(server.asked) == 2
    ended = outcome("sfp_searxng", module)
    assert ended["reason"] == "own-limit" and "kim@example.com" in ended["detail"]


def test_a_refusal_slows_every_scan_down():
    scan(sfp_searxng, SearXNG(refusals=1), MAIL, _searxng_delay=0.05)
    assert shared_rate._local["searx.example"]["gap"] == pytest.approx(0.1)


@pytest.mark.parametrize("bad", [{"code": "429", "content": "", "headers": {}, "status": ""}, NOBODY])
def test_isc_loses_nothing_to_a_passing_refusal_and_says_when_it_stays(bad):
    answers = [bad, bad]
    module = scan(sfp_isc, lambda url: answers.pop(0) if answers else ok("<attacks>3</attacks>"), ("IP_ADDRESS", "192.0.2.1"))
    assert [t for t, _ in module.sent] == ["MALICIOUS_IPADDR", "BLACKLISTED_IPADDR"]
    module = scan(sfp_isc, lambda url: bad, ("IP_ADDRESS", "192.0.2.1"))
    assert outcome("sfp_isc", module)["reason"] in ("rate-limited", "timed-out")


@pytest.mark.parametrize("bad", [ok(""), ok("<html>busy</html>"), ok({"error": True, "reason": "RateLimited", "message": "rate limit"}), NOBODY])
def test_an_empty_answer_of_ipapi_is_asked_for_again(bad, monkeypatch):
    monkeypatch.setattr("modules.sfp_ipapico_modern.time.sleep", lambda s: None)
    answers = [bad, bad]
    module = scan(sfp_ipapico_modern, lambda url: answers.pop(0) if answers else ok({"country": "AU", "city": "Perth"}),
                  ("IP_ADDRESS", "192.0.2.1"), cacheperiod=0)
    assert ("GEOINFO", "Perth, AU") in module.sent, module.lines
    module = scan(sfp_ipapico_modern, lambda url: bad, ("IP_ADDRESS", "192.0.2.1"), cacheperiod=0)
    assert outcome("sfp_ipapico_modern", module)["state"] == "partial"


def test_tiktok_tells_no_such_name_from_no_answer(monkeypatch):
    monkeypatch.setattr("modules.sfp_tiktok_osint.time.sleep", lambda s: None)
    module = scan(sfp_tiktok_osint, lambda url: ok('{"webapp.user-detail":{"statusCode":10221}}'), ("USERNAME", "patexample"))
    assert not module.sent and outcome("sfp_tiktok_osint", module)["state"] == "ran"
    module = scan(sfp_tiktok_osint, lambda url: ok("<html>Please wait...</html>"), ("USERNAME", "patexample"))
    assert not module.sent and outcome("sfp_tiktok_osint", module)["state"] == "partial"


def _apilayer_error(code, kind):
    return ok({"success": False, "error": {"code": code, "type": kind, "info": f"said {kind}"}})


@pytest.mark.parametrize("cls, event", [(sfp_ipstack, ("IP_ADDRESS", "192.0.2.1")), (sfp_ipapicom, ("IP_ADDRESS", "192.0.2.1")),
                                        (sfp_numverify, ("PHONE_NUMBER", "+61491570156"))])
@pytest.mark.parametrize("code, kind, state, reason", [
    (101, "invalid_access_key", "stopped", "key-refused"), (104, "usage_limit_reached", "stopped", "quota"),
    (429, "rate_limit_reached", "partial", "rate-limited"),
])
def test_the_error_code_says_whether_the_key_or_a_limit_is_the_reason(cls, event, code, kind, state, reason, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s, wait=threading.Event(): wait.wait(min(s, 0.01)))
    monkeypatch.setattr("spiderfoot.plugins.apilayer.AGAIN_AFTER", 0.05)
    module = scan(cls, lambda url: _apilayer_error(code, kind), event, api_key="k" * 32)
    ended = outcome(cls.__name__, module)
    assert (ended["state"], ended["reason"]) == (state, reason), module.lines


def test_ipstack_goes_on_after_an_error_about_one_address_and_after_a_passing_limit(monkeypatch):
    monkeypatch.setattr("spiderfoot.plugins.apilayer.AGAIN_AFTER", 0.05)
    answers = [_apilayer_error(106, "invalid_ip_address"), _apilayer_error(429, "rate_limit_reached")]
    module = scan(sfp_ipstack, lambda url: answers.pop(0) if answers else ok({"country_name": "Australia"}),
                  ("IP_ADDRESS", "192.0.2.1"), ("IP_ADDRESS", "192.0.2.2"), api_key="k" * 32)
    assert module.sent == [("GEOINFO", "Australia")] and not module.errorState


def test_a_site_that_never_gives_anything_of_use_does_not_hold_up_the_scan(monkeypatch):
    monkeypatch.setattr("modules.sfp_tiktok_osint.time.sleep", lambda s: None)
    monkeypatch.setattr(sfp_tiktok_osint, "LATE_MISSES", 5)
    asked = []
    module = scan(sfp_tiktok_osint, lambda url: asked.append(url) or ok("<html>Please wait...</html>"),
                  *(("USERNAME", f"patexample{n}") for n in range(30)))
    assert 60 <= len(asked) <= 70                   # each name once more, a few of them oftener; not four times each
    assert outcome("sfp_tiktok_osint", module)["detail"].startswith("30 result(s) could not be checked")
