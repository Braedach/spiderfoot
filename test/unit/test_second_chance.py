"""A source that fails for a moment costs no results and does not switch its module off."""
from __future__ import annotations

import queue
import threading
import time
from unittest.mock import MagicMock

import pytest

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import shared_rate
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.plugins.second_chance import DOWN_STATUS
from spiderfoot.scan.module_outcomes import outcome
from spiderfoot.scan.scan_state_map import DB_STATUS_FINISHED


OK = {"code": "200", "content": "found", "headers": {}, "status": "OK"}
NOTHING = {"code": None, "content": None, "headers": None, "status": "Timeout"}


def answer(code, content="x"):
    return {"code": str(code), "content": content, "headers": {}, "status": ""}


class sfp_source(SpiderFootModernPlugin):  # noqa: N801
    """Asks one source about each name, the way most modules do: it notes the name first and stops on any other answer."""

    __name__ = "sfp_source"
    meta = {"name": "Source", "dataSource": {"name": "Source"}}
    opts = {}
    rate_limit_wait = True      # one source, as module_type says for most modules
    RATE_LIMIT_WAITS = (0.01,)
    RETRY_PAUSE = 0.01
    REST_SECONDS = (0.05, 0.05, 0.1)
    PATIENCE = 0.4
    hosts = ("api.example.com",)

    def watchedEvents(self):
        return ["INTERNET_NAME"]

    def handleEvent(self, event):
        if self.errorState or event.data in self.results:
            return
        self.results[event.data] = True
        self.handled.append(event.data)
        for host in self.hosts:
            res = self.fetch_url(f"https://{host}/{event.data}")
            if res["code"] != "200" or not res["content"]:
                self.error(f"Unexpected answer {res['code']}")
                self.errorState = True
                continue
            child = SpiderFootEvent("RAW_RIR_DATA", f"{host} {event.data}", "sfp_source", event)
            self.notifyListeners(child)
            self.notifyListeners(SpiderFootEvent("IP_ADDRESS", f"of {host} {event.data}", "sfp_source", child))


ROOT = SpiderFootEvent("ROOT", "example.com", "", None)


def name(text):
    return SpiderFootEvent("INTERNET_NAME", text, "sfp_dns", ROOT)


class Scan:
    """Runs a module's own worker thread, and ends like the scanner does: when it has nothing to do any more."""

    def __init__(self, fetch, cls=sfp_source, **attrs):
        self.module = mod = cls()
        for key, value in attrs.items():
            setattr(mod, key, value)
        mod.sf = MagicMock()
        mod.sf.fetchUrl = MagicMock(side_effect=lambda url, **_: dict(fetch(url)))
        mod.setup(mod.sf, {})
        mod.results, mod.handled, mod.errorState = mod.tempStorage(), [], False
        mod.sharedThreadPool = MagicMock(countQueuedTasks=lambda _: 0)
        mod.incomingEventQueue, mod.outgoingEventQueue = queue.Queue(), queue.Queue()
        self.thread = threading.Thread(target=mod.threadWorker, daemon=True)
        self.thread.start()

    def add(self, *names):
        for text in names:
            self.module.incomingEventQueue.put(name(text))
        return self

    def idle(self, limit=15):
        until = time.monotonic() + limit
        while not self.module.errorState and (self.module.running or not self.module.incomingEventQueue.empty()):
            assert time.monotonic() < until, "the scan does not end"
            time.sleep(0.005)
        return self

    def end(self):
        self.idle()
        self.module.incomingEventQueue.put(DB_STATUS_FINISHED)
        self.idle()
        self.module.incomingEventQueue.put(None)
        self.thread.join(5)
        return self

    @property
    def sent(self):
        return list(self.module.outgoingEventQueue.queue)

    @property
    def names(self):
        return sorted(e.data.split()[-1] for e in self.sent if e.eventType == "RAW_RIR_DATA")


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    shared_rate.reset()
    yield
    shared_rate.reset()


class Source:
    """Answers from a list first, then always the same."""

    def __init__(self, *first, then=OK):
        self.first, self.then, self.asked = list(first), then, []

    def __call__(self, url):
        self.asked.append(url.rsplit("/", 1)[-1])
        return self.first.pop(0) if self.first else self.then


def test_one_timeout_is_asked_again_at_once():
    source = Source(NOTHING)
    scan = Scan(source).add("a", "b").end()
    assert source.asked == ["a", "a", "b"]
    assert scan.names == ["a", "b"]
    assert outcome("sfp_source", scan.module)["state"] == "ran"


@pytest.mark.parametrize("bad", [NOTHING, answer(502), answer(503), answer(504), answer(522), answer(500), answer(200, "")])
def test_a_passing_failure_neither_loses_the_result_nor_stops_the_module(bad):
    source = Source(bad, bad)
    if bad["code"] in ("500", "200"):
        source = Source(bad)            # asked once, not twice: it may be about this one name
    scan = Scan(source).add("a", "b", "c").end()
    assert scan.names == ["a", "b", "c"]
    assert scan.module.errorState is False
    assert scan.module.handled == ["a", "b", "c", "a"]
    assert outcome("sfp_source", scan.module)["state"] == "ran"


@pytest.mark.parametrize("code", [401, 402, 403, 404])
def test_a_refusal_still_stops_the_module(code):
    source = Source(then=answer(code))
    scan = Scan(source).add("a", "b").end()
    assert source.asked == ["a"]
    assert scan.module.errorState is True


def test_a_used_up_quota_still_stops_the_module():
    source = Source(then={**answer(429), "headers": {"Retry-After": "86400"}})
    scan = Scan(source, quota_guard=True).add("a", "b").end()
    assert source.asked == ["a"]
    assert outcome("sfp_source", scan.module)["reason"] == "quota"


def test_a_quota_reached_right_after_a_failure_stops_the_module():
    source = Source(NOTHING, {**answer(429), "headers": {"Retry-After": "86400"}})
    scan = Scan(source, quota_guard=True, hosts=("api.example.com",)).add("a", "b").end()
    assert outcome("sfp_source", scan.module)["reason"] == "quota"


def test_a_service_that_is_down_is_left_alone_and_every_name_is_asked_later():
    up_again = time.monotonic() + 0.2
    asked = []

    def fetch(url):
        asked.append(url)
        return NOTHING if time.monotonic() < up_again else OK
    many = [f"n{i}" for i in range(200)]
    scan = Scan(fetch).add(*many).end()
    assert scan.names == sorted(many)
    assert len(asked) < 200 + 15            # not twice for each name while it was down
    assert outcome("sfp_source", scan.module)["state"] == "ran"


def test_a_dead_service_does_not_hold_the_scan_and_is_reported():
    source = Source(then=NOTHING)
    started = time.monotonic()
    scan = Scan(source).add(*[f"n{i}" for i in range(500)]).end()
    assert time.monotonic() - started < 3
    assert len(source.asked) < 15
    found = outcome("sfp_source", scan.module)
    assert (found["state"], found["reason"]) == ("partial", "timed-out")
    assert "500 result(s) could not be checked" in found["detail"]
    assert "500 result(s) were not checked" in scan.module._last_error


def test_one_name_that_always_fails_is_given_up_alone():
    scan = Scan(lambda url: NOTHING if url.endswith("/bad") else OK).add("a", "bad", "b").end()
    assert scan.names == ["a", "b"]
    assert "1 result(s) could not be checked" in outcome("sfp_source", scan.module)["detail"]


def test_what_was_found_the_first_time_is_not_reported_twice():
    failing = [True, True]

    def fetch(url):
        return NOTHING if "two" in url and failing and failing.pop() else OK
    scan = Scan(fetch, hosts=("one.example.com", "two.example.com")).add("a").end()
    assert sorted((e.eventType, e.data) for e in scan.sent) == [
        ("IP_ADDRESS", "of one.example.com a"), ("IP_ADDRESS", "of two.example.com a"),
        ("RAW_RIR_DATA", "one.example.com a"), ("RAW_RIR_DATA", "two.example.com a")]


def test_a_new_result_below_one_already_stored_hangs_on_the_stored_one():
    class deeper(sfp_source):  # noqa: N801
        def handleEvent(self, event):
            page = SpiderFootEvent("RAW_RIR_DATA", "page", "sfp_source", event)
            self.notifyListeners(page)
            if self.fetch_url("https://api.example.com/x")["code"] == "200":
                self.notifyListeners(SpiderFootEvent("IP_ADDRESS", "192.0.2.1", "sfp_source", page))
    scan = Scan(Source(NOTHING, NOTHING), deeper).add("a").end()
    page, address = scan.sent
    assert (page.eventType, address.eventType) == ("RAW_RIR_DATA", "IP_ADDRESS")
    assert address.sourceEventHash == page.hash


def test_a_module_that_trips_over_a_missing_answer_is_asked_again():
    class careless(sfp_source):  # noqa: N801
        def handleEvent(self, event):
            self.handled.append(event.data)
            text = self.fetch_url(f"https://api.example.com/{event.data}")["content"].upper()
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", f"{text} {event.data}", "sfp_source", event))
    scan = Scan(Source(*[NOTHING] * 6), careless, PATIENCE=5).add(*"abcdefgh").end()
    assert scan.names == list("abcdefgh")
    assert outcome("sfp_source", scan.module)["state"] == "ran"


class sfp_visitor(sfp_source):  # noqa: N801
    """Opens pages, like the web spider."""

    rate_limit_wait = False

    def handleEvent(self, event):
        self.fetch_url(f"https://{event.data}", timeout=5)


def test_a_page_that_does_not_come_is_asked_for_once_more_with_more_time():
    times = []
    scan = Scan(Source(NOTHING), sfp_visitor)
    fetch = scan.module.sf.fetchUrl.side_effect
    scan.module.sf.fetchUrl.side_effect = lambda url, **kw: (times.append(kw["timeout"]), fetch(url))[1]
    scan.add("www.example.com/a").end()
    assert times == [5, 20]


def test_a_site_that_is_gone_is_not_asked_twice_for_every_page():
    source = Source(then=NOTHING)
    Scan(source, sfp_visitor).add(*[f"www.example.com/{i}" for i in range(20)]).end()
    assert len(source.asked) == 21


def test_a_source_gets_time_to_answer_and_more_when_it_is_asked_again():
    times = []
    replies = [NOTHING, NOTHING]

    class quick(sfp_source):  # noqa: N801
        def handleEvent(self, event):
            self.fetch_url("https://api.example.com/", timeout=5)
    scan = Scan(lambda url: replies.pop() if replies else OK, quick)
    fetch = scan.module.sf.fetchUrl.side_effect
    scan.module.sf.fetchUrl.side_effect = lambda url, **kw: (times.append(kw["timeout"]), fetch(url))[1]
    scan.add("a").end()
    assert times == [30, 30, 60]


def test_a_second_host_is_still_asked_while_the_first_is_down():
    scan = Scan(lambda url: NOTHING if "one" in url else OK, hosts=("one.example.com", "two.example.com"))
    scan.add(*[f"n{i}" for i in range(50)]).end()
    assert scan.names == sorted(f"n{i}" for i in range(50))


def test_a_stopped_scan_does_not_wait():
    scan = Scan(Source(then=NOTHING), PATIENCE=60, REST_SECONDS=(30,)).add("a", "b")
    until = time.monotonic() + 5
    while not scan.module._down and time.monotonic() < until:
        time.sleep(0.01)
    assert scan.module.running
    scan.module._stopScanning = True
    scan.thread.join(5)
    assert not scan.thread.is_alive() and not scan.module.running


def test_outside_a_scan_nothing_is_repeated_and_the_module_stops_as_it_says():
    source = Source(then=NOTHING)
    module = sfp_source()
    module.sf = MagicMock()
    module.sf.fetchUrl = MagicMock(side_effect=lambda url, **_: source(url))
    module.results, module.handled = {}, []
    module.handleEvent(name("a"))
    assert source.asked == ["a"] and module.errorState is True


def test_a_held_back_request_says_so():
    module = sfp_source()
    module._handling = True
    for _ in range(2):
        module._note_answer("api.example.com", NOTHING, "timed-out")
    assert module.fetch_url("https://api.example.com/a")["status"] == DOWN_STATUS


def test_a_dns_filter_that_never_answers_is_named_in_the_ai_report(monkeypatch):
    from modules import sfp_cleanbrowsing as cb
    from spiderfoot.agents.report_checks import render_facts
    from spiderfoot.agents.report_digest import build_digest, render_digest

    class Silent(cb.sfp_cleanbrowsing):
        __name__ = "sfp_cleanbrowsing"
        RETRY_PAUSE, REST_SECONDS, PATIENCE = 0.01, (0.05, 0.05, 0.1), 0.4

        def resolve_host(self, name):
            return ["192.0.2.1"]

    monkeypatch.setattr(cb, "provider_verdict", lambda res, name: cb.UNKNOWN)
    scan = Scan(lambda url: OK, cls=Silent).add("a.example.com", "b.example.com").end()
    ended = outcome("sfp_cleanbrowsing", scan.module)
    assert (ended["state"], ended["reason"]) == ("partial", "unreachable")
    digest = build_digest([], target="example.com", target_type="INTERNET_NAME", outcomes=[ended])
    for text in (render_digest(digest), render_facts(digest)):
        assert "Service not reachable (1)" in text and "sfp_cleanbrowsing: checked in part; 2 result(s) could not be checked" in text


@pytest.mark.parametrize("done_meanwhile", [False, True])
def test_a_module_counts_as_running_in_the_instant_an_event_is_taken_to_be_asked_again(done_meanwhile):
    module = SpiderFootModernPlugin()
    module._start_second_chance()
    module.sharedThreadPool = MagicMock(countQueuedTasks=lambda _: 0)
    waiting = iter([False, done_meanwhile])         # taken by the worker, and perhaps put back before the next look

    def look():
        module._busy = not done_meanwhile           # the worker is faster than the scan's check
        return next(waiting)
    module._waits_to_ask_again = look
    assert module.running
