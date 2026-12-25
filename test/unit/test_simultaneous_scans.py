"""Scans that run at the same time share rate limits, a DNS server and files (docs/design/simultaneous-scans.md)."""
from __future__ import annotations

import inspect
import os
import queue
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import dns.exception
import dns.message
import dns.nameserver
import dns.rdatatype
import dns.resolver
import pytest

from modules.sfp_cleanbrowsing import sfp_cleanbrowsing
from modules.sfp_customfeed import sfp_customfeed
from modules.sfp_dnscommonsrv import sfp_dnscommonsrv
from modules.sfp_dnsraw import sfp_dnsraw
from spiderfoot import SpiderFoot, SpiderFootEvent
from spiderfoot.dns_service import server as dns_server
from spiderfoot.module_type import ReachOut
from spiderfoot.plugins import shared_rate
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin
from spiderfoot.scan import child_processes
from spiderfoot.sflib import dns_retry, helpers, network, provider_dns

CFG = {"_useragent": "SpiderFoot", "_fetchtimeout": 5, "__logging": False}
URL = "https://api.example.com/v1"


def _res(code, headers=None):
    return {"code": str(code), "content": "{}", "headers": headers or {}, "realurl": "", "status": ""}


class _Keyed(SpiderFootModernPlugin):
    meta = {"name": "Example", "dataSource": {"name": "Example API"}}
    opts = {"api_key": ""}


def _plugin(answers, cls=_Keyed, key="KEY"):
    """A module whose requests get ``answers`` in turn, then 200. ``sent`` and ``pauses`` record what it did."""
    plugin = cls()
    plugin.__name__ = "sfp_example"
    plugin.setup(SpiderFoot(CFG), dict(CFG, api_key=key))
    plugin.sent, plugin.pauses, plugin.logged = [], [], []
    left = list(answers)

    def fetch(url, *a, **kw):
        plugin.sent.append(url)
        return left.pop(0) if left else _res(200)
    plugin.sf.fetchUrl = fetch
    plugin._pause = lambda seconds: plugin.pauses.append(round(seconds)) or True
    plugin.error = plugin.info = lambda text, *a, **kw: plugin.logged.append(text)
    return plugin


@pytest.fixture()
def waits(monkeypatch):
    monkeypatch.setattr(SpiderFootModernPlugin, "RATE_LIMIT_WAITS", (20, 65))


# ------------------------------------------------------------------------------------------------ rate limits

def test_a_short_rate_limit_is_waited_out_and_the_answer_kept(waits):
    plugin = _plugin([_res(429)])
    assert plugin.fetch_url(URL)["code"] == "200"
    assert len(plugin.sent) == 2 and plugin.pauses == [20]
    assert not plugin.errorState and "asking again in 20 seconds" in plugin.logged[0]


def test_the_provider_s_own_wait_is_used(waits):
    plugin = _plugin([_res(429, {"Retry-After": "7"})])
    assert plugin.fetch_url(URL)["code"] == "200"
    assert plugin.pauses == [7]


def test_a_limit_that_outlasts_the_tries_still_trips_the_quota_guard(waits):
    plugin = _plugin([_res(429)] * 9)
    plugin.fetch_url(URL)
    assert len(plugin.sent) == 3
    assert plugin.errorState
    plugin.fetch_url(URL)
    assert len(plugin.sent) == 3                            # blocked: a used-up quota is not asked again


def test_a_long_wait_is_a_used_up_quota_and_is_not_tried_again(waits):
    plugin = _plugin([_res(429, {"Retry-After": "7200"})] * 3)
    plugin.fetch_url(URL)
    assert len(plugin.sent) == 1 and plugin.errorState


def test_a_module_that_visits_many_sites_does_not_wait(waits):
    plugin = _plugin([_res(429)], key="")
    assert not plugin._shares_rate()
    assert plugin.fetch_url(URL)["code"] == "429"
    assert plugin.pauses == []


def test_a_keyless_module_that_asks_one_service_waits():
    module = _plugin([], key="")
    module.module_type = type("T", (), {"service": type("S", (), {"reach_out": ReachOut.ONE})})
    assert module._shares_rate()


def test_nothing_is_sent_after_a_stop():
    plugin = _plugin([])
    plugin._stopScanning = True
    assert plugin.fetch_url(URL)["status"] == "scan-stopped"
    assert plugin.sent == []


def test_a_stop_ends_the_wait_for_a_rate_limit(waits):
    plugin = _plugin([_res(429, {"Retry-After": "60"})])
    del plugin._pause
    threading.Timer(0.3, setattr, (plugin, "_stopScanning", True)).start()
    began = time.monotonic()
    assert plugin.fetch_url(URL)["code"] == "429"
    assert time.monotonic() - began < 5 and len(plugin.sent) == 1


def test_requests_take_turns_with_the_gap_a_module_asks_for():
    waits = [shared_rate.turn("vt.example", 15) for _ in range(3)]
    assert [round(w) for w in waits] == [0, 15, 30]
    assert shared_rate.turn("other.example") == 0


def test_a_complaint_slows_every_later_request_and_a_second_one_slows_them_more():
    shared_rate.limited("a.example", 10)
    assert [round(shared_rate.turn("a.example"), 1) for _ in range(2)] == [10.0, 10.5]
    shared_rate.limited("a.example", 10)
    first, second = shared_rate.turn("a.example"), shared_rate.turn("a.example")
    assert round(second - first, 1) == 1.0


def _paces_over_time(monkeypatch, host):
    """The gap between two requests to ``host`` 1, 9 and 11 minutes after a refusal, with a request every second."""
    now = [time.time()]
    monkeypatch.setattr(shared_rate.time, "time", lambda: now[0])
    shared_rate.limited(host, 1, 1.0, 1.0)
    gaps = {}
    for second in range(1, 11 * 60 + 1):
        now[0] += 1
        wait = shared_rate.turn(host)
        if second in (60, 540, 660):
            gaps[second // 60] = round(shared_rate.turn(host) - wait, 1)
    return gaps


def test_the_slower_pace_ends_ten_minutes_after_the_last_refusal(monkeypatch):
    """Each request used to renew it, so a tool that never stopped asking stayed at one request a second for good."""
    assert _paces_over_time(monkeypatch, "busy.example") == {1: 1.0, 9: 1.0, 11: 0.0}
    shared_rate.limited("busy.example", 1, 0.25, 1.0)
    first, second = shared_rate.turn("busy.example"), shared_rate.turn("busy.example")
    assert round(second - first, 2) == 0.25             # and the next refusal starts again at the first gap


@pytest.mark.skipif(not os.environ.get("SF_TEST_REDIS_URL"), reason="needs a Redis server (SF_TEST_REDIS_URL)")
def test_the_slower_pace_ends_in_redis_too(monkeypatch):
    monkeypatch.setenv("SF_REDIS_URL", os.environ["SF_TEST_REDIS_URL"])
    host = f"slow-{os.getpid()}-{time.time()}.example"
    assert _paces_over_time(monkeypatch, host) == {1: 1.0, 9: 1.0, 11: 0.0}


@pytest.mark.skipif(not os.environ.get("SF_TEST_REDIS_URL"), reason="needs a Redis server (SF_TEST_REDIS_URL)")
def test_two_processes_share_the_turns(monkeypatch):
    monkeypatch.undo()
    url = os.environ["SF_TEST_REDIS_URL"]
    host = f"{os.getpid()}-{time.time()}.example"
    code = ("from spiderfoot.plugins import shared_rate as s\n"
            f"print(*[s.turn({host!r}, 2.0) for _ in range(10)])")
    runs = [subprocess.Popen([sys.executable, "-c", code], env={**os.environ, "SF_REDIS_URL": url}, stdout=subprocess.PIPE,
                             text=True) for _ in range(2)]
    waits = sorted(float(w) for run in runs for w in run.communicate(timeout=60)[0].split())
    assert len(waits) == 20 and waits[-1] > 35              # 20 requests, 2 s apart: no turn was taken twice


# ------------------------------------------------------------------------------------------------ DNS

class _Lookup:
    def __init__(self, *results):
        self.results, self.calls = list(results), 0

    def __call__(self, *a, **kw):
        self.calls += 1
        result = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(result, BaseException):
            raise result
        return result


def test_a_lookup_without_an_answer_is_tried_again(monkeypatch):
    monkeypatch.setattr(dns_retry, "PAUSES", (0, 0))
    lookup = _Lookup(dns.exception.Timeout(), dns.exception.Timeout(), "192.0.2.1")
    assert dns_retry.ask("a.example", lookup) == "192.0.2.1"
    assert dns_retry.unanswered() == []


def test_a_name_that_does_not_exist_is_an_answer(monkeypatch):
    monkeypatch.setattr(dns_retry, "PAUSES", (0, 0))
    for error in (dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer(response=dns.message.make_query("a.example", "A")),
                  socket.gaierror(socket.EAI_NONAME, "unknown"), socket.herror(1, "unknown host")):
        lookup = _Lookup(error)
        with pytest.raises(type(error)):
            dns_retry.ask("a.example", lookup)
        assert lookup.calls == 1
    assert dns_retry.unanswered() == []


def test_a_name_that_never_got_an_answer_is_listed_and_not_waited_for_again(monkeypatch):
    monkeypatch.setattr(dns_retry, "PAUSES", (0, 0))
    lookup = _Lookup(socket.gaierror(socket.EAI_AGAIN, "try again"))
    for calls in (3, 4):
        with pytest.raises(socket.gaierror):
            dns_retry.ask("a.example", lookup)
        assert lookup.calls == calls
    assert dns_retry.unanswered() == ["a.example"]


def test_a_busy_dns_server_does_not_make_a_host_disappear(monkeypatch):
    monkeypatch.setattr(dns_retry, "PAUSES", (0, 0))
    answer = [type("A", (), {"address": "192.0.2.7"})()]
    monkeypatch.setattr(dns.resolver, "resolve", _Lookup(dns.exception.Timeout(), answer))
    assert network.resolveHost("busy.example") == ["192.0.2.7"]


def test_the_dns_server_has_room_for_two_scans():
    from spiderfoot.sflib import name_lookup
    assert dns_server.WORKERS >= 2 * name_lookup.MAX_LOOKUPS + 16


def _filter(monkeypatch, dead):
    """A provider whose servers in ``dead`` never answer. Returns (resolver, addresses asked)."""
    asked = []

    def query(self, request, *a, **kw):
        asked.append(self.address)
        if self.address in dead:
            raise dns.exception.Timeout()
        reply = dns.message.make_response(request)
        reply.answer.append(dns.rrset.from_text(request.question[0].name, 60, "IN", "A", "192.0.2.9"))
        return dns.message.from_wire(reply.to_wire())
    monkeypatch.setattr(dns.nameserver.DoTNameserver, "query", query)
    return provider_dns.provider_resolver([("192.0.2.1", "x.example"), ("192.0.2.2", "x.example")], timeout=0.2), asked


def test_a_dead_filter_server_is_skipped_and_the_other_one_used(monkeypatch):
    res, asked = _filter(monkeypatch, dead={"192.0.2.1"})
    for _ in range(5):
        assert [r.address for r in res.resolve("a.example", "A")] == ["192.0.2.9"]
    assert asked.count("192.0.2.2") == 5 and asked.count("192.0.2.1") <= 2
    first = asked.count("192.0.2.1")
    provider_dns.reset_silent()
    res.resolve("a.example", "A")
    assert asked.count("192.0.2.1") > first                 # a new scan asks it again


def test_two_dead_filter_servers_cost_no_time_after_the_first_names(monkeypatch):
    res, asked = _filter(monkeypatch, dead={"192.0.2.1", "192.0.2.2"})
    for _ in range(2):
        with pytest.raises(dns.exception.Timeout):
            res.resolve("a.example", "A")
    before = len(asked)
    with pytest.raises(dns.exception.Timeout):
        res.resolve("b.example", "A")
    assert len(asked) == before


# ------------------------------------------------------------------------------------------------ files

def test_a_reader_never_sees_half_a_cache_file(tmp_path):
    path = str(tmp_path / "list")
    whole = {"a" * 300_000, "b" * 300_000}
    helpers.write_whole(path, "a" * 300_000)
    done = threading.Event()

    def write():
        while not done.is_set():
            for text in whole:
                helpers.write_whole(path, text)
    writer = threading.Thread(target=write)
    writer.start()
    try:
        for _ in range(200):
            with open(path, encoding="utf-8") as f:
                assert f.read() in whole
    finally:
        done.set()
        writer.join()
    assert os.listdir(tmp_path) == ["list"]


# ------------------------------------------------------------------------------------------------ stopping

@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs /proc")
def test_the_tools_a_scan_started_are_ended_with_their_children():
    mine = subprocess.Popen(["sleep", "60"])
    try:
        before = child_processes.running()
        tool = subprocess.Popen(["sh", "-c", "sleep 60 & wait"])
        time.sleep(0.3)
        assert child_processes.end_all(besides=before) == 2
        assert tool.wait(5) != 0
        assert mine.poll() is None                          # started before the scan: not the scan's
    finally:
        mine.kill()
        mine.wait()


def test_a_module_counts_as_running_until_its_event_is_handled():
    plugin = _plugin([])
    plugin._enable_metrics = True
    plugin.sharedThreadPool = type("Pool", (), {"countQueuedTasks": lambda self, name: 0})()
    plugin.incomingEventQueue = queue.Queue()
    plugin.incomingEventQueue.put("event")
    assert not plugin.running                               # waiting events are counted by the scanner itself
    plugin.incomingEventQueue.get()
    assert plugin.running                                   # taken, but not marked busy yet
    plugin.incomingEventQueue.task_done()
    assert not plugin.running


# ------------------------------------------------------------------------------------------------ modules

def _module(cls, **opts):
    module = cls()
    module.__name__ = cls.__name__
    module.setup(SpiderFoot(CFG), {**CFG, **opts})
    module.errors, module.infos, module.found = [], [], []
    module.error = lambda text, *a, **kw: module.errors.append(text)
    module.info = module.warning = lambda text, *a, **kw: module.infos.append(text)
    module.notifyListeners = module.found.append
    return module


def _event(kind, data):
    return SpiderFootEvent(kind, data, "sfp_test", SpiderFootEvent("ROOT", data, "", ""))


def test_cleanbrowsing_says_which_names_were_not_checked(monkeypatch):
    module = _module(sfp_cleanbrowsing)
    monkeypatch.setattr("modules.sfp_cleanbrowsing.provider_verdict", lambda res, name: provider_dns.UNKNOWN)
    for name in ("a.example", "b.example"):
        module.queryFamilyDNS(name)
    assert len(module.errors) == 1 and "a.example was not checked" in module.errors[0]
    module.finish()
    module.finish()
    assert module.infos == ["Not checked because CleanBrowsing did not answer: 2 name(s) by the Family filter"]


def test_cleanbrowsing_does_not_wait_for_the_same_silent_server_at_every_name(monkeypatch):
    """Seen in a Passive Only scan: 20 seconds a name for hundreds of names. One filter was silent, and the first server of
    the two others too."""
    asked = []

    def query(self, request, *a, **kw):
        asked.append(self.address)
        if self.address in ("185.228.168.168", "185.228.169.168", "185.228.168.10", "185.228.168.9"):
            time.sleep(0.2)
            raise dns.exception.Timeout()
        reply = dns.message.make_response(request)
        reply.answer.append(dns.rrset.from_text(request.question[0].name, 60, "IN", "A", "192.0.2.9"))
        return dns.message.from_wire(reply.to_wire())
    monkeypatch.setattr(dns.nameserver.DoTNameserver, "query", query)
    monkeypatch.setattr("modules.sfp_cleanbrowsing.provider_resolver", lambda servers: provider_dns.provider_resolver(servers, 0.2))
    module = _module(sfp_cleanbrowsing)
    module.resolve_host = lambda name: ["192.0.2.9"]
    start = time.monotonic()
    for n in range(100):
        module.handleEvent(_event("INTERNET_NAME", f"host{n}.example"))
    assert time.monotonic() - start < 5                     # one after the other it was 0.8 seconds a name: 80
    assert asked.count("185.228.168.10") == asked.count("185.228.168.9") == 1       # the quick server is asked first now
    assert asked.count("185.228.169.11") == asked.count("185.228.169.9") == 100
    assert len(module.unanswered["Family"]) == 100 and not module.unanswered["Adult"] and not module.unanswered["Security"]


def test_cleanbrowsing_asks_the_provider_s_two_family_servers(monkeypatch):
    module = _module(sfp_cleanbrowsing)
    seen = []
    monkeypatch.setattr("modules.sfp_cleanbrowsing.provider_resolver", lambda servers: seen.extend(a for a, _ in servers))
    monkeypatch.setattr("modules.sfp_cleanbrowsing.provider_verdict", lambda res, name: "allowed")
    module.queryFamilyDNS("a.example")
    assert seen == ["185.228.168.168", "185.228.169.168"]


def test_common_srv_records_are_asked_for_the_way_the_dns_library_takes_it(monkeypatch):
    """The lookup used an argument the library does not have, so every one failed and the module found nothing."""
    module = _module(sfp_dnscommonsrv)
    calls = []

    class Resolver:
        def resolve(self, *args, **kwargs):
            inspect.signature(dns.resolver.Resolver.resolve).bind(self, *args, **kwargs)
            calls.append(args)
            raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr("modules.sfp_dnscommonsrv.scan_resolver", lambda *a, **kw: Resolver())
    monkeypatch.setattr(module, "getTarget", lambda: type("T", (), {"matches": lambda *a, **kw: True})())
    module.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert calls and calls[0][1] == "SRV"


def test_a_name_that_does_not_exist_is_no_error_for_the_raw_dns_module(monkeypatch):
    module = _module(sfp_dnsraw)
    lookup = _Lookup(dns.resolver.NXDOMAIN())
    monkeypatch.setattr("modules.sfp_dnsraw.scan_resolver", lambda **kw: type("R", (), {"resolve": lookup})())
    module.handleEvent(_event("INTERNET_NAME", "gone.example"))
    assert module.errors == [] and lookup.calls == 1


def test_no_custom_feed_is_no_error():
    module = _module(sfp_customfeed, url="")
    module.handleEvent(_event("INTERNET_NAME", "www.example"))
    assert module.errors == [] and len(module.infos) == 1


# ------------------------------------------------------------------------------------------------ expected time

def test_the_expected_time_is_said_once_and_the_scan_goes_on():
    from spiderfoot.scan.scanner import SpiderFootScanner
    scan = SpiderFootScanner.__new__(SpiderFootScanner)
    said = []
    scan._SpiderFootScanner__sf = type("S", (), {"status": staticmethod(said.append)})
    scan._SpiderFootScanner__config = {"_expected_minutes": 30}
    scan._SpiderFootScanner__expectedTimeNoted = False
    scan._SpiderFootScanner__scanStartTime = time.time() - 29 * 60
    scan._noteExpectedTime()
    assert said == []
    scan._SpiderFootScanner__scanStartTime = time.time() - 31 * 60
    scan._noteExpectedTime()
    scan._noteExpectedTime()
    assert len(said) == 1 and "30 minutes" in said[0]
