"""Looking up many guessed names: no name is lost, and all modules share one limit."""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import dns.resolver
import pytest

from spiderfoot.sflib import name_lookup
from spiderfoot.sflib.network import checkDnsWildcard

NX, NO_DATA, SERVFAIL = dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers
SLOW = dns.resolver.LifetimeTimeout


class FakeDns:
    """Answers from a table of {(name, type): records or exception}; anything else does not exist."""

    def __init__(self, table=None, default=NX):
        self.table, self.default, self.asked = table or {}, default, []

    def resolve(self, name, rdtype, search=False):
        self.asked.append((name, rdtype))
        answer = self.table.get((name, rdtype), self.default)
        if isinstance(answer, list):
            return [SimpleNamespace(to_text=lambda r=r: r) for r in answer]
        raise answer


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(name_lookup, "RETRY_PAUSES", (0.0, 0.0))
    name_lookup._wildcards.clear()
    yield
    name_lookup._wildcards.clear()


def use(monkeypatch, server):
    monkeypatch.setattr(name_lookup, "new_resolver", lambda: server)
    return server


@pytest.mark.parametrize("table,expected", [
    ({("a.com", "NS"): ["ns1.a.com."]}, True),
    ({("a.com", "NS"): NO_DATA, ("a.com", "A"): ["192.0.2.1"]}, True),
    ({("a.com", "NS"): NO_DATA, ("a.com", "A"): NO_DATA, ("a.com", "AAAA"): ["2001:db8::1"]}, True),
    ({("a.com", "NS"): NO_DATA, ("a.com", "A"): NO_DATA, ("a.com", "AAAA"): NO_DATA}, False),
    ({}, False),
    ({("a.com", "NS"): dns.name.LabelTooLong}, False),
])
def test_is_registered(table, expected):
    assert name_lookup.is_registered(FakeDns(table), "a.com") is expected


@pytest.mark.parametrize("problem", [SERVFAIL, SLOW, OSError])
def test_a_failed_lookup_is_neither_yes_nor_no(problem):
    with pytest.raises(name_lookup.LookupFailed):
        name_lookup.is_registered(FakeDns(default=problem), "a.com")


def test_failed_names_are_tried_again_and_the_rest_stay_unknown(monkeypatch):
    server = use(monkeypatch, FakeDns({("up.com", "NS"): ["ns."], ("down.com", "NS"): SERVFAIL}))
    failures = iter([SLOW, SERVFAIL])
    real = server.resolve

    def flaky(name, rdtype, search=False):
        if name == "late.com":
            problem = next(failures, None)
            if problem:
                raise problem
            return real("up.com", rdtype)
        return real(name, rdtype)

    server.resolve = flaky
    answers = name_lookup.check_names(["up.com", "late.com", "down.com", "gone.com"], name_lookup.is_registered, seconds=30)
    assert answers == {"up.com": True, "late.com": True, "down.com": None, "gone.com": False}
    assert [n for n, _ in server.asked].count("gone.com") == 1


def test_names_there_was_no_time_for_are_unknown(monkeypatch):
    server = use(monkeypatch, FakeDns())
    assert name_lookup.check_names(["a.com", "b.com"], name_lookup.is_registered, seconds=0) == {"a.com": None, "b.com": None}
    assert not server.asked


def test_a_stopped_scan_asks_nothing_more(monkeypatch):
    server = use(monkeypatch, FakeDns())
    name_lookup.check_names(["a.com"] * 5, name_lookup.is_registered, seconds=30, stop=lambda: True)
    assert not server.asked


def test_two_modules_share_one_limit(monkeypatch):
    open_now, most, lock = 0, 0, threading.Lock()

    class Counting(FakeDns):
        def resolve(self, name, rdtype, search=False):
            nonlocal open_now, most
            with lock:
                open_now += 1
                most = max(most, open_now)
            time.sleep(0.002)
            with lock:
                open_now -= 1
            raise NX

    use(monkeypatch, Counting())
    runs = [threading.Thread(target=name_lookup.check_names, kwargs={
        "names": [f"{run}-{i}.com" for i in range(300)], "check": name_lookup.is_registered, "seconds": 30}) for run in "ab"]
    for run in runs:
        run.start()
    for run in runs:
        run.join()
    assert 16 < most <= name_lookup.MAX_LOOKUPS


def test_progress_is_reported_now_and_then(monkeypatch):
    use(monkeypatch, FakeDns())
    monkeypatch.setattr(name_lookup, "PROGRESS_SECONDS", 0.0)
    calls = []
    name_lookup.check_names(["a.com", "b.com"], name_lookup.is_registered, seconds=30, threads=1,
                            progress=lambda done, total: calls.append((done, total)))
    assert calls == [(1, 2), (2, 2)]


@pytest.mark.parametrize("table_type,records", [("A", ["192.0.2.1"]), ("AAAA", ["2001:db8::1"])])
def test_a_wildcard_is_seen_over_ipv4_and_ipv6_and_asked_once(monkeypatch, table_type, records):
    class Wild(FakeDns):
        def resolve(self, name, rdtype, search=False):
            self.table = {(name, "A"): NO_DATA, (name, table_type): records}
            return super().resolve(name, rdtype)

    server = use(monkeypatch, Wild())
    assert checkDnsWildcard("wild.se") is True
    asked = len(server.asked)
    assert checkDnsWildcard("wild.se") is True and len(server.asked) == asked


def test_a_failed_wildcard_check_is_not_remembered(monkeypatch):
    server = use(monkeypatch, FakeDns(default=SERVFAIL))
    assert name_lookup.wildcard_addresses("example.se") is None
    assert checkDnsWildcard("example.se") is False
    server.default = NX
    assert name_lookup.wildcard_addresses("example.se") == frozenset()
    assert checkDnsWildcard("") is False
