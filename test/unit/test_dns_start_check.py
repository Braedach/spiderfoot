"""A scan's start check of the DNS server is tried again before it fails the scan."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from spiderfoot.dns_service import resolver, server
from spiderfoot.scan.scanner import SpiderFootScanner
from spiderfoot.sflib import dns_retry


@pytest.fixture
def pauses(monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(dns_retry.time, "sleep", slept.append)
    return slept


def answers(*results):
    left = list(results)
    return lambda *a, **k: left.pop(0)


def test_a_first_answer_needs_no_second_try(pauses):
    said: list[str] = []
    assert dns_retry.start_check(answers(None), said.append) is None
    assert pauses == [] and said == []


def test_a_later_answer_passes_and_each_failure_is_said(pauses):
    said: list[str] = []
    assert dns_retry.start_check(answers("Timeout", "Timeout", None), said.append) is None
    assert pauses == [5.0, 15.0]
    assert said[0] == "DNS check 1 of 4 failed (Timeout); trying again in 5 seconds."
    assert len(said) == 2


def test_it_gives_up_after_four_tries_with_the_last_reason(pauses):
    assert dns_retry.start_check(answers("a", "b", "c", "d"), lambda _: None) == "d"
    assert pauses == [5.0, 15.0, 30.0]


def scanner(said, monkeypatch):
    monkeypatch.setenv("SF_DNS_SERVICE", "192.0.2.53")
    policy = SimpleNamespace(internal=False, set_public_resolver=lambda _: None)
    return SimpleNamespace(_SpiderFootScanner__sf=SimpleNamespace(status=said.append),
                           _SpiderFootScanner__scopePolicy=policy)


def test_the_scan_goes_on_when_the_server_answers_on_a_later_try(pauses, monkeypatch):
    said: list[str] = []
    monkeypatch.setattr(server, "check", answers(1, 0))
    monkeypatch.setattr(resolver, "check_upstream", answers("Timeout: x", None))
    SpiderFootScanner._useDnsService(scanner(said, monkeypatch), "192.0.2.1")
    assert pauses == [5.0, 5.0]
    assert said[-1].startswith("Names are resolved by 192.0.2.1")


@pytest.mark.parametrize("service, upstream, message", [
    ((1, 1, 1, 1), (), "does not answer"),
    ((0,), ("e", "e", "e", "Timeout: last"), "Timeout: last"),
])
def test_the_scan_still_stops_when_no_try_answers(pauses, monkeypatch, service, upstream, message):
    monkeypatch.setattr(server, "check", answers(*service))
    monkeypatch.setattr(resolver, "check_upstream", answers(*upstream))
    with pytest.raises(RuntimeError, match=message):
        SpiderFootScanner._useDnsService(scanner([], monkeypatch), "192.0.2.1")
    assert pauses == [5.0, 15.0, 30.0]
