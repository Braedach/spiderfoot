"""Looking up many guessed names at once without losing any.

DNSTwist and TLD Searcher each ask for thousands of made-up names. A lookup that fails says nothing about the name, so it
must neither count as "does not exist" nor as a finding, and both modules run at the same time against the same DNS
server. Everything here therefore shares one limit on open lookups, tries failed names again more slowly, and reports a
name that still has no answer as None.
"""
from __future__ import annotations

import logging
import random
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.name
import dns.resolver

from .. import tuning
from .dns_override import scan_resolver

log = logging.getLogger(__name__)

MAX_LOOKUPS = 32                # open lookups for the whole process: sf-dns answers 32 at a time
LOOKUP_SECONDS = 5.0            # one query
RETRY_LOOKUPS = 8               # open lookups while names that failed are tried again
RETRY_PAUSES = (5.0, 20.0)      # seconds to wait before each new try, so a busy DNS server can recover
PROGRESS_SECONDS = 60.0
FEWEST_LOOKUPS = 4              # open lookups never drop below this
JUDGED = 100                    # lookups that are looked at together
TOO_MANY_FAILED = 0.2           # share of them that halves the number of open lookups
FEW_FAILED = 0.02               # share under which it grows again
GROWS_BY = 4



class _Gate:
    """At most ``limit`` lookups at a time; the limit falls while many fail and comes back when few do."""

    def __init__(self) -> None:
        self.changed = threading.Condition()
        self.reset()

    def reset(self) -> None:
        self.limit, self.open, self.seen, self.failed = MAX_LOOKUPS, 0, 0, 0

    def __enter__(self) -> None:
        with self.changed:
            while self.open >= self.limit:
                self.changed.wait(1.0)
            self.open += 1

    def __exit__(self, kind, value, trace) -> None:
        with self.changed:
            self.open -= 1
            self.seen += 1
            # a name that does not exist is an answer; only no usable answer counts as a failure
            if kind is not None and not issubclass(kind, _ANSWERS):
                self.failed += 1
            if self.seen >= JUDGED:
                before = self.limit
                if self.failed > self.seen * TOO_MANY_FAILED:
                    self.limit = max(FEWEST_LOOKUPS, self.limit // 2)
                elif self.failed < self.seen * FEW_FAILED:
                    self.limit = min(MAX_LOOKUPS, self.limit + GROWS_BY)
                if self.limit < before:
                    log.warning("%d of %d DNS lookups failed: %d at a time now", self.failed, self.seen, self.limit)
                    tuning.note(f"{self.failed} of {self.seen} DNS lookups failed: {self.limit} open at a time.")
                self.seen = self.failed = 0
            self.changed.notify_all()


_ANSWERS = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.name.LabelTooLong, dns.name.NameTooLong,
            dns.name.EmptyLabel, dns.name.IDNAException)
_gate = _Gate()


def open_lookups() -> int:
    """How many lookups may be open now."""
    return _gate.limit
_wildcards: dict[str, frozenset[str]] = {}


class LookupFailed(Exception):
    """The DNS server gave no usable answer, so nothing is known about the name."""


def _ask(resolver: dns.resolver.Resolver, name: str, rdtype: str) -> list[str] | None:
    """The records of a name: [] when it has none of this type, None when the name does not exist."""
    with _gate:
        try:
            return [r.to_text() for r in resolver.resolve(name, rdtype, search=False)]
        except (dns.resolver.NXDOMAIN, dns.name.LabelTooLong, dns.name.NameTooLong, dns.name.EmptyLabel,
                dns.name.IDNAException):
            return None                 # no such name, or none that could exist
        except dns.resolver.NoAnswer:
            return []
        except Exception as e:
            raise LookupFailed(f"{name} {rdtype}: {type(e).__name__}: {e}") from e


def addresses(resolver: dns.resolver.Resolver, name: str) -> frozenset[str]:
    """The IPv4 addresses of a name, or its IPv6 addresses when it has no IPv4 one."""
    v4 = _ask(resolver, name, "A")
    if v4 is None:
        return frozenset()
    return frozenset(v4 or _ask(resolver, name, "AAAA") or ())


def is_registered(resolver: dns.resolver.Resolver, name: str) -> bool:
    """True when the name has name servers of its own, or an address."""
    servers = _ask(resolver, name, "NS")
    if servers is None:
        return False
    return bool(servers or addresses(resolver, name))


def new_resolver() -> dns.resolver.Resolver:
    """A resolver that asks what the scan's own lookups ask, once per query."""
    return scan_resolver(timeout=LOOKUP_SECONDS)


def check_names(names: Iterable[str], check: Callable[[dns.resolver.Resolver, str], Any], *, seconds: float,
                stop: Callable[[], bool] = lambda: False, threads: int = MAX_LOOKUPS,
                progress: Callable[[int, int], None] | None = None,
                slowed: Callable[[int], None] | None = None) -> dict[str, Any]:
    """Run ``check`` on every name. The value is None for a name without an answer when the tries or ``seconds`` ran out.

    ``slowed`` is called with the number of lookups open at a time when failures have lowered it.
    ``progress`` is called with (names looked up, all names) about once a minute during the first round.
    """
    answers: dict[str, Any] = dict.fromkeys(names)
    started = time.monotonic()
    deadline = started + seconds
    resolver = new_resolver()
    lock = threading.Lock()
    done, reported = 0, started

    def one(name: str) -> None:
        nonlocal done, reported
        if stop() or time.monotonic() >= deadline:
            return
        try:
            answers[name] = check(resolver, name)
        except LookupFailed as e:
            log.debug("Lookup failed: %s", e)
        with lock:
            done += 1
            due = progress is not None and time.monotonic() - reported >= PROGRESS_SECONDS
            if due:
                reported = time.monotonic()
            count = done
        if due:
            progress(count, len(answers))

    def run(todo: list[str], workers: int) -> None:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, MAX_LOOKUPS)), thread_name_prefix="name-lookup") as pool:
            list(pool.map(one, todo))

    run(list(answers), threads)
    if slowed is not None and open_lookups() < MAX_LOOKUPS:
        slowed(open_lookups())
    progress = None
    for pause in RETRY_PAUSES:
        failed = [name for name, answer in answers.items() if answer is None]
        resume = time.monotonic() + pause
        if not failed or resume >= deadline:
            break
        while time.monotonic() < resume and not stop():
            time.sleep(min(0.5, max(0.0, resume - time.monotonic())))
        run(failed, min(threads, RETRY_LOOKUPS))
    return answers


def wildcard_addresses(domain: str) -> frozenset[str] | None:
    """The addresses a domain gives for a name that nobody made up: empty when it has no wildcard, None when unknown.

    Certain answers are kept for the life of the process; a failed lookup is not, because it says nothing.
    """
    if not domain:
        return frozenset()
    if domain in _wildcards:
        return _wildcards[domain]
    resolver = new_resolver()
    for _ in range(2):
        name = "".join(random.SystemRandom().choices("bcdfghjklmnpqrstvwxyz3456789", k=16)) + "." + domain
        try:
            _wildcards[domain] = addresses(resolver, name)
            return _wildcards[domain]
        except LookupFailed as e:
            log.debug("Wildcard check failed: %s", e)
    return None
