"""Asking again when a DNS lookup gets no answer, and remembering which names never got one.

No answer says nothing about a name. The modules' lookups used to return it as "does not resolve", so a DNS server that
was busy with another scan made real hosts disappear from the results without a word.
"""
from __future__ import annotations

import errno
import logging
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import dns.exception
import dns.name
import dns.resolver

log = logging.getLogger("spiderfoot.dns_retry")

PAUSES = (1.0, 5.0)         # seconds before each new try
REMEMBER_SECONDS = 60.0     # a name that got no answer is not asked again within this time
MAX_LISTED = 1000
CHECK_PAUSES = (5.0, 15.0, 30.0)   # seconds before each new try of a scan's start check

# These are answers: the name does not exist, has no such record, or could not exist
_ANSWERS = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.name.LabelTooLong, dns.name.NameTooLong,
            dns.name.EmptyLabel, dns.name.IDNAException, dns.exception.SyntaxError, UnicodeError)
_NO_SUCH_NAME = {getattr(socket, n) for n in ("EAI_NONAME", "EAI_NODATA", "EAI_FAMILY", "EAI_ADDRFAMILY") if hasattr(socket, n)}

_lock = threading.Lock()
_unanswered: dict[str, float] = {}      # name -> when it was last given up
_here = threading.local()               # what the lookups on this thread met, while a module handles an event


def watch() -> tuple[set[str], set[str]]:
    """Start noting this thread's lookups: (names that got no answer, names that got one), filled until ``unwatch()``."""
    _here.seen = (set(), set())
    return _here.seen


def unwatch() -> None:
    _here.seen = None


def no_answer(error: BaseException) -> bool:
    """True when the lookup failed, False when the error is itself an answer about the name."""
    if isinstance(error, _ANSWERS):
        return False
    if isinstance(error, socket.gaierror):
        return error.errno not in _NO_SUCH_NAME
    if isinstance(error, socket.herror):
        return error.errno == 2             # TRY_AGAIN; 1 is HOST_NOT_FOUND, 4 is NO_DATA
    if isinstance(error, OSError):
        return error.errno != errno.EINVAL
    return isinstance(error, dns.exception.DNSException)


def start_check(check: Callable[[], str | None], say: Callable[[str], None]) -> str | None:
    """A scan's start check, tried again before it stops the scan. ``check`` returns None, or why it failed.

    One lost connection to a busy DNS server must not fail a whole scan. Returns None, or the last reason.
    """
    tries = len(CHECK_PAUSES) + 1
    for number, pause in enumerate((*CHECK_PAUSES, None), 1):
        problem = check()
        if problem is None or pause is None:
            return problem
        say(f"DNS check {number} of {tries} failed ({problem}); trying again in {pause:g} seconds.")
        time.sleep(pause)


def ask(name: str, lookup: Callable[[], Any]) -> Any:
    """The result of ``lookup``, tried again while it gets no answer. Raises its last error."""
    with _lock:
        since = _unanswered.get(name)
    pauses = () if since is not None and time.monotonic() - since < REMEMBER_SECONDS else PAUSES
    for pause in (*pauses, None):
        try:
            found = lookup()
        except Exception as e:
            if not no_answer(e):
                _answered(name)
                raise
            if pause is None:
                _note(name, 0)
                with _lock:
                    if len(_unanswered) < MAX_LISTED or name in _unanswered:
                        _unanswered[name] = time.monotonic()
                raise
            log.debug("No answer for %s (%s); asking again in %gs", name, type(e).__name__, pause)
            time.sleep(pause)
        else:
            _answered(name)
            return found


def _note(name: str, which: int) -> None:
    seen = getattr(_here, "seen", None)
    if seen is not None:
        seen[which].add(str(name))


def _answered(name: str) -> None:
    _note(name, 1)
    if name in _unanswered:
        with _lock:
            _unanswered.pop(name, None)


def unanswered() -> list[str]:
    """The names that got no answer after every try, since ``reset()``."""
    with _lock:
        return sorted(_unanswered)


def reset() -> None:
    """Start a new list: called when a scan starts."""
    with _lock:
        _unanswered.clear()
