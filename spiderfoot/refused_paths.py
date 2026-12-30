"""Paths a web server refused while ffuf or gobuster were guessing them (docs/design/refused-paths.md).

A proxy or WAF that limits requests answers HTTP 429. Both tools count only the status codes they were told to report,
so a refused path looked like a path that does not exist. The refused paths are asked again, more slowly, and whatever
still has no answer is named. The limit is obeyed, never worked around.
"""
from __future__ import annotations

import threading
import time
import urllib.parse
from collections.abc import Callable

from spiderfoot import capacity


PAUSE = 10.0            # seconds before refused paths are asked again
LONGEST_PAUSE = 60.0    # the most a Retry-After is waited for at once
START_RATE = 20.0       # requests a second when not one got through, so nothing was measured
LOWEST_RATE = 2.0
ROUND_SECONDS = 60.0    # one round asks for no more than fits into this time at its pace, so that the pace can recover
RECOVERED_RATE = 50.0   # a pace that has climbed back to this is not remembered any more
SHORTEST_ROUND = 5.0
PACE_LASTS = 600.0      # how long a site's pace is remembered

_lock = threading.Lock()
_paces: dict[str, tuple[float, float]] = {}


def _site(url: str) -> str:
    return urllib.parse.urlsplit(url).netloc.lower()


def pace_of(url: str) -> float | None:
    """Requests a second this site was last found to accept, or None when it has refused nothing lately."""
    with _lock:
        rate, until = _paces.get(_site(url), (0.0, 0.0))
    return rate if time.monotonic() < until else None


def remember_pace(url: str, rate: float) -> None:
    with _lock:
        _paces[_site(url)] = (rate, time.monotonic() + PACE_LASTS)


def forget_paces() -> None:
    with _lock:
        _paces.clear()


def slower(sent: int, refused: int, seconds: float, previous: float | None) -> float:
    """The pace for the next round: a little under what got through, and at most half of the pace that was refused."""
    accepted = max(0, sent - refused) / max(1.0, seconds)
    if accepted:
        rate = accepted * 0.7
        if previous:
            rate = min(rate, previous / 2)
    else:
        rate = previous / 2 if previous else START_RATE
    return max(LOWEST_RATE, rate)


def faster(rate: float) -> float:
    """The pace after a round without a refusal."""
    return rate * 2


def settle(url: str, rate: float, refused: bool) -> None:
    """Remember what a round at ``rate`` showed: half after a refusal, double without one, nothing once recovered."""
    if refused:
        remember_pace(url, rate / 2)
    elif faster(rate) < RECOVERED_RATE:
        remember_pace(url, faster(rate))
    else:
        with _lock:
            _paces.pop(_site(url), None)


def candidates(wordlist: str, extensions: str) -> list[str]:
    """Every path a run asks for: each word of the list, and each word with each extension."""
    ends = [""] + ["." + e.strip().lstrip(".") for e in str(extensions or "").split(",") if e.strip()]
    with open(wordlist, encoding="utf-8", errors="replace") as handle:
        words = [line.rstrip("\r\n") for line in handle]
    return list(dict.fromkeys(word + end for word in words if word for end in ends))


Round = Callable[[list, "float | None", int], "tuple[list, int, float] | None"]


def ask_again(left: list[str], refused: int, rate: float | None, run: Round, seconds: float,
              wait: float = 0.0, stopped: Callable[[], bool] = lambda: False) -> tuple[list[str], int, float]:
    """Ask for ``left`` again until every path has an answer, the time is used up, or two rounds gained nothing.

    ``run(paths, rate, seconds)`` asks for them and returns ``(still without an answer, how many of those were refused,
    Retry-After)``, or None when the tool could not run. ``rate`` is None while nothing was refused.
    Returns ``(paths still without an answer, how many were refused in all, seconds used)``.
    """
    started, queued = time.monotonic(), capacity.waited()

    def used() -> float:      # waiting for a tool slot is not time spent on the site
        return time.monotonic() - started - (capacity.waited() - queued)

    empty_rounds = 0
    hold_back = bool(refused or rate)      # pause first only after a refusal or a round that gained nothing
    while left and empty_rounds < 2 and not stopped():
        pause = min(LONGEST_PAUSE, max(PAUSE * (empty_rounds + 1), wait)) if hold_back else 0.0
        remaining = seconds - used() - pause
        if remaining < SHORTEST_ROUND:
            break
        until = time.monotonic() + pause
        while time.monotonic() < until and not stopped():
            time.sleep(min(1.0, max(0.0, until - time.monotonic())))
        fits = len(left) if rate is None else max(1, int(rate * min(remaining, ROUND_SECONDS)))
        batch, later = left[:fits], left[fits:]
        began, waiting = time.monotonic(), capacity.waited()
        outcome = run(batch, rate, max(1, int(remaining)))
        if outcome is None:
            break
        still, now_refused, wait = outcome
        empty_rounds = empty_rounds + 1 if len(still) >= len(batch) else 0
        hold_back = bool(now_refused or (empty_rounds and (refused or rate)))
        if now_refused:
            rate = slower(len(batch), now_refused, time.monotonic() - began - (capacity.waited() - waiting), rate)
        elif rate and not empty_rounds:
            rate = faster(rate)
        refused += now_refused
        left = later + still
    return left, refused, used()


class RefusedPaths:
    """What one module could not check, kept for its scan log and outcome."""

    def __init__(self) -> None:
        self.seconds_used = 0.0
        self.unchecked: dict[str, int] = {}
        self.refused_any = False

    def note(self, module, tool: str, url: str, left: list[str], refused: int) -> None:
        """Say what is still unchecked on ``url``, or take it away again when nothing is."""
        if left:
            self.unchecked[url] = len(left)
            self.refused_any = self.refused_any or bool(refused)
            why = "the server refused them (too many requests)" if refused else "no answer came"
            module.error(f"{tool} could not check {len(left)} paths on {url}: {why}. For example: "
                         f"{module.someOf(left, 20)}")
        else:
            self.unchecked.pop(url, None)
        if not self.unchecked:
            module.noteGap("refused", "")
            return
        module.noteGap(
            "refused",
            f"{tool} could not check {sum(self.unchecked.values())} paths on {len(self.unchecked)} folder(s) "
            f"({module.someOf(self.unchecked)}), "
            + ("because the server refused requests (too many requests)." if self.refused_any
               else "because no answer came."),
            "rate-limited" if self.refused_any else "unreachable")
