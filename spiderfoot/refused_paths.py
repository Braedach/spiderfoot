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

from spiderfoot import capacity, target_rate


PAUSE = 10.0            # seconds before refused paths are asked again
LONGEST_PAUSE = 60.0    # the most a Retry-After is waited for at once
START_RATE = 20.0       # requests a second when not one got through, so nothing was measured
LOWEST_RATE = 2.0
ROUND_SECONDS = 60.0    # one run asks for no more than fits into this time at its pace, so that the next one can go faster
STRAY_SHARE = 0.05      # up to this part of a run may be refused or unanswered while the pace still goes up
STRAY_FEW = 3           # and this many of a small run, but never more than a quarter of it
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


def bulk_answered(taken: int, without: int) -> bool:
    """True when the bulk of a run got answers: the few refused or unanswered paths do not hold the pace back."""
    return without <= max(taken * STRAY_SHARE, min(STRAY_FEW, taken // 4))


def forget_pace(url: str) -> None:
    with _lock:
        _paces.pop(_site(url), None)


def fits(left: int, rate: float | None) -> int:
    """How many of ``left`` paths one run asks for at ``rate``; all of them when nothing limits it."""
    return min(left, max(1, int(rate * ROUND_SECONDS))) if rate else left


def candidates(wordlist: str, extensions: str) -> list[str]:
    """Every path a run asks for: each word of the list, and each word with each extension."""
    ends = [""] + ["." + e.strip().lstrip(".") for e in str(extensions or "").split(",") if e.strip()]
    with open(wordlist, encoding="utf-8", errors="replace") as handle:
        words = [line.rstrip("\r\n") for line in handle]
    return list(dict.fromkeys(word + end for word in words if word for end in ends))


Round = Callable[[list, "float | None", int], "tuple[int, list, int, float, float | None] | None"]


def work_through(left: list[str], run: Round, seconds: float | Callable[[int], float], *, rate: float | None = None,
                 refused: int = 0, url: str = "", ceiling: float = 0, retry: bool = True,
                 stopped: Callable[[], bool] = lambda: False) -> tuple[list[str], int, float]:
    """Ask for every path of ``left``, one run after the other, so that each run can take the pace of the moment.

    ``run(left, rate, seconds)`` asks for as many as ``fits`` at its speed and returns ``(how many it asked for, those of
    them without an answer, how many of these were refused, Retry-After, the speed it ran at)``, or None when the tool
    could not run. ``rate`` is None while the site is not held back. While the bulk of a run is answered the pace
    doubles, until the share of the request ceiling is what limits it. Otherwise it slows down: to what got through
    after refusals, to half after unanswered paths. What has no answer is asked again at the end
    when ``retry`` is set. ``seconds`` is the time for all of it, or gives it from the number refused so far.
    Returns ``(paths without an answer, how many were refused in all, seconds used)``.
    """
    started, queued = time.monotonic(), capacity.waited()

    def used() -> float:      # waiting for a tool slot or a share is not time spent on the site
        return time.monotonic() - started - (capacity.waited() - queued)

    empty_rounds, wait, given_up = 0, 0.0, []
    hold_back = bool(refused)      # pause only after a refusal or a run that gained nothing
    while left and empty_rounds < 2 and not stopped():
        pause = min(LONGEST_PAUSE, max(PAUSE * (empty_rounds + 1), wait)) if hold_back else 0.0
        remaining = (seconds(refused) if callable(seconds) else seconds) - used() - pause
        if remaining < SHORTEST_ROUND:
            break
        until = time.monotonic() + pause
        while time.monotonic() < until and not stopped():
            time.sleep(min(1.0, max(0.0, until - time.monotonic())))
        began, waiting = time.monotonic(), capacity.waited()
        outcome = run(left, rate, max(1, int(remaining)))
        if outcome is None:
            break
        taken, still, now_refused, wait, at = outcome
        empty_rounds = empty_rounds + 1 if len(still) >= taken else 0
        good = bulk_answered(taken, len(still))
        hold_back = bool((now_refused and (wait or not good)) or (empty_rounds and (refused or rate)))
        if good:
            # a run that got less than it asked for is limited by the shared ceiling: the site holds nothing back then
            rate = rate * 2 if rate and (at is None or at >= rate) else None
        elif now_refused:
            rate = slower(taken, now_refused, time.monotonic() - began - (capacity.waited() - waiting), at)
        elif at:
            rate = max(LOWEST_RATE, at / 2)
        if url:
            remember_pace(url, rate) if rate else forget_pace(url)
            if good and ceiling:
                target_rate.succeeded(url, ceiling)
        refused += now_refused
        if retry:
            left = left[taken:] + still
        else:
            left, given_up = left[taken:], given_up + still
    return given_up + left, refused, used()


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
