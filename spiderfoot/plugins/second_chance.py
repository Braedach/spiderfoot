"""A source that fails for a moment is asked again (docs/design/second-chances.md).

A timeout, a refused connection or an HTTP 502 says nothing about what was asked, so it must not cost a result, and it must
not switch a module off for the rest of the scan. A failed request is made again after a short pause. When that fails too,
the event it was for is kept and handled again later in the same scan, once the module has nothing else to do. A service
that keeps failing is left alone for a while, so that a dead one holds nothing up. What stays unanswered is counted, for
the scan log and the module's outcome (scan/module_outcomes.py).
"""
from __future__ import annotations

import time
from collections import Counter, deque
from dataclasses import dataclass, field
from subprocess import CompletedProcess
from typing import Any

from ..module_type import ReachOut
from ..sflib import dns_retry

# Answers that are about the service at this moment. The 52x are Cloudflare's "the site behind me does not answer".
PASSING_CODES = frozenset({"408", "429", "502", "503", "504", "520", "521", "522", "523", "524"})
OWN_DOING = frozenset({"quota-exceeded", "scan-stopped", "scope-guard"})    # requests this scan did not send
DOWN_STATUS = "service-down"

FAILING = "failing"         # the service did not answer
UNUSABLE = "unusable"       # HTTP 500, or an empty answer: it may be about this one request, so it is asked once more
FINE = "fine"


def verdict(result: dict | None) -> str:
    """What an answer says about the service: ``failing``, ``unusable`` or ``fine``."""
    result = result or {}
    if str(result.get("status") or "") in OWN_DOING:
        return FINE
    code = str(result.get("code") or "")
    if not code or code in PASSING_CODES:
        return FAILING
    return UNUSABLE if code == "500" else FINE


@dataclass
class Missed:
    """An event whose source did not answer."""

    event: Any
    tries: int = 0                                      # times it was asked again
    not_before: float = 0.0
    failed: Counter = field(default_factory=Counter)    # its failed requests, by reason code
    sent: dict = field(default_factory=dict)            # (type, data) of what it did produce -> that event's id
    names: set = field(default_factory=set)             # host names whose DNS lookup got no answer


@dataclass
class Down:
    """A host that failed several times in a row."""

    since: float
    last: float
    streak: int = 1
    until: float = 0.0


class SecondChance:
    """The part of SpiderFootModernPlugin that keeps what a failing source still has to be asked."""

    ask_again_later: bool = True        # False for a module that does this itself
    dedupe_attrs: tuple = ("results",)  # where the module notes what it already asked, undone for an event asked again

    RETRY_PAUSE = 3                     # seconds before a failed request is made once more
    DOWN_AFTER = 2                      # requests in a row that failed, each made twice, before a service is left alone
    REST_SECONDS = (30, 60, 90, 120, 240)
    PATIENCE = 180                      # a service that failed for this long no longer keeps the scan from ending
    LEAST_TIMEOUT = 30                  # seconds a source gets to answer: the general setting is 5, too short for many
    LEAST_VISIT_TIMEOUT = 20            # and a web page that did not come in that general time, when it is asked again
    LEAST_ONION_TIMEOUT = 60            # Tor needs up to a minute to reach a hidden service
    LEAST_TRIES = 4                     # and failed at least this often
    LATE_TRIES = 3                      # times one event is asked again when the service answers other requests
    LATE_MISSES = 20                    # late tries in a row without a usable answer, after which each event gets only one

    # True for a module whose answer IS a few DNS lookups (block lists, filters, resolving): an event is then handled again
    # when one of them got no answer. Never for a module that would pay an API request again for it.
    ask_dns_again: bool = False
    DNS_AGAIN_MOST = 5                  # not for an event with more unanswered names, such as a whole network block
    _dns_seen: Any = None
    _dns_missed: Any = frozenset()      # names still without an answer, for the outcome (scan/module_outcomes.py)

    TOOLS_AGAIN = 5                     # targets of one tool that are done again after they ran out of time

    _tools_again = _tools_stopped = 0
    _tool_again = _later = False
    _later_after = 0.0
    _late_misses = 0
    _failed: Any = Counter()
    _handling = False                   # inside handleEvent, called by the scan (not by a test or a "Test key" button)
    _late = False                       # and for an event that is asked again
    _missed: Any = ()

    def _start_second_chance(self) -> None:
        self._handling = self._late = False
        self._last_verdict = FINE
        self._last_empty = False
        self._failed: Counter = Counter()
        self._gave_up_on_error = False
        self._sent: dict = {}
        self._missed: deque[Missed] = deque()
        self._unchecked: Counter = Counter()    # events given up, by reason code
        self._down: dict[str, Down] = {}
        self._failing_host, self._failing_reason = "", "unreachable"
        self._answering: set[str] = set()       # hosts that answered at least once
        self._silent: set[str] = set()          # visited sites that failed twice in a row: not asked twice any more

    def __setattr__(self, name: str, value: Any) -> None:
        """Modules set ``errorState`` to stop for the rest of the scan. After a passing failure they are kept going."""
        if name == "errorState" and value and self.__dict__.get("_handling") and self.ask_again_later and (
                self._last_verdict != FINE or self._last_empty):
            self._gave_up_on_error = True
            return
        super().__setattr__(name, value)

    # ------------------------------------------------------------------
    # Requests
    # ------------------------------------------------------------------

    def _asks_one_service(self) -> bool:
        """True when a failed request means that the source did not answer, not that one of many sites is gone."""
        return self.ask_again_later and self._shares_rate()

    def _resting(self, host: str) -> bool:
        down = self._down.get(host)
        return down is not None and time.monotonic() < down.until

    def _held_back(self, url: str, host: str) -> dict | None:
        """The answer to a request that is not sent, because the service failed several times just before; else None."""
        if not self._handling or not self._resting(host) or not self._asks_one_service():
            return None
        self._last_verdict = FAILING
        self._failed["held-back"] += 1
        return {"content": None, "code": None, "headers": None, "realurl": url, "status": DOWN_STATUS}

    def _visits_sites(self) -> bool:
        """True for a module that opens the pages of the target or of others (not for one that tries hundreds of sites)."""
        service = getattr(getattr(self, "module_type", None), "service", None)
        return self.ask_again_later and not self._shares_rate() and getattr(service, "reach_out", None) != ReachOut.MANY

    def _patience_for(self, host: str, timeout: Any, tries: int, visit: bool = False) -> Any:
        """The time a request gets. The general limit is short, for web pages; a source that is slow is not a source without an
        answer."""
        if not self._handling or isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            return timeout
        if host.endswith(".onion"):
            timeout = max(timeout, self.LEAST_ONION_TIMEOUT)
        if self._asks_one_service() and not visit:
            return max(timeout, self.LEAST_TIMEOUT) * (2 if self._late else 1)
        return max(timeout, self.LEAST_VISIT_TIMEOUT) if tries else timeout

    def _failed_once(self, host: str, result: dict | None, tries: int, visit: bool = False) -> bool:
        """After an answer: True when the request failed for a moment and is to be made once more, after a pause."""
        if not self._handling or self._late or not self.RETRY_PAUSE:
            return False
        if verdict(result) != FAILING or str((result or {}).get("code")) == "429":
            self._silent.discard(host)
            return False
        if self._asks_one_service() and not visit:
            return not tries and host not in self._down and self._pause(self.RETRY_PAUSE)
        if tries:
            self._silent.add(host)
            return False
        return host not in self._silent and (visit or self._visits_sites()) and self._pause(self.RETRY_PAUSE / 3)

    def _note_blocked(self) -> None:
        """The quota is used up, or may be: the module may stop."""
        self._last_verdict, self._last_empty = FINE, False

    def _note_answer(self, host: str, result: dict | None, reason: str) -> None:
        """Remember how the request ended. ``reason`` is its code in the module's outcome."""
        if not self._handling:
            return
        self._last_verdict = said = verdict(result)
        self._last_empty = said == FINE and str((result or {}).get("code") or "") == "200" and not (result or {}).get("content")
        if said != FINE:
            self._failed[reason] += 1
        if said == FAILING:
            self._failing_host, self._failing_reason = host, reason
        if not host or str((result or {}).get("status") or "") in OWN_DOING:
            return
        now = time.monotonic()
        down = self._down.get(host)
        if said != FAILING:
            self._answering.add(host)
            if down is not None:
                del self._down[host]
                if down.until:
                    self.info(f"{host} answers again." + (f" {len(self._missed)} result(s) are asked about once more."
                                                         if self._missed else ""))
            return
        if not self._asks_one_service():
            return
        if down is None:
            self._down[host] = Down(since=now, last=now)
            return
        down.streak += 1
        down.last = now
        if down.streak >= self.DOWN_AFTER:
            rest = self.REST_SECONDS[min(down.streak - self.DOWN_AFTER, len(self.REST_SECONDS) - 1)]
            if not down.until:
                self.info(f"{host} does not answer. It is left alone for a while and asked again later in this scan.")
            down.until = now + rest

    def noteSource(self, source: str, answered: bool, reason: str = "unreachable") -> None:  # noqa: N802
        """For a module that does not ask its source through ``fetch_url`` (DNS, a client library): tell how it went."""
        self._note_answer(source, {"code": "200", "content": "-"} if answered else None, reason)

    def noteReply(self, source: str, code: Any = None) -> None:  # noqa: N802
        """The same for a module that asks over HTTP by itself: ``code`` is the status, None when nothing came back."""
        self._count_request({"code": code})
        self.noteSource(source, bool(code) and str(code) not in PASSING_CODES,
                        "rate-limited" if str(code) == "429" else "unreachable")

    def handleLater(self, reason: str = "unreachable", after: float = 0.0) -> None:  # noqa: N802
        """The event could not be dealt with for a passing reason (a code of the module outcomes): hand it over again later,
        at the soonest ``after`` seconds from now when the module knows how long the source needs."""
        self._later_after = max(self._later_after, after)
        self._last_verdict = FAILING
        self._failed[reason] += 1
        self._later = True

    def answeredOtherwise(self) -> None:  # noqa: N802
        """A second source gave what the first one did not: the failed requests for this event cost nothing."""
        self._last_verdict = FINE
        self._forget_failures(self._failed)
        self._failed = Counter()

    def answerMissing(self) -> bool:  # noqa: N802
        """True when the last request got no usable answer, so that this event is handled again later in the scan."""
        return self._handling and self.ask_again_later and self._last_verdict != FINE

    def leftAlone(self, host: str) -> bool:  # noqa: N802
        """True while requests to ``host`` are not sent, because it failed several times: no use in trying again now."""
        return self._handling and self._resting(host)

    def progress_text(self) -> str:
        """Shown beside the module on the scan page."""
        host, until = self._limited
        if until > time.monotonic():
            return f"{host} limits requests, asked again in {until - time.monotonic():.0f} seconds"
        return f"waiting for {self._failing_host or 'its source'} to answer again" if self._missed and not self._busy else ""

    # ------------------------------------------------------------------
    # Command-line tools
    # ------------------------------------------------------------------

    def toolTime(self, seconds: float) -> float:  # noqa: N802
        """The time limit for a tool's run: twice as long for a target that did not finish the first time."""
        return seconds * 2 if self._late else seconds

    def toolStopped(self, tool: str, target: str, expired: Any, again: bool = False) -> CompletedProcess:  # noqa: N802
        """Call this when a tool did not finish in time. Returns the run as if it had ended, with what it printed so far.

        ``again`` is for a tool that writes its results at the very end, so that nothing is left of a stopped run: the
        target is done once more later in the scan, with twice the time.
        """
        def text(out: Any) -> str:
            return out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out or "")
        limit = f"{float(expired.timeout):.0f} seconds"
        if not again or not self.toolAgain(tool, target, f"did not finish in {limit}"):
            self._tools_stopped += 1
            self.error(f"{tool} timed out on {target} after {limit}. "
                       + ("It was not finished." if again else "What it had found until then is kept."))
        return CompletedProcess(expired.cmd, None, text(expired.output), text(expired.stderr))

    def toolAgain(self, tool: str, target: str, why: str) -> bool:  # noqa: N802
        """A run that gave nothing for a passing reason: True when the target is done once more later in the scan."""
        if self._late or not self._handling or self._tools_again >= self.TOOLS_AGAIN:
            return False
        self._tools_again += 1
        self._tool_again = True
        self.info(f"{tool} {why} on {target}. It is run again later in this scan, with twice the time.")
        return True

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    def _begin_event(self, late: Missed | None = None) -> None:
        self._failed = Counter()
        self._last_verdict, self._last_empty, self._gave_up_on_error = FINE, False, False
        self._sent = late.sent if late else {}
        self._tool_again = self._later = False
        self._later_after = 0.0
        self._noted = [(known, len(known)) for known in (getattr(self, a, None) for a in self.dedupe_attrs)
                       if isinstance(known, (dict, list))]
        self._late = late is not None
        self._handling = True
        self._dns_seen = dns_retry.watch()

    def _end_event(self, event: Any, late: Missed | None = None, raised: bool = False) -> None:
        """After handleEvent: keep the event when its source did not answer."""
        self._handling = False
        names = self._note_dns(late)
        failed, sent = self._failed, self._sent
        self._failed, self._sent, self._late = Counter(), {}, False
        tool, self._tool_again = self._tool_again, False
        lost = bool(failed) and (raised or self._asks_one_service()) or self._gave_up_on_error or self._later or tool
        if self.errorState or self._stopScanning:
            return
        if not lost:
            self._late_misses = 0
        elif late and self._later:
            # The service does answer, with nothing of use (a sign-in page), so it never counts as down. Asking hundreds of
            # names three more times would hold up the scan for nothing.
            self._late_misses += 1
        if not lost or not self.ask_again_later:
            if late:
                self._forget_failures(late.failed)
            return
        for known, size in self._noted:         # the newest entries are at the end of a dict and of a list
            while len(known) > size:
                known.popitem() if isinstance(known, dict) else known.pop()
        item = late or Missed(event, sent=sent)
        item.names = names
        item.failed += failed or Counter({"timed-out" if tool else self._failing_reason: 1})
        now = time.monotonic()
        down = self._down.get(self._failing_host)
        if late and (down is None or down.streak < self.DOWN_AFTER):
            item.tries += 1                     # the service answers others: the trouble is with this event
        if tool:
            self._missed.append(item)           # at once: nothing has to recover first
            return
        only_unusable = self._last_verdict != FAILING and not failed["held-back"] and not self._later
        if item.tries >= (1 if only_unusable or self._late_misses > self.LATE_MISSES else self.LATE_TRIES):
            self._give_up([item])
            return
        item.not_before = now + (self._later_after or self.REST_SECONDS[min(item.tries, len(self.REST_SECONDS) - 1)])
        self._missed.append(item)

    def noteUnansweredNames(self, names: Any) -> None:  # noqa: N802
        """For lookups on threads of the module's own: the names that got no answer."""
        if names:
            self._dns_missed = set(self._dns_missed) | {str(name) for name in names}

    def _note_dns(self, late: Missed | None) -> set:
        """Keep the names this event's lookups got no answer for, and have it handled again where that costs nothing."""
        dns_retry.unwatch()
        if self._dns_seen is None:
            return set()
        failed, answered = self._dns_seen
        self._dns_seen = None
        answered = answered - failed
        if late:
            answered |= late.names - failed
        if answered or failed:
            self._dns_missed = (set(self._dns_missed) - answered) | failed
        if failed and self.ask_dns_again and len(failed) <= self.DNS_AGAIN_MOST:
            self._failing_host, self._failing_reason = "DNS", "unreachable"
            self.handleLater()
        return failed

    def _set_aside(self, event: Any) -> bool:
        """Keep a new event for later, without handling it, while the module's service is left alone.

        Not for a module that asks a second host too: it still gets that host's answer now.
        """
        if (not self._missed and not self._down) or not self._resting(self._failing_host) or not self._asks_one_service():
            return False
        if self._answering - {self._failing_host}:
            return False
        self._missed.append(Missed(event, failed=Counter({"held-back": 1})))
        return True

    def _next_missed(self) -> Missed | None:
        """The next event to ask again now, or None."""
        if not self._missed or self._resting(self._failing_host):
            return None
        now = time.monotonic()
        for _ in range(len(self._missed)):
            item = self._missed.popleft()
            if item.not_before <= now:
                return item
            self._missed.append(item)
        return None

    def _waits_to_ask_again(self) -> bool:
        """True while the scan must not end, because there are events to ask again and there is still hope."""
        if not self._missed or self.errorState or self._stopScanning:
            return False
        down = self._down.get(self._failing_host)
        return down is None or down.last - down.since < self.PATIENCE or down.streak < self.LEAST_TRIES

    def _already_sent(self, event: Any) -> bool:
        """While an event is asked again: True for a result it already produced the first time."""
        if not self._handling:
            return False
        if self._late and event.sourceEvent is not None:
            event.sourceEvent = event.sourceEvent       # its source may have been given the id of the stored one
        key = (event.eventType, event.data)
        first = self._sent.get(key)
        if first is None:
            self._sent[key] = event._SpiderFootEvent__id
            return False
        if not self._late:
            return False
        event._SpiderFootEvent__id = first              # what is found from it hangs on the event that was stored
        return True

    # ------------------------------------------------------------------
    # Giving up
    # ------------------------------------------------------------------

    def _forget_failures(self, failed: Counter) -> None:
        """The event was answered in the end: its failed requests cost nothing."""
        counts = self.__dict__.get("_request_counts")
        if counts:
            for reason, n in failed.items():
                if reason in counts:
                    counts[reason] = max(0, counts[reason] - n)

    def _give_up(self, items: Any) -> None:
        for item in items:
            asked = Counter({reason: n for reason, n in item.failed.items() if reason != "held-back"})
            self._unchecked[asked.most_common(1)[0][0] if asked else self._failing_reason] += 1

    def _give_up_missed(self) -> None:
        """At the end of the scan: say what was never answered."""
        if not self._missed:
            return
        missed, self._missed = self._missed, deque()
        self._give_up(missed)
        self.sayUnchecked()

    def sayUnchecked(self) -> None:  # noqa: N802
        """The line in the scan log for that. A module that says it in its own words overrides this."""
        self.error(f"{self._failing_host or 'The service'} did not answer, also not when it was asked again later in the scan: "
                   f"{sum(self._unchecked.values())} result(s) were not checked.")
