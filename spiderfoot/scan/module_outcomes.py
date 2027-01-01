"""How each module of a scan ended: whether its source was fully checked, and if not, why (docs/design/module-outcomes.md).

A module that stops leaves the same gap in the results as one that found nothing. This tells the two apart, for the scan
page, the exports and above all the AI, which must not read a used-up quota as a faulty module or as "nothing there".
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Any

from spiderfoot.log_redaction import redact
from spiderfoot.plugins import quota_guard

# Reason codes, most telling first. The text completes "<source>: ..." for people and for the AI alike.
REASONS: dict[str, tuple[str, str]] = {
    "quota": ("Quota used up", "The provider's allowance for the API key ran out. The module works and the key is valid."),
    "rate-limited": ("Rate limited", "The provider kept refusing requests because too many arrived at once. The module works."),
    "own-limit": ("Limit in Settings reached", "SpiderFoot's own limit was reached, so some of the work was not done."),
    "key-refused": ("Key refused", "The provider did not accept the API key, or the key's plan does not cover the request."),
    "refused": ("Request refused", "The provider turned the requests away. This module sends no key: the provider may block this "
                "server's address or automated requests, or may now want an account."),
    "key-or-quota": ("Key refused or quota used up", "The provider refused the requests without saying which of the two it is."),
    "key-missing": ("No key set", "The module needs an API key, and none is saved."),
    "unreachable": ("Service not reachable", "The service did not answer, or gave no usable answer."),
    "timed-out": ("Timed out", "The service or tool did not finish in time."),
    "not-set-up": ("Not set up", "A setting, file or tool the module needs is missing or switched off."),
    "tool-failed": ("Tool did not run", "A command-line tool the module runs ended with an error, so what it was run on was not tested."),
    "module-error": ("Error in the module", "The module itself failed. This is a fault to look into."),
    "not-started": ("Not started", "The module could not be loaded for this scan, or its service has closed."),
    "stopped": ("Stopped by itself", "The module gave up for the reason in its own message."),
}

# What a request's answer says about the source: counted by SpiderFootModernPlugin.fetch_url
ANSWERED = "answered"

MAX_DETAIL = 300

_FLAGS = re.IGNORECASE
_KEY = (r"(api[ _-]?(key|token|id)|\bkey\b(?! server)|credential|client (id|secret)|(access|auth|bot|account)[ -]token|secret"
        r"|password|user ?name|user id)")
_USED_UP = (r"\bquota\b|usage limits?|(daily|monthly) (request )?limit|\b(queries|requests|searches|lookups)( a |/| per )(day|month)"
            r"|(out of|no|insufficient|used up|exhausted).{0,20}(credit|points)s?|credits?.{0,20}(used up|exhausted|exceeded)")
_QUOTA = re.compile(_USED_UP, _FLAGS)
_NO_KEY = re.compile(rf"(\bno\b|\bnot (set|configured|provided?)\b|\bwithout\b|missing|requires?|\bneeds?\b).*{_KEY}"
                     rf"|{_KEY}.*(\bnot (set|configured|provided)\b|missing|required|needed)", _FLAGS)
_BAD_KEY = re.compile(rf"(invalid|reject|refus|unauthori[sz]ed|forbidden|denied|incorrect|expired).*{_KEY}"
                      rf"|{_KEY}.*(invalid|reject|refus|unauthori[sz]ed|forbidden|denied|incorrect|not accept|expired)"
                      r"|access .*reject|authentication failed|failed to authenticate|access denied|^(unauthori[sz]ed|forbidden)\b", _FLAGS)
_RATE = re.compile(r"(rate|fair-use)[ -]?limit|too many requests|excessive number|\b429\b|throttl", _FLAGS)
_TIMEOUT = re.compile(r"\btim(ed?|ing)[ -]?out\b", _FLAGS)
_DOWN = re.compile(r"(can ?not|could not|unable to|failed to) (connect|reach)|unreachable|not reachable|connection (refused|reset|error)"
                   r"|(service|server|be) (is )?unavailable|\b50[234]\b", _FLAGS)
_NOT_SET_UP = re.compile(r"\bdid not (set|provide|choose)\b|\bnot (set|installed|configured)\b|\bno \w+ (is )?configured|\bmust be\b"
                         r"|is required|(binary|wordlist|tool|file|library).*\b(not found|not exist|not installed)|not found[.:] .*(install|path)"
                         r"|not found\. it is installed", _FLAGS)
# Says only that nothing usable came back: the last HTTP answer, when known, says more
_NOTHING_BACK = re.compile(r"no content|(unable|failed) to (fetch|download|retrieve)|could not be read|unexpected http response", _FLAGS)


def request_kind(result: Mapping | None) -> str:
    """What one answer says about the source: ``answered``, or the reason code of a request that failed."""
    result = result or {}
    code = str(result.get("code") or "")
    if code == "429":
        return "rate-limited"
    if code in ("401", "403"):
        return "key-refused"
    if code.startswith("5"):
        return "unreachable"
    if code:
        return ANSWERED
    return "timed-out" if _TIMEOUT.search(str(result.get("status") or "")) else "unreachable"


def _clean(text: Any) -> str:
    """A module's message on one line, without credentials: this text is stored and sent to the AI provider."""
    text = " ".join(redact(str(text or "")).split())
    return text if len(text) <= MAX_DETAIL else text[:MAX_DETAIL] + "…"


def _key_options(module: Any) -> list[str]:
    """The values of the module's own key options, set or not."""
    declared = getattr(type(module), "opts", None) or {}
    current = getattr(module, "opts", None) or {}
    return [str(current.get(name) or "").strip() for name in declared if quota_guard.is_key_option(name)]


def _from_message(text: str) -> str | None:
    """The reason a module's own last message gives, or None."""
    if _BAD_KEY.search(text) and (_QUOTA.search(text) or _RATE.search(text)):
        return "key-or-quota"               # "the key was rejected or you exceeded the limits": the provider did not say which
    for reason, pattern in (("quota", _QUOTA), ("key-missing", _NO_KEY), ("key-refused", _BAD_KEY), ("rate-limited", _RATE),
                            ("not-set-up", _NOT_SET_UP), ("timed-out", _TIMEOUT), ("unreachable", _DOWN)):
        if pattern.search(text):
            return reason
    return None


def outcome(name: str, module: Any) -> dict:
    """How one module is doing: ``state`` is ran, partial (part of its work failed) or stopped (it takes no more events)."""
    meta = getattr(module, "meta", None) or {}
    label = str(meta.get("name") or name)
    source = str((meta.get("dataSource") or {}).get("name") or label)
    found: dict = {"module": name, "name": label, "source": source, "state": "ran"}
    stopped = bool(getattr(module, "errorState", False))
    failures = int(getattr(module, "_event_failures", 0) or 0)
    requests = Counter(getattr(module, "_request_counts", None) or {})
    total = sum(requests.values())
    found["answered"] = requests[ANSWERED]      # tells "asked, nothing found" from "nothing asked"
    said, level = getattr(module, "_last_error", ""), "error"
    if not said:
        said, level = getattr(module, "_last_said", ""), "info"

    def because(reason: str, detail: str = "", state: str | None = None) -> dict:
        if reason == "key-refused" and not any(_key_options(module)):       # no key was sent, so none was refused
            reason = "refused"
        found.update(state=state or ("stopped" if stopped else "partial"), reason=reason, detail=_clean(detail))
        return found

    quota = getattr(module, "_quota_hosts", None) or {}
    if quota or getattr(module, "_quota_logged", False):
        reset = max((r for r in quota.values() if r is not None), default=None)
        if reset is not None:
            found["resets_at"] = reset.isoformat()
        answered = requests[ANSWERED]
        return because("quota", f"The provider answered {answered} request(s) before that." if answered
                       else "No request was answered in this scan.")

    said_so = getattr(module, "not_checked", "")        # the module's own account of what it could not check
    said_so = said_so if isinstance(said_so, str) else ""
    said_why = getattr(module, "not_checked_reason", "unreachable")
    names = sorted(getattr(module, "_dns_missed", None) or ())     # a lookup without an answer says nothing about a name
    if names:
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        dns = (f"DNS gave no answer for {len(names)} name(s) or address(es) ({shown}), so they were not checked: "
               "nothing found for them means nothing.")
        said_why = said_why if said_so else "unreachable"
        said_so = f"{said_so} {dns}".strip()

    if stopped:
        if failures and failures >= int(getattr(module, "MAX_EVENT_FAILURES", 1) or 1):
            return because("module-error", said)
        if said_so:
            return because(said_why, said_so)
        reason = _from_message(said)
        keys = _key_options(module)
        if not total and keys and not any(keys):
            return because("key-missing", said)
        if reason == "key-missing" and total and any(keys):
            reason = "key-refused"          # "missing or incorrect key", said after the saved key was sent
        if reason:
            return because(reason, said)
        last = getattr(module, "_last_request", ANSWERED)
        if total and last != ANSWERED:
            return because(last if last != "key-refused" or any(keys) else "stopped", said)
        if _NOTHING_BACK.search(said):
            return because("unreachable", said)
        # After a request was answered, the last line in the log is about something else, not about a missing setting
        return because("not-set-up" if level == "info" and not total else "stopped", said)

    if failures:
        return because("module-error", f"It failed on {failures} result(s) and went on with the others. {said}")
    lost = Counter(getattr(module, "_unchecked", None) or {})
    waiting = len(getattr(module, "_missed", None) or ())
    if lost or waiting:
        reason = lost.most_common(1)[0][0] if lost else getattr(module, "_last_request", "unreachable")
        count = sum(lost.values())
        if said_so:
            return because(said_why, said_so + ("" if count else " They are asked again before the scan ends."))
        return because(reason if reason in REASONS else "unreachable",
                       f"{count} result(s) could not be checked, also not when they were asked about again later in the scan."
                       + (f' The provider said: "{module._refusal_text}"' if getattr(module, "_refusal_text", "") else "")
                       if count else f"{waiting} result(s) are to be asked about again before the scan ends.")
    tools = int(getattr(module, "_tools_stopped", 0) or 0)
    broken, worked = int(getattr(module, "_tool_failures", 0) or 0), int(getattr(module, "_tool_runs", 0) or 0)
    if said_so:
        more = [f"{broken} run(s) of its tool failed."] if broken else []
        more += [f"{tools} run(s) of its tool were stopped at the time limit."] if tools else []
        return because(said_why, " ".join([said_so, *more]))
    if broken:
        return because("tool-failed", f"{broken} of {broken + worked + tools} run(s) of its tool failed. "
                       + getattr(module, "_tool_said", ""), "partial" if worked or tools else "stopped")
    if tools:
        return because("timed-out", f"{tools} run(s) of its tool were stopped at the time limit; what was found until then is kept.")
    failed = total - requests[ANSWERED]
    if failed and _one_service(module):
        reason, _ = max(((k, n) for k, n in requests.items() if k != ANSWERED), key=lambda kn: kn[1])
        if reason != "key-refused" or not requests[ANSWERED]:       # a single 403 can be about the thing asked for
            text = getattr(module, "_refusal_text", "")
            return because(reason, f"{failed} of {total} requests failed." + (f' The provider said: "{text}"' if text else ""))
    return found


def _one_service(module: Any) -> bool:
    """A failed request means something for a module that asks one provider, not for one that visits many sites."""
    try:
        return bool(module._shares_rate())
    except Exception:
        return False


def collect(instances: Mapping[str, Any], wanted: Iterable[str] = ()) -> list[dict]:
    """The outcome of every module of a scan, in name order. ``wanted`` are the modules the scan was started with."""
    found = {name: outcome(name, module) for name, module in instances.items() if not name.startswith("sfp__stor")}
    for name in wanted:
        if not name or name in instances or name.startswith("sfp__stor"):
            continue
        cls = getattr(sys.modules.get(f"modules.{name}"), name, None)
        meta = getattr(cls, "meta", None) or {}
        closed = getattr(cls, "service_closed", "")
        label = str(meta.get("name") or name)
        found[name] = {"module": name, "name": label, "source": str((meta.get("dataSource") or {}).get("name") or label),
                       "state": "stopped", "reason": "not-started",
                       "detail": _clean(closed) if isinstance(closed, str) and closed else "The scan log says why."}
    return [found[name] for name in sorted(found)]


def gaps(outcomes: Iterable[Mapping]) -> list[dict]:
    """Only the modules whose source was not fully checked, the reasons in the order of ``REASONS``."""
    order = list(REASONS)
    return sorted((dict(o) for o in outcomes if o.get("reason") in REASONS),
                  key=lambda o: (order.index(o["reason"]), str(o.get("source", "")).lower()))


def when_reset(item: Mapping) -> str:
    """When a used-up quota comes back, in words ('' when the provider did not say)."""
    stamp = str(item.get("resets_at") or "")
    return stamp[:16].replace("T", " ") + " UTC" if stamp else ""


def describe(outcomes: Iterable[Mapping]) -> list[str]:
    """One line for each reason, naming its sources: for the AI and the report's appendix. [] when nothing was missed."""
    lines = []
    todo = gaps(outcomes)
    for reason, (title, meaning) in REASONS.items():
        items = [o for o in todo if o["reason"] == reason]
        if not items:
            continue
        named = []
        for o in items:
            notes = ["checked in part"] if o.get("state") == "partial" else []
            if reason == "quota":
                notes.append(f"quota resets {when_reset(o)}" if when_reset(o) else "the provider did not say when the quota resets")
            if o.get("detail") and reason not in ("key-missing", "not-set-up"):
                notes.append(str(o["detail"]))
            named.append(f"{o['source']} ({o['module']}" + (": " + "; ".join(notes) if notes else "") + ")")
        lines.append(f"{title} ({len(items)}). {meaning} Sources: " + ", ".join(named))
    return lines


AI_NOTE = ("These sources were NOT fully checked in this scan. Finding nothing from them means nothing: never write that "
           "they found nothing, or that something is clean because of them. Give the reason as stated. A used-up quota, a rate "
           "limit or a missing key is not a fault or a design flaw of the module: say that the source was not checked and, "
           "for a quota, when it resets.")


def coverage_text(outcomes: Iterable[Mapping]) -> str:
    """The gaps of a scan as a paragraph for an AI prompt, or '' when there are none."""
    lines = describe(outcomes)
    return "\n".join([AI_NOTE, *(f"- {line}" for line in lines)]) if lines else ""
