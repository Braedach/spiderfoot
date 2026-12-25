"""Refusals that a service sends as an ordinary answer (docs/design/quota-guard.md).

Many services answer HTTP 200 and put "daily limit exceeded" or "invalid API key" in the text. The HTTP status then says
that all is well, the module finds no results in the sentence, and the source looks as if it had nothing. ``read`` looks
for such a sentence in the places where services put it, and nowhere else, so that results which mention a limit or a key
are not taken for one.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

MAX_TEXT = 300              # a plain-text refusal is a sentence, not a page
MAX_JSON = 4000             # an answer with results is longer, and says so elsewhere
_FIELDS = ("error", "errors", "message", "messages", "msg", "detail", "details", "reason", "info", "status", "title",
           "description", "error_message", "errormessage", "error_msg", "error_description", "error_code", "type", "code", "result",
           "status_message", "statusmessage", "fault", "faultstring")
_ECHOES = ("request", "query", "params", "parameters", "meta", "metadata", "headers", "links")

_F = re.IGNORECASE
_GONE = r"(exceed|reached|exhaust|used up|depleted|ran out|run out|hit\b|\bover\b)"
_PERIOD = r"(daily|monthly|weekly|per day|per month|a day|a month|for today|this month|24 hours)"
_RATE = re.compile(rf"too many (requests|queries|calls|attempts)|rate[ _-]?limit(ed|ing)?\b.{{0,30}}{_GONE}|{_GONE}\w*.{{0,30}}rate[ _-]?limit"
                   r"|rate[ _-]limited|\bthrottled\b|(request|query|api call) (limit|count).{0,12}(exceed|reached)|slow down", _F)
_QUOTA = re.compile(rf"(quota|credits?|allowance|usage[ _-]limit|(monthly|daily)[ _-]limit|api count).{{0,40}}{_GONE}"
                    rf"|{_GONE}\w*.{{0,40}}(quota|credits?|allowance|usage limit)"
                    r"|(out of|insufficient|not enough|no (more|remaining)|0 remaining) (\w+ ){0,2}(credits?|quota|queries|requests|searches|lookups)", _F)
_LIMIT = re.compile(rf"(limit|requests|queries|searches|lookups).{{0,40}}{_GONE}|{_GONE}\w*.{{0,40}}(limit|requests|queries|searches|lookups)", _F)
_NAMED_KEY = r"(api[ _-]?key|apikey|api[ _-]?token|access[ _-]?(key|token)|auth(entication|orization)?[ _-]?token|credentials)"
_KEY = re.compile(rf"(invalid|incorrect|missing|unknown|expired|disabled|bad|wrong|inactive|unauthori[sz]ed|no)\b[ _:-]{{0,3}}(\w+ ){{0,2}}{_NAMED_KEY}"
                  rf"|{_NAMED_KEY}.{{0,30}}(invalid|incorrect|missing|expired|required|disabled|inactive|not (valid|found|recogni[sz]ed|active|provided))"
                  r"|^(unauthori[sz]ed|forbidden|access denied|not authori[sz]ed)\b|authentication (failed|required)|invalid[ _]key\b", _F)
_WALL = re.compile(r"<title>\s*(just a moment|attention required|access denied|too many requests|429\b|are you a (robot|human)|"
                   r"(human|security) (verification|check)|robot check|captcha)", _F)


def _sentences(value: Any, depth: int = 0) -> Iterator[str]:
    """The texts in the fields that services use for a message."""
    if isinstance(value, str):
        yield value[:MAX_TEXT]
    elif isinstance(value, list) and depth:
        for item in value[:3]:
            yield from _sentences(item, depth + 1)
    elif isinstance(value, dict) and depth < 3:
        for name, item in value.items():
            if str(name).lower() in _FIELDS:
                yield from _sentences(item, depth + 1)


def _has_results(found: dict) -> bool:
    """True when the answer holds a list or a record beside its message: then it is an answer, whatever the message says."""
    return any(value and isinstance(value, (dict, list)) and str(name).lower() not in _FIELDS + _ECHOES
               for name, value in found.items())


def kind_of(text: str) -> str | None:
    """``quota``, ``rate-limited`` or ``key-refused``, the codes of the module outcomes, or None for any other text."""
    text = " ".join(str(text).replace("_", " ").split())
    if _QUOTA.search(text) or (_LIMIT.search(text) and re.search(_PERIOD, text, _F)):
        return "quota"
    if _RATE.search(text):
        return "rate-limited"
    return "key-refused" if _KEY.search(text) else None


def read(result: dict | None) -> tuple[str, str] | None:
    """What a refusal in an answer with HTTP 200 says: its reason code and its own words. None for a real answer."""
    if str((result or {}).get("code") or "") != "200":
        return None
    body = result.get("content")
    if isinstance(body, bytes):
        body = body[:MAX_JSON + 1].decode("utf-8", "replace")
    if not isinstance(body, str):
        return None
    text = body.strip()
    if text[:1] in ("{", "["):
        if len(text) > MAX_JSON:
            return None
        try:
            answer = json.loads(text)
        except ValueError:
            return None
        found = [] if not isinstance(answer, dict) or _has_results(answer) else list(_sentences(answer))
    elif text[:1] == "<":
        wall = _WALL.search(text[:3000])
        return ("key-refused", " ".join(re.sub("<[^>]*>", " ", wall.group(0)).split())) if wall else None
    else:
        found = [text] if len(text) <= MAX_TEXT and text.count("\n") < 3 else []
    for said in found:
        kind = kind_of(said)
        if kind:
            return kind, " ".join(said.split())[:200]
    return None
