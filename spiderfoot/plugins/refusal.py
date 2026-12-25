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

MAX_TEXT = 300              # a plain-text refusal is a sentence, not a page
MAX_JSON = 4000             # an answer with results is longer, and says so elsewhere
MAX_PAGE = 30000
_ERRORS = ("error", "errors", "error_message", "errormessage", "error_msg", "error_description", "fault", "faultstring")
_MESSAGES = ("message", "messages", "msg", "detail", "details", "reason", "status_message", "statusmessage", "result", "status",
             "description", "title", "info")
# Fields that say how the request went or repeat it, and hold no result
_NEUTRAL = ("success", "ok", "code", "error_code", "errorcode", "status_code", "statuscode", "response_code", "http_code", "type",
            "timestamp", "time", "date", "path", "instance", "request_id", "requestid", "documentation_url", "docs", "help",
            "request", "query", "params", "parameters", "meta", "metadata", "headers", "links", "ip", "domain", "email", "phone",
            "limit", "remaining", "reset", "retry_after", "plan", "credits", "quota")
_FAILED = ("false", "0", "error", "fail", "failed", "failure", "ko", "nok", "notok")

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
_WALL = re.compile(r"<title>\s*(just a moment\W*|attention required!? \| cloudflare|access denied( \|[^<]*cloudflare[^<]*)?|"
                   r"(error )?(429\W*)?too many requests|(429|403)( forbidden)?|(human|security) (verification|check)|robot check|"
                   r"captcha|are you a (robot|human)\??)\s*</title>", _F)
_MAILBOX = re.compile(r"mail ?box|inbox|recipient", _F)      # "mailbox over quota" is what a mail check found
_NAME = re.compile(r"\S*[.@/:]\S*")                          # a host name, address or URL, whatever words are in it


def _failed(answer: dict) -> bool:
    """True when the object itself says that the request failed."""
    return any(answer.get(name) for name in answer if str(name).lower() in _ERRORS) or any(
        str(answer[name]).lower() in _FAILED for name in answer if str(name).lower() in ("success", "ok", "status"))


def _sentences(answer: dict, depth: int = 0) -> Iterator[str]:
    """The texts in the fields that services use for a message, unless the object holds anything that looks like a result.

    A paste, a commit or a package has a title or a description too, and it may well be about a rate limit.
    """
    extras = [value for name, value in answer.items() if value not in (None, "", [], {})
              and str(name).lower() not in _ERRORS + _MESSAGES + _NEUTRAL]
    if extras and (len(extras) > 1 or isinstance(extras[0], (dict, list)) or not _failed(answer)):
        return
    for name, value in answer.items():
        name = str(name).lower()
        if name not in _ERRORS + _MESSAGES:
            continue
        for item in value[:3] if isinstance(value, list) else [value]:
            if isinstance(item, str):
                # These two are the name of a thing more often than a message
                if name not in ("title", "description") or depth or _failed(answer) or len(answer) == 1:
                    yield item[:MAX_TEXT]
            elif isinstance(item, dict) and depth < 2:
                yield from _sentences(item, depth + 1)


def kind_of(text: str) -> str | None:
    """``quota``, ``rate-limited`` or ``key-refused``, the codes of the module outcomes, or None for any other text."""
    if _NAME.fullmatch(str(text).strip()) or _MAILBOX.search(str(text)):
        return None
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
        found = list(_sentences(answer)) if isinstance(answer, dict) else []
    elif text[:1] == "<":
        wall = _WALL.search(text[:3000]) if len(text) <= MAX_PAGE else None
        return ("key-refused", " ".join(re.sub("<[^>]*>", " ", wall.group(0)).split())) if wall else None
    else:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        listed = any(_NAME.fullmatch(line) for line in lines)           # host names, addresses, links: a result
        found = [text] if len(text) <= MAX_TEXT and len(lines) <= 3 and not listed else []
    for said in found:
        kind = kind_of(said)
        if kind:
            return kind, " ".join(said.split())[:200]
    return None
