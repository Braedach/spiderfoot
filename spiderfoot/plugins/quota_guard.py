"""Quota guard for API modules (docs/design/quota-guard.md).

When a provider says an API key's quota is used up (HTTP 429 "Quota Exceeded" and the like), every further request
in that scan fails the same way and only burns time, log lines and, with some providers, goodwill. The guard in
``SpiderFootModernPlugin.fetch_url`` notices the first such answer, logs one clear error that says when the quota
resets (when the provider says so), puts the module in error state and refuses every later request to that host
without sending it.

This file holds the pure parts (reading reset times from headers, working out calendar resets) so they can be
tested on their own.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

# A 429 that asks us to wait no longer than this is a short-term rate limit, not a used-up quota: the module may
# wait and retry as it already does, and the guard leaves it alone.
SHORT_WAIT_SECONDS = 120

# Option names that hold an API credential. A module with one of these set is treated as an API module with a
# quota cap; keyless modules are left to their own 429 handling.
_KEY_OPTION = re.compile(r"(^|_)(api_?key|key|token|secret|access_key)$", re.IGNORECASE)

# Headers providers use for "when the limit window ends": seconds from now, or a Unix time.
_RESET_HEADERS = ("x-ratelimit-reset", "ratelimit-reset", "x-rate-limit-reset", "x-ratelimit-reset-requests")

BLOCKED_STATUS = "quota-exceeded"


def is_key_option(name: object) -> bool:
    """True for the name of an option that holds a credential (api_key, token, secret, ...)."""
    return isinstance(name, str) and not name.startswith("_") and _KEY_OPTION.search(name) is not None


def has_api_key(opts: dict | None) -> bool:
    """True when any credential option holds a value."""
    for name, value in (opts or {}).items():
        if not is_key_option(name):
            continue
        if isinstance(value, str) and value.strip():
            return True
    return False


def lower_headers(result: dict | None) -> dict:
    """The answer's headers with lower-case names (requests keeps the server's spelling)."""
    hdrs = (result or {}).get("headers") or {}
    try:
        return {str(k).lower(): v for k, v in hdrs.items()}
    except AttributeError:
        return {}


def retry_after_seconds(result: dict | None, now: datetime | None = None) -> float | None:
    """Seconds the provider asks us to wait (Retry-After as seconds or an HTTP date), or None when it does not say."""
    value = str(lower_headers(result).get("retry-after") or "").strip()
    if not value:
        return None
    if re.fullmatch(r"\d+(\.\d+)?", value):
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - (now or datetime.now(timezone.utc))).total_seconds())


def reset_from_headers(result: dict | None, now: datetime | None = None) -> datetime | None:
    """When the provider says the limit lifts, from Retry-After or an X-RateLimit-Reset style header."""
    now = now or datetime.now(timezone.utc)
    wait = retry_after_seconds(result, now)
    if wait is not None:
        return now + timedelta(seconds=wait)
    hdrs = lower_headers(result)
    for name in _RESET_HEADERS:
        raw = str(hdrs.get(name) or "").strip()
        if not re.fullmatch(r"\d+(\.\d+)?", raw):
            continue
        number = float(raw)
        if number > 1_000_000_000:          # a Unix time (seconds, or milliseconds from some providers)
            if number > 100_000_000_000:
                number /= 1000
            return datetime.fromtimestamp(number, tz=timezone.utc)
        return now + timedelta(seconds=number)
    return None


def calendar_reset(period: str | None, now: datetime | None = None) -> datetime | None:
    """The next reset for a provider whose quota runs per calendar period in UTC.

    ``period`` is "hourly-utc", "daily-utc" (00:00 UTC next day) or "monthly-utc" (00:00 UTC on the 1st).
    """
    now = now or datetime.now(timezone.utc)
    if period == "hourly-utc":
        return now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    if period == "daily-utc":
        return now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    if period == "monthly-utc":
        first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return (first + timedelta(days=32)).replace(day=1)
    return None


def describe_reset(reset: datetime | None, now: datetime | None = None) -> str:
    """'at 2026-12-21 00:00 UTC (in 12h 38m)', or a plain sentence when the time is unknown."""
    if reset is None:
        return "when the provider's quota period resets (it did not say when)"
    now = now or datetime.now(timezone.utc)
    left = max(0, int((reset - now).total_seconds()))
    days, rest = divmod(left, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    parts = ([f"{days}d"] if days else []) + ([f"{hours}h"] if hours or days else []) + [f"{minutes}m"]
    return f"at {reset.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC (in {' '.join(parts)})"


def blocked_result(url: str) -> dict:
    """What fetch_url returns, without sending anything, once a host's quota is known to be used up."""
    return {"content": None, "code": None, "headers": None, "realurl": url, "status": BLOCKED_STATUS}
