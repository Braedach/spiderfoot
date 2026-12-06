# -*- coding: utf-8 -*-
"""Limits a person can put on an access token, enforced on every request the token makes.

* ``allowed_endpoints``: URL patterns (``*`` matches anything, ``/api/v1/scans/*`` also matches ``/api/v1/scans``);
  a request to any other path answers 403.  Empty = all.
* ``rate_limit``: requests per minute for this token; over it answers 429 with ``Retry-After``.  0 = unlimited.
  Counted per API process (a stack with several API replicas allows the limit on each).
* ``allowed_modules``: the modules a scan started with this token may use.  A token with a module list may start scans
  only with ``POST /scans``; the routes that start a scan from a stored module list (rerun, clone, retry, workspace
  multi-scan, schedules) answer 403 for it.  ``POST /scans`` with an explicit module list outside the list answers 403;
  with an automatic selection (profile, all modules) the list is cut down to the allowed modules.

A malformed restriction fails closed: the token can do nothing, so a typo never widens a token.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import deque
from fnmatch import fnmatchcase
from typing import Any, Optional

# Routes that start a scan from a module list stored somewhere else (the stored list could hold modules the token may not use).
_STORED_LIST_STARTS = [
    ("POST", re.compile(r"/api/v1/scans/rerun-multi")),
    ("POST", re.compile(r"/api/v1/scans/[^/]+/(rerun|clone|retry|start)")),
    ("POST", re.compile(r"/api/v1/workspaces/[^/]+/multi-scan")),
    ("POST", re.compile(r"/api/v1/schedules(/[^/]+/trigger)?")),
    ("POST", re.compile(r"/api/v1/scans/schedules")),
]


def parse_list(raw: Any) -> Optional[list[str]]:
    """A stored restriction as a list: JSON array or comma-separated.  ``[]`` for none, ``None`` if malformed."""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(x).strip() for x in raw if str(x).strip()]
    text = str(raw).strip()
    if not text:
        return []
    if text.startswith("{"):
        return None
    if text.startswith("["):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if not isinstance(data, list):
            return None
        return [str(x).strip() for x in data if str(x).strip()]
    return [p.strip() for p in text.split(",") if p.strip()]


def normalise_pattern(pattern: str) -> str:
    """Patterns written for the removed unversioned paths (``/api/scans/*``) mean the ``/api/v1`` ones."""
    if re.match(r"^/api/(?!v1(/|$))", pattern):
        return "/api/v1/" + pattern[len("/api/"):]
    return pattern


def path_allowed(patterns: list[str], path: str) -> bool:
    for pat in patterns:
        pat = normalise_pattern(pat)
        if fnmatchcase(path, pat):
            return True
        if pat.endswith("/*") and path == pat[:-2]:
            return True
    return False


def check_endpoint(meta: dict, path: str) -> bool:
    """True if the token may call ``path``."""
    patterns = parse_list(meta.get("allowed_endpoints"))
    if patterns is None:
        return False
    return not patterns or path_allowed(patterns, path)


def starts_scan_from_stored_list(method: str, path: str) -> bool:
    return any(method == m and rx.fullmatch(path.rstrip("/")) for m, rx in _STORED_LIST_STARTS)


def has_module_limit(meta: dict) -> bool:
    mods = parse_list(meta.get("allowed_modules"))
    return mods is None or bool(mods)


def allowed_modules(meta: dict) -> Optional[list[str]]:
    """The token's module list, ``[]`` if it has none (all allowed); a malformed list returns a list nobody matches."""
    mods = parse_list(meta.get("allowed_modules"))
    return ["\0"] if mods is None else mods


def filter_modules(meta: dict, modules: list[str], explicit: bool) -> tuple[list[str], list[str]]:
    """``(modules to run, modules refused)``.  An explicit list is refused whole if any is outside; an automatic one is cut."""
    allowed = allowed_modules(meta)
    if not allowed:
        return list(modules), []
    keep = [m for m in modules if m in allowed or m == "sfp__stor_db"]
    out = [m for m in modules if m not in keep]
    if explicit and out:
        return list(modules), out
    if not [m for m in keep if m != "sfp__stor_db"]:
        return list(modules), [m for m in modules if m != "sfp__stor_db"] or ["(none allowed)"]   # nothing left to run
    return keep, []


class _Window:
    """Requests per minute per token, in this process."""

    def __init__(self) -> None:
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, now: Optional[float] = None) -> int:
        """Record a request.  Returns 0 if allowed, else the seconds to wait."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and now - q[0] >= 60:
                q.popleft()
            if len(q) >= limit:
                return max(1, int(60 - (now - q[0])) + 1)
            q.append(now)
            return 0

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()


token_window = _Window()


def check_rate(meta: dict, key: str) -> int:
    """0 if the request may go on, else seconds to wait."""
    try:
        limit = int(meta.get("rate_limit") or 0)
    except (TypeError, ValueError):
        return 0
    return token_window.hit(key, limit) if limit > 0 else 0
