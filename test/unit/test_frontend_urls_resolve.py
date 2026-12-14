"""Every API address the frontend calls must be a real /api/v1/ route.

The older unversioned /api/ paths were removed, so a frontend that still used one (or invented one) would fail only
when somebody clicked the button. This reads the address strings out of the frontend source and matches each against
the application's route table.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from spiderfoot.api.main import app

FRONTEND = Path(__file__).resolve().parents[2] / "frontend" / "src"
LITERAL = re.compile(r"""[`'"](/api/v1/[^`'"\s]*)[`'"]""")
# Not part of the REST API: the agents service is reached through nginx, not this application
SKIP = ("/api/v1/agents/",)

# The generated client (src/api/generated) is not used by any page and was generated against an older route table.
GENERATED = "api/generated"

# Addresses the real client (src/lib/api.ts) may call although no route answers them. Empty since every such call was fixed;
# add an entry only with a reason. The list may only shrink (the second test enforces it).
KNOWN_NO_ROUTE: set[str] = set()


def _route_regexes():
    out = []
    for r in app.routes:
        contexts = list(r.effective_route_contexts()) if type(r).__name__ == "_IncludedRouter" else [r]
        for c in contexts:
            if getattr(c, "path_regex", None) is not None:
                out.append((c.path_regex, set(getattr(c, "methods", None) or [])))
    return out


def _addresses():
    found = {}
    for path in FRONTEND.rglob("*.ts*"):
        if "__tests__" in path.parts or GENERATED in path.as_posix():
            continue
        for m in LITERAL.finditer(path.read_text(errors="ignore")):
            url = re.sub(r"\$\{[^}]*\}", "x", m.group(1)).split("?")[0]
            url = re.sub(r"\{[^}]*\}", "x", url).rstrip("/") or "/"
            if url.startswith(SKIP):
                continue
            found.setdefault(url, str(path.relative_to(FRONTEND)))
    return found


def test_every_frontend_address_is_a_real_v1_route():
    regexes = [rx for rx, _ in _route_regexes()]
    missing = {u: f for u, f in sorted(_addresses().items())
               if u not in KNOWN_NO_ROUTE and not any(rx.match(u) or rx.match(u + "/") for rx in regexes)}
    assert not missing, "frontend calls addresses that are not routes:\n" + "\n".join(f"  {u}   ({f})" for u, f in missing.items())


def test_the_known_no_route_list_only_shrinks():
    regexes = [rx for rx, _ in _route_regexes()]
    found = _addresses()
    fixed = sorted(u for u in KNOWN_NO_ROUTE if u not in found or any(rx.match(u) or rx.match(u + "/") for rx in regexes))
    assert not fixed, "these now resolve or are gone: delete them from KNOWN_NO_ROUTE:\n" + "\n".join(fixed)


def test_no_frontend_address_uses_the_removed_unversioned_path():
    bad = []
    pat = re.compile(r"""[`'"](/api/(?!v1/|v1\b|docs|redoc|openapi)[^`'"\s]*)[`'"]""")
    for path in FRONTEND.rglob("*.ts*"):
        if "__tests__" in path.parts:
            continue
        bad += [f"{m.group(1)}  ({path.relative_to(FRONTEND)})" for m in pat.finditer(path.read_text(errors="ignore"))]
    assert not bad, "\n".join(bad)


CALL = re.compile(r"""\bapi\.(get|post|put|patch|delete)\b(?:<[^()]*>)?\(\s*[`'"](/api/v1/[^`'"\s]*)[`'"]""")


def _calls():
    for path in FRONTEND.rglob("*.ts*"):
        if "__tests__" in path.parts or GENERATED in path.as_posix():
            continue
        for m in CALL.finditer(path.read_text(errors="ignore")):
            url = re.sub(r"\$\{[^}]*\}", "x", m.group(2)).split("?")[0]
            url = re.sub(r"\{[^}]*\}", "x", url).rstrip("/") or "/"
            if not url.startswith(SKIP):
                yield m.group(1).upper(), url, str(path.relative_to(FRONTEND))


def test_every_frontend_call_uses_a_method_the_route_accepts():
    """A right address with the wrong method (PUT where the route takes PATCH) answers 405 only when clicked."""
    routes = _route_regexes()
    calls = sorted(set(_calls()))
    assert calls, "the call pattern matches nothing: api.ts has changed shape"
    wrong = []
    for method, url, where in calls:
        allowed = set()
        for rx, methods in routes:
            if rx.match(url) or rx.match(url + "/"):
                allowed |= methods
        if allowed and method not in allowed:
            wrong.append(f"  {method} {url} (route accepts {sorted(allowed)}; {where})")
    assert not wrong, "frontend uses a method the route does not accept:\n" + "\n".join(wrong)
