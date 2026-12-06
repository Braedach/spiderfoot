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

# Addresses the real client (src/lib/api.ts) calls that have NO route behind them. They answered 404 before the unversioned
# /api/ paths were removed as well: the backend names the route differently or never had it. Each is a feature that does not
# work yet. The list may only shrink: fix the call or the route and delete the entry (the second test enforces it).
KNOWN_NO_ROUTE = {
    "/api/v1/asm/assets/x/link/x",
    "/api/v1/frontend-data/facets", "/api/v1/frontend-data/module-health", "/api/v1/frontend-data/results/filter",
    "/api/v1/frontend-data/scan-diff", "/api/v1/frontend-data/threat-map", "/api/v1/frontend-data/timeline",
    "/api/v1/notification-rules/x/evaluate", "/api/v1/notification-rules/x/history",
    "/api/v1/rate-limits/endpoint-overrides", "/api/v1/rate-limits/reset", "/api/v1/rate-limits/tiers",
    "/api/v1/report-templates/x/render", "/api/v1/reports/x/pdf", "/api/v1/reports/x/preview",
    "/api/v1/retention/rules/x/enforce", "/api/v1/retention/rules/x/preview",
    "/api/v1/tags/x/assign", "/api/v1/tags/x/unassign", "/api/v1/webhooks/x/history",
}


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
