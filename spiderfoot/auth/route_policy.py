# -*- coding: utf-8 -*-
"""
One default-deny role rule for every ``/api/v1/`` route.

Until this module existed a route only checked a role if its author remembered to add ``Depends(require_permission(..))``.
Most did not (the audit found 364 of 429 routes that checked sign-in only), so a viewer could create users' API keys,
delete scans or change global settings.  The policy below fixes that in one place:

* every route is matched to the permission it needs (method + path);
* a route nobody mapped needs ``system:admin`` (default deny), so a new route can never silently be open to a viewer;
* a route with its own ``Depends(require_permission(..))`` keeps it -- this rule is a floor, never a loosening.

``AUTHENTICATED`` marks routes any signed-in user may call (their own profile, their own sessions, the audit log).
The emergency switch ``SF_RBAC_ENFORCE=false`` turns the whole rule off (see ``docs/accounts.md``).
"""

from __future__ import annotations

import re
from typing import Optional

#: Any signed-in user may call the route (no particular permission).
AUTHENTICATED = "authenticated"
#: Used when no rule matches: administrators only.
DEFAULT_PERMISSION = "system:admin"

_READ = frozenset({"GET", "HEAD"})
API_PREFIX = "/api/v1/"

# ---------------------------------------------------------------------------
# Path-specific rules.  First match wins.  (methods or None for all, regex on the path after /api/v1/, permission)
# ---------------------------------------------------------------------------
_RULES: list[tuple[Optional[frozenset], str, str]] = [
    # --- sign-in and self-service: any signed-in user, only about themselves ---
    (None, r"auth/(login|login/mfa|refresh|status|logout|me|password|ldap/login)$", AUTHENTICATED),
    (None, r"auth/mfa(/(setup|enable|disable|recovery-codes))?$", AUTHENTICATED),
    (None, r"auth/sessions(/[^/]+)?$", AUTHENTICATED),
    (None, r"auth/api-keys/mine$", AUTHENTICATED),
    (frozenset({"POST"}), r"auth/api-keys$", AUTHENTICATED),            # role capped at the creator's own role in the route
    (None, r"auth/api-keys/[^/]+(/revoke)?$", AUTHENTICATED),           # ownership checked in the route (PATCH has its own)
    (None, r"auth/sso/(providers|oauth2/login/[^/]+|callback/[^/]+|saml/(login|acs)/[^/]+)$", AUTHENTICATED),
    (frozenset({"POST"}), r"auth/users/[^/]+/mfa/reset$", "user:update"),
    (_READ, r"auth/users(/[^/]+)?$", "user:read"),
    (None, r"auth/users(/.*)?$", "user:update"),
    (None, r"auth/api-keys(/.*)?$", "user:update"),
    (None, r"auth/sso/.*", "config:write"),
    # --- audit log: everyone may read it, nobody can change it here ---
    (_READ, r"audit(/.*)?$", AUTHENTICATED),
    # --- roles: look yourself up freely, change roles as an admin ---
    (_READ, r"rbac(/(roles(/[^/]+)?|check|me))?$", AUTHENTICATED),
    (frozenset({"POST"}), r"rbac/v2/check$", AUTHENTICATED),
    (_READ, r"rbac/v2/.*", "user:read"),
    (None, r"rbac(/.*)?", "system:admin"),
    # --- scans ---
    (_READ, r"scans/schedules(/.*)?$", "schedule:read"),
    (frozenset({"DELETE"}), r"scans/schedules/[^/]+$", "schedule:delete"),
    (None, r"scans/schedules(/.*)?$", "schedule:update"),
    (frozenset({"POST"}), r"scans/(bulk/stop|[^/]+/stop)$", "scan:abort"),
    (frozenset({"POST"}), r"scans(/(rerun-multi|bulk/archive))?$", "scan:create"),
    (frozenset({"POST"}), r"scans/[^/]+/(clone|rerun|retry|start|iac|correlations/run)$", "scan:create"),
    (frozenset({"POST"}), r"scans/[^/]+/(results|progress)$", "scan:read"),   # query bodies, they change nothing
    (frozenset({"DELETE"}), r"scans/(bulk/delete|[^/]+(/full)?)$", "scan:delete"),
    (frozenset({"POST"}), r"scans/bulk/delete$", "scan:delete"),
    # --- documents to investigate ---
    (_READ, r"documents(/[^/]+)?$", "scan:read"),
    (frozenset({"POST"}), r"documents$", "scan:create"),
    (frozenset({"DELETE"}), r"documents/[^/]+$", "scan:delete"),
    # --- settings and data that change the whole system ---
    (_READ, r"config/(environment|sources|history|diff|api-keys.*|credentials|export)$", "config:write"),
    (_READ, r"config/(scan-defaults|workspace-defaults|summary)$", "scan:read"),
    (_READ, r"config(/.*)?$", "config:read"),
    (None, r"config(/.*)?$", "config:write"),
    (_READ, r"data/global-options$", "config:read"),
    (_READ, r"data/modules/[^/]+/options$", "config:read"),
    (_READ, r"data/modules(/.*)?$", "scan:read"),                        # the module lists every page shows
    (None, r"data/modules/.*", "config:write"),
    (_READ, r"(data|modules|module-config|event-types|scan-profiles|search-types)(/.*)?$", "scan:read"),
    (None, r"(modules|module-config)(/.*)?$", "config:write"),
    # --- engines, schedules, rate limits, retention, notifications ---
    (_READ, r"engines(/.*)?$", "engine:read"),
    (frozenset({"POST"}), r"engines/validate$", "engine:read"),
    (frozenset({"POST"}), r"engines$", "engine:create"),
    (frozenset({"DELETE"}), r"engines/.*", "engine:delete"),
    (None, r"engines(/.*)?$", "engine:update"),
    (_READ, r"schedules(/.*)?$", "schedule:read"),
    (frozenset({"POST"}), r"schedules/[^/]+/trigger$", "schedule:trigger"),
    (frozenset({"POST"}), r"schedules$", "schedule:create"),
    (frozenset({"DELETE"}), r"schedules/.*", "schedule:delete"),
    (None, r"schedules(/.*)?$", "schedule:update"),
    (_READ, r"rate-limits(/.*)?$", "ratelimit:read"),
    (None, r"rate-limits(/.*)?$", "ratelimit:write"),
    (_READ, r"retention(/.*)?$", "config:read"),
    (None, r"retention(/.*)?$", "config:write"),
    (_READ, r"(notification-rules|webhooks|webhook-delivery)(/.*)?$", "notification:read"),
    (None, r"(notification-rules|webhooks|webhook-delivery)(/.*)?$", "notification:write"),
    # --- users' groups, tenants, SSO: administration ---
    (_READ, r"(groups|tenants)(/.*)?$", "user:read"),
    (None, r"groups(/.*)?$", "user:update"),
    (None, r"(tenants|sso|keys|settings|ai)(/.*)?$", "system:admin"),
    # --- reports and exports ---
    (_READ, r"(reports|report-templates)(/.*)?$", "report:read"),
    (frozenset({"POST"}), r"(stix|sarif)/export$", "report:read"),
    (frozenset({"POST"}), r"report-templates/render$", "report:read"),
    (None, r"(reports|report-templates)(/.*)?$", "report:create"),
    (_READ, r"(stix|sarif|taxii2)(/.*)?$", "report:read"),
    # --- reading with a POST body (queries, comparisons) ---
    (frozenset({"POST"}), r"(frontend|scan-comparison)(/.*)?$", "scan:read"),
    (_READ, r"(frontend|scan-comparison|visualization|stealth-stats|target|correlations?|correlation-rules|asm|rag|workspaces|tags|tasks|monitor|ai-config|scan-metrics)(/.*)?$", "scan:read"),
    (_READ, r"metrics$", "system:health"),
    (frozenset({"POST"}), r"scan-metrics/reset$", "system:admin"),
    # --- things that change shared data ---
    (None, r"correlation-rules(/.*)?$", "config:write"),
    (frozenset({"DELETE"}), r"(workspaces|asm|rag|tags|tasks|monitor)(/.*)?$", "scan:delete"),
    (frozenset({"POST"}), r"workspaces/[^/]+/multi-scan$", "scan:create"),       # it starts scans
    (None, r"(workspaces|asm|rag|tags|correlations|tasks|ai-config|websearch)(/.*)?$", "scan:update"),
    (None, r"monitor(/.*)?$", "schedule:update"),
    # --- GraphQL: reading here; each mutation checks its own permission ---
    (None, r"graphql(/.*)?$", "scan:read"),
]
_COMPILED = [(m, re.compile(p), perm) for m, p, perm in _RULES]



def permission_for(method: str, path: str) -> tuple[str, bool]:
    """Return ``(permission, explicit)`` for a request.

    ``explicit`` is False when nothing matched and the default-deny permission was returned.
    """
    method = method.upper()
    if not path.startswith(API_PREFIX):
        return AUTHENTICATED, True            # not an API path: not this rule's business
    rel = path[len(API_PREFIX):].strip("/")
    for methods, rx, perm in _COMPILED:
        if (methods is None or method in methods) and rx.fullmatch(rel):
            return perm, True
    if rel == "scans" or rel.startswith("scans/"):
        return ("scan:read" if method in _READ else "scan:update"), True
    return DEFAULT_PERMISSION, False


def lowest_role(permission: str) -> str:
    """The lowest role that holds ``permission`` (for the API documentation)."""
    from spiderfoot.auth.rbac import Role, has_permission
    for role in sorted(Role, key=lambda r: r.level):
        if has_permission(role, permission):
            return role.value
    return "admin"


def install_openapi_permissions(app) -> None:
    """Show the permission each route needs in ``/api/docs`` (``x-required-permission`` plus a line in the description)."""
    original = app.openapi

    def openapi():
        if app.openapi_schema:
            return app.openapi_schema
        schema = original()
        for path, item in schema.get("paths", {}).items():
            for method, op in item.items():
                if method.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE"} or not isinstance(op, dict):
                    continue
                perm, _ = permission_for(method, path)
                if perm == AUTHENTICATED:
                    note = "**Access:** any signed-in user."
                else:
                    note = f"**Access:** permission `{perm}` (role `{lowest_role(perm)}` and above); otherwise HTTP 403."
                    op["x-required-permission"] = perm
                op["description"] = (op.get("description") or op.get("summary") or "") + "\n\n" + note
        app.openapi_schema = schema
        return schema

    app.openapi = openapi
