# -*- coding: utf-8 -*-
"""Applies :mod:`spiderfoot.auth.route_policy` to every ``/api/v1/`` request.

Installed *inside* the auth middleware (so ``request.state.user`` is already set) and skipped when
``SF_RBAC_ENFORCE=false``, for CORS preflights, and for public paths and requests with no user (the auth middleware has
already answered those).
"""

from __future__ import annotations

import logging

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from spiderfoot.auth.middleware import _is_public_path
from spiderfoot.auth import token_restrictions as tr
from spiderfoot.auth.rbac import rbac_enforced
from spiderfoot.auth.route_policy import API_PREFIX, AUTHENTICATED, permission_for

log = logging.getLogger("spiderfoot.auth.role_policy")


class RolePolicyMiddleware:
    """Pure ASGI middleware: 403 when the signed-in user's role lacks the permission the route needs."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    @staticmethod
    def _token_refusal(scope, user):
        """The response for a request an access token's own limits forbid, else None."""
        if not getattr(user, "api_key_id", ""):
            return None                        # a signed-in session, not a token
        meta = getattr(user, "metadata", None) or {}
        path, method = scope["path"], scope["method"]
        if not tr.check_endpoint(meta, path):
            return _refuse(403, "This access token is not allowed to call this address (its endpoint list does not include it)",
                           {"X-Token-Restriction": "allowed_endpoints"})
        if tr.has_module_limit(meta) and tr.starts_scan_from_stored_list(method, path):
            return _refuse(403, "This access token is limited to certain modules, so it can only start scans with POST /api/v1/scans "
                                "and an explicit module list (rerun, clone, retry, workspace and schedule starts use stored lists)",
                           {"X-Token-Restriction": "allowed_modules"})
        wait = tr.check_rate(meta, user.api_key_id)
        if wait:
            return _refuse(429, f"This access token is over its limit of {meta.get('rate_limit')} requests a minute",
                           {"Retry-After": str(wait), "X-Token-Restriction": "rate_limit"})
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] == "OPTIONS" or not scope["path"].startswith(API_PREFIX):
            await self.app(scope, receive, send)
            return
        if _is_public_path(scope["path"]):
            await self.app(scope, receive, send)
            return

        user = getattr(Request(scope).state, "user", None)
        if user is None:                       # auth switched off, or the auth middleware already refused
            await self.app(scope, receive, send)
            return

        refusal = self._token_refusal(scope, user)    # the limits on an access token apply whatever the role switch says
        if refusal is not None:
            await refusal(scope, receive, send)
            return
        if not rbac_enforced():
            await self.app(scope, receive, send)
            return

        permission, _explicit = permission_for(scope["method"], scope["path"])
        if permission != AUTHENTICATED and not user.has_permission(permission):
            role = getattr(user.role, "value", str(user.role))
            log.warning("403 %s %s: role %s lacks %s", scope["method"], scope["path"], role, permission)
            response = JSONResponse(
                status_code=403,
                content={
                    "detail": f"Permission denied: requires '{permission}'",
                    "required_permission": permission,
                    "your_role": role,
                },
                headers={"X-Required-Permission": permission},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _refuse(status: int, detail: str, headers: dict | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail}, headers=headers or {})


def install_role_policy(app) -> None:
    """Add the middleware; call it *before* ``install_auth_middleware`` so it runs after authentication."""
    app.add_middleware(RolePolicyMiddleware)
