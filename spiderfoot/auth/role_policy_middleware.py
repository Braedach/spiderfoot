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
from spiderfoot.auth.rbac import rbac_enforced
from spiderfoot.auth.route_policy import API_PREFIX, AUTHENTICATED, permission_for

log = logging.getLogger("spiderfoot.auth.role_policy")


class RolePolicyMiddleware:
    """Pure ASGI middleware: 403 when the signed-in user's role lacks the permission the route needs."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] == "OPTIONS" or not scope["path"].startswith(API_PREFIX):
            await self.app(scope, receive, send)
            return
        if not rbac_enforced() or _is_public_path(scope["path"]):
            await self.app(scope, receive, send)
            return

        user = getattr(Request(scope).state, "user", None)
        if user is None:                       # auth switched off, or the auth middleware already refused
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


def install_role_policy(app) -> None:
    """Add the middleware; call it *before* ``install_auth_middleware`` so it runs after authentication."""
    app.add_middleware(RolePolicyMiddleware)
