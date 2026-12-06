"""
API versioning support for SpiderFoot.

Provides:
- Version-prefixed route mounting (/api/v1/...)
- Backwards-compatible /api/... redirects
- Version negotiation via Accept-Version header
- Deprecation warning headers for unversioned routes

Usage:
    from spiderfoot.api.versioning import mount_versioned_routers
    mount_versioned_routers(app, routers)
"""
from __future__ import annotations

import logging
from collections.abc import Callable

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

log = logging.getLogger("spiderfoot.api.versioning")

# Current and supported API versions
CURRENT_API_VERSION = "v1"
SUPPORTED_VERSIONS = ["v1"]

# Routes that should NOT be versioned (health probes, metrics, docs)
UNVERSIONED_PREFIXES = ("/health", "/metrics", "/api/docs", "/api/redoc",
                        "/api/openapi.json", "/ws")


class LegacyApiPathMiddleware(BaseHTTPMiddleware):
    """Answers 410 Gone, naming the new path, to the older unversioned /api/ paths (before any sign-in check)."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path
        if is_removed_legacy_path(path):
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=410, content={"error": {
                "code": "API_PATH_REMOVED",
                "message": f"The older /api/ paths were removed. Use /api/{CURRENT_API_VERSION}{path[4:]}",
                "status": 410,
            }}, headers={"Link": f'</api/{CURRENT_API_VERSION}{path[4:]}>; rel="successor-version"'})
        return await call_next(request)


def is_removed_legacy_path(path: str) -> bool:
    """True for /api/<something> that is neither /api/v1/..., nor the interactive docs and OpenAPI file."""
    if not path.startswith("/api/"):
        return False
    if path == f"/api/{CURRENT_API_VERSION}" or path.startswith(f"/api/{CURRENT_API_VERSION}/"):
        return False
    return not any(path == p or path.startswith(p + "/") for p in ("/api/docs", "/api/redoc", "/api/openapi.json"))


class ApiVersionMiddleware(BaseHTTPMiddleware):
    """Middleware that:
    1. Adds X-API-Version response header to all versioned responses.
    2. Recognises Accept-Version header for future version negotiation.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Add API version headers to responses."""
        path = request.url.path

        # Skip non-API routes
        is_api = path.startswith("/api") or path.startswith("/ws")
        if not is_api:
            return await call_next(request)

        # Skip unversioned special routes
        for prefix in UNVERSIONED_PREFIXES:
            if path.startswith(prefix):
                return await call_next(request)

        response = await call_next(request)

        # Always declare the version that served the request
        response.headers["X-API-Version"] = CURRENT_API_VERSION

        # Log Accept-Version header if provided (for future negotiation)
        accept_version = request.headers.get("Accept-Version")
        if accept_version and accept_version not in SUPPORTED_VERSIONS:
            log.warning("Client requested unsupported API version: %s", accept_version)

        return response


def create_versioned_router() -> APIRouter:
    """Create the top-level v1 router that all domain routers attach to."""
    return APIRouter(prefix=f"/api/{CURRENT_API_VERSION}")


def mount_versioned_routers(
    app: FastAPI,
    router_configs: list[tuple[APIRouter, str, list[str]]],
    *,
    keep_legacy: bool = True,
) -> None:
    """Mount the REST routers under /api/v1/ only.

    The older unversioned /api/ paths were removed: they doubled every route that has to be protected and
    their Deprecation header carried a sunset date that had long passed. WebSocket routes are mounted
    under /ws/v1/ and, while ``keep_legacy`` is set, the older /ws/ as well.

    Args:
        app: FastAPI application instance.
        router_configs: List of (router, prefix, tags) tuples.
            prefix is the mount prefix (e.g. "/api" for REST routers).
        keep_legacy: Also mount WebSocket routes under /ws/ (REST routes are never mounted under /api/ any more).
    """
    for router, prefix, tags in router_configs:
        # Determine versioned prefix
        if prefix == "/api":
            versioned_prefix = f"/api/{CURRENT_API_VERSION}"
        elif prefix == "/ws":
            versioned_prefix = f"/ws/{CURRENT_API_VERSION}"
        else:
            # No prefix or special prefix — mount as-is
            app.include_router(router, prefix=prefix, tags=tags)
            continue

        # Mount versioned route
        app.include_router(router, prefix=versioned_prefix, tags=tags)

        # The older /ws path stays; the older /api path does not
        if keep_legacy and prefix == "/ws":
            app.include_router(router, prefix=prefix, tags=tags)

    log.info(
        "API versioning enabled: current=%s, supported=%s, legacy=%s",
        CURRENT_API_VERSION, SUPPORTED_VERSIONS, keep_legacy,
    )


def install_api_versioning(app: FastAPI) -> None:
    """Install the API version middleware on the app."""
    app.add_middleware(ApiVersionMiddleware)
    log.info("API version middleware installed")


def install_legacy_path_gone(app: FastAPI) -> None:
    """Answer 410 to the removed /api/ paths. Install it after the sign-in check so it runs before it."""
    app.add_middleware(LegacyApiPathMiddleware)


def get_version_info() -> dict:
    """Return API version metadata for health/info endpoints."""
    return {
        "current": CURRENT_API_VERSION,
        "supported": SUPPORTED_VERSIONS,
        "deprecated": [],
    }
