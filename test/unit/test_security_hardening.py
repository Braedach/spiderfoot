"""Tests for security hardening — Cycles 42-50.

Covers:
    - Cycle 46: CSRF protection on GraphQL endpoint
    - Cycle 47: Auth rate-limit tier mapping
"""
from __future__ import annotations

import asyncio
import os
import unittest
from unittest.mock import MagicMock

class TestCSRFMiddleware(unittest.TestCase):
    """Verify CSRF middleware logic."""

    def setUp(self):
        from spiderfoot.api.csrf_middleware import CSRFMiddleware, CSRFConfig
        self.CSRFMiddleware = CSRFMiddleware
        self.CSRFConfig = CSRFConfig

    def test_config_from_env_enabled_by_default(self):
        cfg = self.CSRFConfig.from_env()
        self.assertTrue(cfg.enabled)
        self.assertIn("/api/v1/graphql", cfg.protected_paths)

    def test_config_from_env_disabled(self):
        os.environ["SF_CSRF_ENABLED"] = "false"
        try:
            cfg = self.CSRFConfig.from_env()
            self.assertFalse(cfg.enabled)
        finally:
            del os.environ["SF_CSRF_ENABLED"]

    def test_config_allowed_origins_from_env(self):
        os.environ["SF_CSRF_ALLOWED_ORIGINS"] = "https://a.com, https://b.com"
        try:
            cfg = self.CSRFConfig.from_env()
            self.assertEqual(cfg.allowed_origins, ["https://a.com", "https://b.com"])
        finally:
            del os.environ["SF_CSRF_ALLOWED_ORIGINS"]

    def test_safe_methods_pass(self):
        """GET requests to protected paths should pass without custom header."""
        from spiderfoot.api.csrf_middleware import _SAFE_METHODS
        self.assertIn("GET", _SAFE_METHODS)
        self.assertIn("HEAD", _SAFE_METHODS)
        self.assertIn("OPTIONS", _SAFE_METHODS)

    def test_csrf_headers_defined(self):
        from spiderfoot.api.csrf_middleware import _CSRF_HEADERS
        self.assertIn("x-requested-with", _CSRF_HEADERS)
        self.assertIn("x-sf-csrf", _CSRF_HEADERS)

    def test_has_csrf_header_positive(self):
        """Request with X-Requested-With should satisfy CSRF check."""
        request = MagicMock()
        request.headers = {"x-requested-with": "XMLHttpRequest"}
        self.assertTrue(self.CSRFMiddleware._has_csrf_header(request))

    def test_has_csrf_header_negative(self):
        """Request without custom headers should fail CSRF check."""
        request = MagicMock()
        request.headers = {"content-type": "application/json"}
        self.assertFalse(self.CSRFMiddleware._has_csrf_header(request))

    def test_ws_origin_validation_same_origin(self):
        """WebSocket from same origin should pass."""
        cfg = self.CSRFConfig(enabled=True, allowed_origins=[])
        mw = self.CSRFMiddleware.__new__(self.CSRFMiddleware)
        mw.config = cfg
        request = MagicMock()
        request.headers = {"origin": "https://localhost", "host": "localhost"}
        self.assertTrue(mw._validate_ws_origin(request))

    def test_ws_origin_validation_cross_origin_rejected(self):
        """WebSocket from different origin should be rejected."""
        cfg = self.CSRFConfig(enabled=True, allowed_origins=[])
        mw = self.CSRFMiddleware.__new__(self.CSRFMiddleware)
        mw.config = cfg
        request = MagicMock()
        request.headers = {"origin": "https://evil.com", "host": "localhost"}
        self.assertFalse(mw._validate_ws_origin(request))

    def test_ws_origin_validation_allowed_list(self):
        """WebSocket with origin in allowed list should pass."""
        cfg = self.CSRFConfig(
            enabled=True,
            allowed_origins=["https://app.example.com"],
        )
        mw = self.CSRFMiddleware.__new__(self.CSRFMiddleware)
        mw.config = cfg
        request = MagicMock()
        request.headers = {"origin": "https://app.example.com", "host": "localhost"}
        self.assertTrue(mw._validate_ws_origin(request))


# ---------------------------------------------------------------------------
# Cycle 47: Auth rate-limit tier mapping
# ---------------------------------------------------------------------------


class TestAuthRateLimitTier(unittest.TestCase):
    """Verify /api/v1/auth maps to the 'auth' rate-limit tier."""

    def test_auth_in_route_tier_map(self):
        from spiderfoot.api.rate_limit_middleware import ROUTE_TIER_MAP
        self.assertIn("/api/auth", ROUTE_TIER_MAP)
        self.assertEqual(ROUTE_TIER_MAP["/api/auth"], "auth")

    def test_auth_tier_limit(self):
        from spiderfoot.api.rate_limit_middleware import DEFAULT_TIER_LIMITS
        self.assertIn("auth", DEFAULT_TIER_LIMITS)
        requests, window = DEFAULT_TIER_LIMITS["auth"]
        self.assertLessEqual(requests, 10, "Auth tier should allow ≤10 req/min")

    def test_login_endpoint_override(self):
        from spiderfoot.api.rate_limit_middleware import DEFAULT_ENDPOINT_OVERRIDES
        self.assertIn("/api/auth/login", DEFAULT_ENDPOINT_OVERRIDES)
        requests, window = DEFAULT_ENDPOINT_OVERRIDES["/api/auth/login"]
        self.assertLessEqual(requests, 5, "Login should allow ≤5 req/min")

    def test_register_endpoint_override(self):
        from spiderfoot.api.rate_limit_middleware import DEFAULT_ENDPOINT_OVERRIDES
        self.assertIn("/api/auth/register", DEFAULT_ENDPOINT_OVERRIDES)

    def test_config_uses_endpoint_overrides_by_default(self):
        from spiderfoot.api.rate_limit_middleware import RateLimitConfig
        cfg = RateLimitConfig()
        self.assertIn("/api/auth/login", cfg.endpoint_overrides)


if __name__ == "__main__":
    unittest.main()
