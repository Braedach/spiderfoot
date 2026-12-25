"""One default-deny role rule for every /api/v1 route (a viewer used to be able to change settings and delete scans)."""
from __future__ import annotations

import re

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from spiderfoot.auth.rbac import Role, UserContext
from spiderfoot.auth.route_policy import AUTHENTICATED, DEFAULT_PERMISSION, permission_for


def _routes():
    from spiderfoot.api.main import app
    for r in app.routes:
        ctxs = [r] if isinstance(r, APIRoute) else (r.effective_route_contexts() if type(r).__name__ == "_IncludedRouter" else [])
        for c in ctxs:
            if c.path.startswith("/api/v1/"):
                for m in sorted(c.methods - {"HEAD", "OPTIONS"}):
                    yield m, re.sub(r"\{[^}]+\}", "x", c.path)


def test_every_route_is_mapped_so_nothing_falls_to_the_default():
    unmapped = [(m, p) for m, p in _routes() if not permission_for(m, p)[1]]
    assert unmapped == [], "map these in spiderfoot/auth/route_policy.py (they would need system:admin):\n" + "\n".join(map(str, unmapped))


def test_an_unknown_route_needs_admin():
    assert permission_for("GET", "/api/v1/not-a-real-area") == (DEFAULT_PERMISSION, False)
    assert not Role.OPERATOR.level >= Role.ADMIN.level


# (method, path, lowest role that may call it)
MATRIX = [
    ("GET", "/api/v1/scans", Role.VIEWER),
    ("GET", "/api/v1/scans/abc/events", Role.VIEWER),
    ("POST", "/api/v1/scans", Role.ANALYST),
    ("POST", "/api/v1/scans/abc/stop", Role.ANALYST),
    ("PATCH", "/api/v1/scans/abc/notes", Role.ANALYST),
    ("DELETE", "/api/v1/scans/abc", Role.OPERATOR),
    ("POST", "/api/v1/scans/bulk/delete", Role.OPERATOR),
    ("GET", "/api/v1/audit", Role.VIEWER),
    ("GET", "/api/v1/audit/stats", Role.VIEWER),
    ("GET", "/api/v1/auth/me", Role.VIEWER),
    ("POST", "/api/v1/auth/password", Role.VIEWER),
    ("GET", "/api/v1/auth/api-keys/mine", Role.VIEWER),
    ("DELETE", "/api/v1/auth/api-keys/k1", Role.VIEWER),            # their own: the route checks the owner
    ("POST", "/api/v1/auth/api-keys/k1/revoke", Role.VIEWER),
    ("GET", "/api/v1/auth/api-keys", Role.ADMIN),
    ("POST", "/api/v1/auth/api-keys", Role.ADMIN),
    ("POST", "/api/v1/auth/api-keys/for-user/u1", Role.ADMIN),
    ("GET", "/api/v1/ai/providers", Role.ADMIN),
    ("PUT", "/api/v1/ai/providers/active", Role.ADMIN),
    ("GET", "/api/v1/auth/users", Role.ADMIN),
    ("POST", "/api/v1/auth/users", Role.ADMIN),
    ("GET", "/api/v1/config", Role.ANALYST),
    ("GET", "/api/v1/rag/status", Role.ANALYST),
    ("PUT", "/api/v1/config", Role.ADMIN),
    ("PATCH", "/api/v1/config/scan-defaults", Role.ADMIN),
    ("POST", "/api/v1/config/import", Role.ADMIN),
    ("GET", "/api/v1/config/credentials", Role.ADMIN),
    ("PUT", "/api/v1/config/mail-server", Role.ADMIN),
    ("DELETE", "/api/v1/config/mail-server", Role.ADMIN),
    ("POST", "/api/v1/config/mail-server/test", Role.ADMIN),
    ("PUT", "/api/v1/rate-limits/tiers/free", Role.ADMIN),
    ("POST", "/api/v1/rbac/v2/roles", Role.ADMIN),
    ("GET", "/api/v1/rbac/me", Role.VIEWER),
    ("POST", "/api/v1/engines", Role.OPERATOR),
    ("GET", "/api/v1/engines", Role.VIEWER),
    ("POST", "/api/v1/notifications/destinations", Role.OPERATOR),
    ("GET", "/api/v1/notifications/destinations", Role.VIEWER),
    ("POST", "/api/v1/tenants", Role.ADMIN),
    ("GET", "/api/v1/auth/sso/providers/all", Role.ADMIN),
    ("POST", "/api/v1/workspaces", Role.ANALYST),
    ("GET", "/api/v1/workspaces", Role.VIEWER),
    ("DELETE", "/api/v1/workspaces/w1", Role.OPERATOR),
    ("POST", "/api/v1/tags/assign", Role.ANALYST),
    ("POST", "/api/v1/correlation-rules", Role.ADMIN),
    ("GET", "/api/v1/correlation-rules", Role.VIEWER),
    ("POST", "/api/v1/frontend/results/filter", Role.VIEWER),
    ("POST", "/api/v1/sarif/export", Role.VIEWER),
    ("POST", "/api/v1/not-a-real-area", Role.ADMIN),
]


@pytest.mark.parametrize("method,path,lowest", MATRIX)
def test_policy_matrix(method, path, lowest):
    perm, _ = permission_for(method, path)
    for role in Role:
        allowed = perm == AUTHENTICATED or role.level >= 0 and UserContext(role=role).has_permission(perm)
        assert allowed == (role.level >= lowest.level), f"{method} {path} needs {perm}: {role.value} -> {allowed}"


class _Svc:
    def __init__(self, role):
        self.role = role

    def token_to_user_context(self, token):
        if token != "good":
            raise ValueError("bad token")
        return UserContext(user_id="u", username="u", role=self.role)


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from spiderfoot.api import rate_limit_middleware as rl
    from spiderfoot.api.main import app
    from spiderfoot.security.rate_limiter import RateLimiterService
    if rl._limiter is None:                # another test's reset_rate_limit_state() cleared the one the app made
        monkeypatch.setattr(rl, "_limiter", RateLimiterService())
    return TestClient(app, raise_server_exceptions=False)


def _as(monkeypatch, role):
    monkeypatch.setattr("spiderfoot.auth.service.get_auth_service", lambda: _Svc(role))
    return {"Authorization": "Bearer good"}


def test_viewer_is_refused_with_the_permission_named(api, monkeypatch):
    r = api.delete("/api/v1/scans/abc", headers=_as(monkeypatch, Role.VIEWER))
    assert r.status_code == 403
    assert r.headers["X-Required-Permission"] == "scan:delete"
    assert "scan:delete" in r.json()["detail"] and r.json()["your_role"] == "viewer"


def test_viewer_cannot_change_settings_or_create_users(api, monkeypatch):
    h = _as(monkeypatch, Role.VIEWER)
    assert api.put("/api/v1/config", json={}, headers=h).status_code == 403
    assert api.post("/api/v1/auth/users", json={}, headers=h).status_code == 403
    assert api.post("/api/v1/tenants", json={}, headers=h).status_code == 403


def test_unknown_route_is_admin_only_even_for_operators(api, monkeypatch):
    assert api.get("/api/v1/not-a-real-area", headers=_as(monkeypatch, Role.OPERATOR)).status_code == 403
    assert api.get("/api/v1/not-a-real-area", headers=_as(monkeypatch, Role.ADMIN)).status_code == 404


def test_everyone_may_read_the_audit_log(api, monkeypatch):
    assert api.get("/api/v1/audit", headers=_as(monkeypatch, Role.VIEWER)).status_code != 403


def test_admin_is_not_affected(api, monkeypatch):
    h = _as(monkeypatch, Role.ADMIN)
    for m, p in [("get", "/api/v1/scans"), ("get", "/api/v1/config"), ("get", "/api/v1/auth/users")]:
        assert getattr(api, m)(p, headers=h).status_code != 403


def test_the_emergency_switch_turns_the_rule_off(api, monkeypatch):
    h = _as(monkeypatch, Role.VIEWER)
    monkeypatch.setenv("SF_RBAC_ENFORCE", "false")
    assert api.delete("/api/v1/scans/abc", headers=h).status_code != 403


def test_no_sign_in_is_still_401(api):
    assert api.get("/api/v1/scans").status_code == 401


def test_graphql_mutations_check_the_role(api, monkeypatch):
    q = {"query": 'mutation { deleteScan(scanId: "abc") { success } }'}
    for role in (Role.VIEWER, Role.ANALYST):
        h = {**_as(monkeypatch, role), "X-Requested-With": "test"}
        assert "Permission denied" in str(api.post("/api/v1/graphql", json=q, headers=h).json())
    h = {**_as(monkeypatch, Role.OPERATOR), "X-Requested-With": "test"}
    assert "Permission denied" not in str(api.post("/api/v1/graphql", json=q, headers=h).json())


def test_api_docs_show_the_permission_each_route_needs(api):
    schema = api.get("/api/openapi.json").json()
    op = schema["paths"]["/api/v1/scans/{scan_id}"]["delete"]
    assert op["x-required-permission"] == "scan:delete"
    assert "role `operator` and above" in op["description"]


def test_a_viewer_can_still_load_the_pages_it_reads():
    for path in ("/api/v1/data/modules", "/api/v1/data/modules/stats", "/api/v1/data/modules/status", "/api/v1/config/scan-defaults"):
        assert permission_for("GET", path)[0] == "scan:read", path
    assert permission_for("POST", "/api/v1/data/modules/x/enable")[0] == "config:write"
