"""The limits on an access token (endpoints, rate, modules) are enforced, and a token never acts above its owner."""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from spiderfoot.auth import token_restrictions as tr
from spiderfoot.auth.rbac import Role, UserContext


def test_parse_list_accepts_json_and_comma_separated_and_flags_garbage():
    assert tr.parse_list("") == [] and tr.parse_list(None) == []
    assert tr.parse_list('["/a/*", "/b"]') == ["/a/*", "/b"]
    assert tr.parse_list("/a/*, /b") == ["/a/*", "/b"]
    assert tr.parse_list("[not json") is None and tr.parse_list('{"a": 1}') is None


def test_endpoint_patterns():
    meta = {"allowed_endpoints": json.dumps(["/api/v1/scans/*", "/api/v1/data/modules"])}
    assert tr.check_endpoint(meta, "/api/v1/scans") and tr.check_endpoint(meta, "/api/v1/scans/abc/events")
    assert tr.check_endpoint(meta, "/api/v1/data/modules")
    assert not tr.check_endpoint(meta, "/api/v1/config") and not tr.check_endpoint(meta, "/api/v1/scansx")
    assert tr.check_endpoint({}, "/api/v1/anything")
    assert not tr.check_endpoint({"allowed_endpoints": "[oops"}, "/api/v1/scans")            # malformed fails closed


def test_old_style_patterns_mean_the_v1_paths():
    assert tr.check_endpoint({"allowed_endpoints": "/api/scans/*"}, "/api/v1/scans/abc")


def test_module_filter():
    meta = {"allowed_modules": "sfp_dns,sfp_whois"}
    assert tr.filter_modules(meta, ["sfp_dns", "sfp_x"], explicit=True) == (["sfp_dns", "sfp_x"], ["sfp_x"])
    assert tr.filter_modules(meta, ["sfp_dns", "sfp_x", "sfp__stor_db"], explicit=False) == (["sfp_dns", "sfp__stor_db"], [])
    assert tr.filter_modules(meta, ["sfp_x"], explicit=False)[1] == ["sfp_x"]                 # nothing allowed is left
    assert tr.filter_modules({}, ["sfp_x"], explicit=True) == (["sfp_x"], [])


def test_rate_window():
    w = tr._Window()
    assert [w.hit("k", 2, now=t) for t in (0, 1, 2)] == [0, 0, 59]
    assert w.hit("k", 2, now=61) == 0 and w.hit("other", 1, now=0) == 0


class _Svc:
    def __init__(self, ctx):
        self.ctx = ctx

    def token_to_user_context(self, token):
        raise ValueError("not a jwt")

    def api_key_to_user_context(self, raw):
        if raw != "sf_good":
            raise ValueError("bad")
        return self.ctx


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    from spiderfoot.api import rate_limit_middleware as rl
    from spiderfoot.api.main import app
    from spiderfoot.security.rate_limiter import RateLimiterService
    if rl._limiter is None:
        monkeypatch.setattr(rl, "_limiter", RateLimiterService())
    tr.token_window.clear()
    return TestClient(app, raise_server_exceptions=False)


def _tok(monkeypatch, role=Role.ADMIN, **meta):
    ctx = UserContext(user_id="u", username="u", role=role, api_key_id="k1", metadata=meta)
    monkeypatch.setattr("spiderfoot.auth.service.get_auth_service", lambda: _Svc(ctx))
    return {"Authorization": "Bearer sf_good", "X-Requested-With": "t"}


def test_token_outside_its_endpoint_list_gets_403(api, monkeypatch):
    h = _tok(monkeypatch, allowed_endpoints='["/api/v1/scans/*"]')
    assert api.get("/api/v1/config", headers=h).status_code == 403
    r = api.get("/api/v1/config", headers=h)
    assert r.headers["X-Token-Restriction"] == "allowed_endpoints"
    assert api.get("/api/v1/scans", headers=h).status_code != 403


def test_token_rate_limit_answers_429_with_retry_after(api, monkeypatch):
    h = _tok(monkeypatch, rate_limit=3)
    codes = [api.get("/api/v1/scans", headers=h).status_code for _ in range(5)]
    assert codes[:3] != [429] * 3 and codes[3:] == [429, 429]
    assert int(api.get("/api/v1/scans", headers=h).headers["Retry-After"]) >= 1


def test_restrictions_hold_even_with_the_role_switch_off(api, monkeypatch):
    monkeypatch.setenv("SF_RBAC_ENFORCE", "false")
    h = _tok(monkeypatch, allowed_endpoints='["/api/v1/scans/*"]')
    assert api.get("/api/v1/config", headers=h).status_code == 403


def test_module_limited_token_cannot_start_scans_from_stored_lists(api, monkeypatch):
    h = _tok(monkeypatch, allowed_modules='["sfp_dns"]')
    for p in ("/api/v1/scans/abc/rerun", "/api/v1/scans/abc/clone", "/api/v1/scans/rerun-multi", "/api/v1/workspaces/w/multi-scan"):
        assert api.post(p, json={}, headers=h).status_code == 403, p


def test_scan_create_module_limit():
    from types import SimpleNamespace as NS
    from fastapi import HTTPException
    from spiderfoot.api.routers.scan import _apply_token_module_limit
    tok = NS(state=NS(user=UserContext(user_id="u", role=Role.ADMIN, api_key_id="k", metadata={"allowed_modules": '["sfp_dns"]'})))
    with pytest.raises(HTTPException) as e:
        _apply_token_module_limit(tok, ["sfp_dns", "sfp_shodan"], explicit=True)
    assert e.value.status_code == 403 and "sfp_shodan" in e.value.detail
    assert _apply_token_module_limit(tok, ["sfp_dns", "sfp_shodan", "sfp__stor_db"], explicit=False) == ["sfp_dns", "sfp__stor_db"]
    session = NS(state=NS(user=UserContext(user_id="u", role=Role.ADMIN)))
    assert _apply_token_module_limit(session, ["sfp_shodan"], explicit=True) == ["sfp_shodan"]      # a signed-in session: no limit


def test_a_token_cannot_create_or_change_tokens(api, monkeypatch):
    h = _tok(monkeypatch, role=Role.ADMIN)
    for path in ("/api/v1/auth/api-keys", "/api/v1/auth/api-keys/for-user/u2"):
        assert api.post(path, json={"name": "x"}, headers=h).status_code == 403, path
    r = api.patch("/api/v1/auth/api-keys/k1", json={"rate_limit": 0}, headers=h)
    assert r.status_code == 403 and "cannot create or change access tokens" in r.text


def test_unrestricted_token_is_unchanged(api, monkeypatch):
    h = _tok(monkeypatch, role=Role.ADMIN, allowed_endpoints="", allowed_modules="", rate_limit=0)
    assert api.get("/api/v1/scans", headers=h).status_code != 403


def test_a_token_never_acts_above_its_owner():
    from spiderfoot.auth.service import AuthService
    from types import SimpleNamespace as NS
    svc = object.__new__(AuthService)
    svc.validate_api_key = lambda raw: NS(id="k", user_id="u", role="admin", allowed_modules="", allowed_endpoints="", rate_limit=0)
    svc.get_user_by_id = lambda uid: NS(id="u", username="u", email="", role="viewer", is_active=lambda: True)
    assert svc.api_key_to_user_context("sf_x").role == Role.VIEWER
