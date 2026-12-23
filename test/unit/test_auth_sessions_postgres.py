"""Sessions, lockout and the database connection of the auth service, on PostgreSQL (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``)."""
from __future__ import annotations

import os
import time
import uuid

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from fastapi import FastAPI
from fastapi.testclient import TestClient

from spiderfoot.auth import service as auth_service
from spiderfoot.auth.middleware import install_auth_middleware
from spiderfoot.auth.models import SSOProvider
from spiderfoot.auth.routes import router

PASSWORD = "Str0ng-Test-Passw0rd!x"


@pytest.fixture()
def svc(monkeypatch):
    monkeypatch.setenv("SF_AUTH_REQUIRED", "true")
    monkeypatch.setenv("SF_RBAC_ENFORCE", "true")
    auth_service.reset_auth_service()
    service = auth_service.get_auth_service()
    service.initialize()
    yield service
    auth_service.reset_auth_service()


@pytest.fixture()
def client(svc):
    app = FastAPI()
    app.include_router(router, prefix="/api/v1")
    install_auth_middleware(app)
    return TestClient(app, raise_server_exceptions=False)


def account(svc, role="viewer"):
    name = f"{role}-{uuid.uuid4().hex[:8]}"
    return svc.create_user(name, f"{name}@example.invalid", PASSWORD, role=role)


def sign_in(client, user, password=PASSWORD):
    r = client.post("/api/v1/auth/login", json={"username": user.username, "password": password})
    assert r.status_code == 200, r.text
    return r.json(), {"Authorization": f"Bearer {r.json()['access_token']}"}


def works(client, headers) -> bool:
    return client.get("/api/v1/auth/sessions", headers=headers).status_code == 200


def refresh(client, tokens):
    return client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})


def test_signing_out_ends_this_session_and_no_other(svc, client):
    user = account(svc)
    (first, h1), (_, h2) = sign_in(client, user), sign_in(client, user)
    assert works(client, h1) and works(client, h2)
    assert client.post("/api/v1/auth/logout", headers=h1).status_code == 200
    assert not works(client, h1) and refresh(client, first).status_code == 401
    assert works(client, h2)
    assert client.post("/api/v1/auth/logout?everywhere=true", headers=h2).status_code == 200
    assert not works(client, h2)


def test_a_refreshed_token_belongs_to_the_same_session(svc, client):
    user = account(svc)
    tokens, headers = sign_in(client, user)
    new = {"Authorization": f"Bearer {refresh(client, tokens).json()['access_token']}"}
    assert works(client, new)
    client.post("/api/v1/auth/logout", headers=new)
    assert not works(client, headers) and not works(client, new)


def test_a_refresh_token_is_not_an_access_token(svc, client):
    tokens, _ = sign_in(client, account(svc))
    assert not works(client, {"Authorization": f"Bearer {tokens['refresh_token']}"})


@pytest.mark.parametrize("change", ["disable", "delete", "password"])
def test_a_change_to_the_account_ends_its_sessions(svc, client, change):
    user = account(svc)
    tokens, headers = sign_in(client, user)
    if change == "disable":
        svc.update_user(user.id, {"status": "disabled"})
    elif change == "delete":
        svc.delete_user(user.id)
    else:
        svc.change_password(user.id, PASSWORD + "2")
    assert not works(client, headers) and refresh(client, tokens).status_code == 401


def test_changing_your_own_password_keeps_the_session_you_did_it_in(svc, client):
    user = account(svc)
    (_, h1), (_, h2) = sign_in(client, user), sign_in(client, user)
    r = client.post("/api/v1/auth/password", headers=h1,
                    json={"current_password": PASSWORD, "new_password": PASSWORD + "2"})
    assert r.status_code == 200
    assert works(client, h1) and not works(client, h2)


def test_a_new_role_applies_at_once(svc, client):
    user = account(svc, "admin")
    tokens, _ = sign_in(client, user)
    svc.update_user(user.id, {"role": "viewer"})
    assert svc.token_to_user_context(tokens["access_token"]).role.value == "viewer"


def test_a_session_can_only_be_ended_by_its_user_or_an_administrator(svc, client):
    owner, other, admin = account(svc), account(svc), account(svc, "admin")
    (_, h_owner), (_, h_other), (_, h_admin) = (sign_in(client, u) for u in (owner, other, admin))
    session = client.get("/api/v1/auth/sessions", headers=h_owner).json()["items"][0]["id"]
    assert client.delete(f"/api/v1/auth/sessions/{session}", headers=h_other).status_code == 404
    assert works(client, h_owner)
    assert client.delete(f"/api/v1/auth/sessions/{session}", headers=h_admin).status_code == 200
    assert not works(client, h_owner)


def test_a_lock_runs_out(svc, client):
    user = account(svc)
    _, headers = sign_in(client, user)
    for _ in range(svc.config.max_failed_logins):
        with pytest.raises(ValueError):
            svc.authenticate_local(user.username, "wrong")
    with pytest.raises(ValueError, match="locked"):
        svc.authenticate_local(user.username, PASSWORD)
    assert works(client, headers), "someone else's wrong passwords do not sign the user out"

    conn = svc._get_conn()
    conn.cursor().execute("UPDATE tbl_users SET locked_until = %s WHERE id = %s", (time.time() - 1, user.id))
    conn.commit()
    with pytest.raises(ValueError):
        svc.authenticate_local(user.username, "wrong")
    assert svc.get_user_by_id(user.id).failed_logins == 1, "a fresh set of attempts"
    assert svc.authenticate_local(user.username, PASSWORD).is_active()


def test_an_empty_field_is_refused_and_later_requests_work(svc, client):
    admin, user = account(svc, "admin"), account(svc)
    _, headers = sign_in(client, admin)
    for body in ({"email": None}, {"status": "nonsense"}, {"role": "nonsense"}):
        assert client.patch(f"/api/v1/auth/users/{user.id}", headers=headers, json=body).status_code == 400
        assert works(client, headers)


def test_a_failed_statement_does_not_block_the_next(svc):
    with pytest.raises(Exception, match="no_such_table"):
        svc._get_conn().cursor().execute("SELECT * FROM no_such_table")
    assert svc.count_users() >= 1


def test_a_lost_connection_is_opened_again(svc):
    import psycopg2
    lost = svc._get_conn()
    other = psycopg2.connect(os.environ["SF_POSTGRES_DSN"])
    other.cursor().execute("SELECT pg_terminate_backend(%s)", (lost.info.backend_pid,))
    other.commit()
    other.close()
    svc._db_checked -= 60
    assert svc.count_users() >= 1 and svc._get_conn() is not lost


def test_an_unreachable_database_is_not_a_sign_out(svc, client, monkeypatch):
    import psycopg2
    tokens, headers = sign_in(client, account(svc))

    def down():
        raise psycopg2.OperationalError("connection refused")
    monkeypatch.setattr(svc, "_get_conn", down)
    assert client.get("/api/v1/auth/sessions", headers=headers).status_code == 503
    assert refresh(client, tokens).status_code == 503


def provider():
    return SSOProvider(id=str(uuid.uuid4()), name="p", protocol="oauth2", enabled=True, auto_create_users=True)


def test_single_sign_on_respects_the_status_of_the_account(svc):
    p, user = provider(), account(svc)
    info = {"sub": "s1", "email": user.email}
    assert svc.process_oauth2_userinfo(p, info).id == user.id
    svc.update_user(user.id, {"status": "disabled"})
    with pytest.raises(ValueError, match="not active"):
        svc.process_oauth2_userinfo(p, info)
    assert svc.get_user_by_id(user.id).status == "disabled"


def test_single_sign_on_needs_an_identity(svc):
    user = account(svc)
    with pytest.raises(ValueError, match="neither"):
        svc.process_oauth2_userinfo(provider(), {"name": "x"})
    made = svc.process_oauth2_userinfo(provider(), {"sub": "s2", "email": user.email, "email_verified": False})
    assert made.id != user.id


def test_saml_is_switched_off(svc, client):
    _, headers = sign_in(client, account(svc, "admin"))
    assert client.post("/api/v1/auth/sso/saml/acs/x", data={"SAMLResponse": "x"}).status_code == 501
    r = client.post("/api/v1/auth/sso/providers", headers=headers, json={"name": "x", "protocol": "saml"})
    assert r.status_code == 501


def test_ldap_sign_in_needs_no_session(client):
    r = client.post("/api/v1/auth/ldap/login", json={"provider_id": "none", "username": "a", "password": "b"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid credentials"
