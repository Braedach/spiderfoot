"""The SAML sign-in flow through the web routes, on PostgreSQL (``SF_TEST_POSTGRES=1 scripts/run-tests.sh``)."""
from __future__ import annotations

import os
import re
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest

if not os.environ.get("SF_POSTGRES_DSN"):
    pytest.skip("PostgreSQL not available (SF_POSTGRES_DSN not set)", allow_module_level=True)

from fastapi import FastAPI
from fastapi.testclient import TestClient

from spiderfoot.auth import routes, saml_routes
from spiderfoot.auth import service as auth_service
from spiderfoot.auth.middleware import install_auth_middleware
from test.unit import saml_provider as idp

PASSWORD = "Str0ng-Test-Passw0rd!x"
BASE = "https://sf.example.invalid"


class MemoryRedis:
    """The four commands the flow uses."""

    def __init__(self):
        self.data: dict[str, tuple[str, float]] = {}

    def get(self, key):
        value, until = self.data.get(key, (None, 0))
        return value if until > time.time() else None

    def setex(self, key, seconds, value):
        self.data[key] = (value, time.time() + seconds)

    def set(self, key, value, nx=False, ex=0):
        if nx and self.get(key) is not None:
            return None
        self.setex(key, ex, value)
        return True

    def pipeline(self, transaction=True):
        store = self

        class Pipe:
            def __enter__(self):
                self.results = []
                return self

            def __exit__(self, *_):
                return False

            def get(self, key):
                self.results.append(store.get(key))
                return self

            def delete(self, key):
                self.results.append(int(store.data.pop(key, None) is not None))
                return self

            def execute(self):
                return self.results
        return Pipe()


@pytest.fixture()
def store(monkeypatch):
    memory = MemoryRedis()
    monkeypatch.setattr(routes, "_get_redis", lambda: memory)
    return memory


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
def app(svc, store):
    app = FastAPI()
    app.include_router(routes.router, prefix="/api/v1")
    install_auth_middleware(app)
    return app


@pytest.fixture()
def browser(app):
    return new_browser(app)


def new_browser(app):
    return TestClient(app, base_url=BASE, raise_server_exceptions=False, follow_redirects=False)


@pytest.fixture()
def admin(svc, browser):
    name = f"admin-{uuid.uuid4().hex[:8]}"
    svc.create_user(name, f"{name}@example.invalid", PASSWORD, role="admin")
    r = browser.post("/api/v1/auth/login", json={"username": name, "password": PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def settings(**changes):
    return {"name": "Company", "protocol": "saml", "enabled": True, "public_url": BASE, "idp_entity_id": idp.ENTITY,
            "idp_sso_url": idp.SSO_URL, "idp_certificate": idp.key_and_cert()[1], **changes}


def add(browser, admin, svc, **changes):
    r = browser.post("/api/v1/auth/sso/providers", headers=admin, json=settings(**changes))
    assert r.status_code == 201, r.text
    return svc.get_sso_provider(r.json()["id"])


def start(browser, provider):
    """Press the button: the ID of the request and its relay state."""
    import base64
    import zlib
    r = browser.get(f"/api/v1/auth/sso/saml/login/{provider.id}")
    assert r.status_code == 302 and r.headers["location"].startswith(idp.SSO_URL), r.text
    query = parse_qs(urlsplit(r.headers["location"]).query)
    xml = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
    return re.search(r'\bID="([^"]+)"', xml).group(1), query["RelayState"][0]


def post(browser, provider, encoded, relay):
    return browser.post(f"/api/v1/auth/sso/saml/acs/{provider.id}", data={"SAMLResponse": encoded, "RelayState": relay})


def sign_in(browser, provider, **kwargs):
    """The whole way round: the last answer."""
    request_id, relay = start(browser, provider)
    r = post(browser, provider, idp.answer(provider, request_id, **kwargs), relay)
    return browser.get(r.headers["location"]) if "/finish" in r.headers["location"] else r


def me(browser, r):
    assert "access_token=" in r.headers["location"], r.headers["location"]
    token = parse_qs(urlsplit(r.headers["location"]).fragment)["access_token"][0]
    return browser.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).json()["user"]


def error(r):
    assert r.status_code == 303 and "access_token" not in r.headers["location"]
    return parse_qs(urlsplit(r.headers["location"]).query).get("error", [None])[0]


def person():
    return f"person-{uuid.uuid4().hex[:10]}"


# ---------- Signing in ----------

def test_a_new_person_becomes_a_viewer_and_stays_the_same_account(browser, admin, svc):
    provider, who = add(browser, admin, svc), person()
    first = me(browser, sign_in(browser, provider, subject=who, attributes={"email": [f"{who}@example.invalid"]}))
    assert (first["role"], first["auth_method"], first["email"]) == ("viewer", "saml", f"{who}@example.invalid")
    again = me(browser, sign_in(browser, provider, subject=who, attributes={"email": ["changed@example.invalid"]}))
    assert again["id"] == first["id"]


def test_the_same_user_id_at_another_provider_is_another_person(browser, admin, svc):
    who = person()
    a, b = (me(browser, sign_in(browser, add(browser, admin, svc), subject=who)) for _ in range(2))
    assert a["id"] != b["id"]


def test_an_existing_account_cannot_be_taken_over_by_its_email_address_or_name(browser, admin, svc):
    who = person()
    local = svc.create_user(who, f"{who}@example.invalid", PASSWORD, role="admin")
    made = me(browser, sign_in(browser, add(browser, admin, svc), subject=who, attributes={"email": [f"{who}@example.invalid"]}))
    assert made["id"] != local.id and made["role"] == "viewer" and made["username"] != who
    assert svc.get_user_by_id(local.id).sso_provider_id == ""


def test_the_provider_gives_and_takes_the_administrator_role(browser, admin, svc):
    provider, who = add(browser, admin, svc, admin_group="sf-admins"), person()
    assert me(browser, sign_in(browser, provider, subject=who, attributes={"groups": ["sf-admins"]}))["role"] == "admin"
    assert me(browser, sign_in(browser, provider, subject=who, attributes={"groups": ["staff"]}))["role"] == "viewer"
    assert me(browser, sign_in(browser, provider, subject=who))["role"] == "viewer"


def test_without_groups_a_role_set_here_stays(browser, admin, svc):
    provider, who = add(browser, admin, svc), person()
    user = me(browser, sign_in(browser, provider, subject=who))
    svc.update_user(user["id"], {"role": "analyst"})
    assert me(browser, sign_in(browser, provider, subject=who, attributes={"role": ["admin"], "groups": ["admin"]}))["role"] == "analyst"


def test_who_may_not_sign_in(browser, admin, svc):
    provider, who = add(browser, admin, svc, allowed_domains="example.invalid, @other.invalid"), person()
    assert error(sign_in(browser, provider, subject=who, attributes={"email": ["a@evil.invalid"]})) == "saml_account"
    assert error(sign_in(browser, provider, subject=who)) == "saml_account"
    assert me(browser, sign_in(browser, provider, subject=who, attributes={"email": ["a@OTHER.invalid"]}))
    user = svc.get_user_by_sso(provider.id, who)
    svc.update_user(user.id, {"status": "disabled"})
    assert error(sign_in(browser, provider, subject=who, attributes={"email": ["a@other.invalid"]})) == "saml_account"
    assert svc.get_user_by_id(user.id).status == "disabled"

    closed = add(browser, admin, svc, auto_create_users=False)
    assert error(sign_in(browser, closed, subject=person())) == "saml_account"


def test_a_first_openid_sign_in_joins_only_an_account_made_here(browser, admin, svc):
    def openid():
        return svc.create_sso_provider({"name": "OpenID", "protocol": "oauth2", "admin_group": "admins"})

    def openid_sign_in(provider, email):
        return svc.process_oauth2_userinfo(provider, {"sub": person(), "email": email, "groups": ["admins"]})

    first, second, name = openid(), openid(), person()
    email = f"{name}@example.invalid"
    assert me(browser, sign_in(browser, add(browser, admin, svc), subject=person(), attributes={"email": [email]}))
    by_saml = svc.get_user_by_email(email)

    apart = openid_sign_in(first, email)
    assert apart.id != by_saml.id and apart.role == "admin"
    assert svc.get_user_by_id(by_saml.id).role == "viewer"
    assert openid_sign_in(second, email).id not in (by_saml.id, apart.id), "made by another provider"

    local = svc.create_user(f"local-{name}", email, PASSWORD)
    third = openid()
    assert openid_sign_in(third, email).id == local.id, "found although others have the same address"
    assert openid_sign_in(openid(), email).id != local.id, "bound to another provider"
    svc.delete_sso_provider(third.id)
    assert openid_sign_in(openid(), email).id == local.id, "its provider is gone"


@pytest.mark.parametrize("text", ["x&#10;2026-01-01 ERROR forged", "x&#13;forged", "x&#x2028;forged", "x&#x85;forged"])
@pytest.mark.parametrize("where", ["issuer", "algorithm"])
def test_an_answer_cannot_write_its_own_log_line(browser, admin, svc, caplog, capfd, where, text):
    import base64
    provider = add(browser, admin, svc)
    request_id, relay = start(browser, provider)
    xml = base64.b64decode(idp.answer(provider, request_id)).decode()
    old = idp.ENTITY if where == "issuer" else idp.RSA_SHA256
    assert old in xml
    caplog.clear()
    assert error(post(browser, provider, base64.b64encode(xml.replace(old, text).encode()).decode(), relay)) == "saml_refused"
    messages = [r.getMessage() for r in caplog.records if r.name == "spiderfoot.auth.saml"]
    assert len(messages) == 1 and messages[0].isprintable(), messages
    assert not [r for r in caplog.records if "forged" in r.getMessage() and not r.getMessage().isprintable()], "any logger"
    assert not re.search(r"^(forged|2026-01-01 ERROR)", capfd.readouterr().err, re.M), "the XML libraries can print by themselves"


def test_a_person_from_the_provider_gets_no_password(browser, admin, svc):
    provider, who = add(browser, admin, svc), person()
    r = sign_in(browser, provider, subject=who)
    account = svc.get_user_by_sso(provider.id, who).id
    set_by_admin = browser.post(f"/api/v1/auth/users/{account}/password", headers=admin, json={"new_password": PASSWORD})
    assert set_by_admin.status_code == 400 and "single sign-on" in set_by_admin.json()["detail"]
    headers = {"Authorization": "Bearer " + parse_qs(urlsplit(r.headers["location"]).fragment)["access_token"][0]}
    assert browser.post("/api/v1/auth/password", headers=headers, json={"new_password": PASSWORD}).status_code == 400


# ---------- Misuse of the flow ----------

def test_an_answer_works_once(browser, admin, svc, store):
    provider = add(browser, admin, svc)
    request_id, relay = start(browser, provider)
    good = idp.answer(provider, request_id, assertion_id="_once" + uuid.uuid4().hex)
    done = post(browser, provider, good, relay).headers["location"]
    assert error(post(browser, provider, good, relay)) == "saml_expired"
    assert me(browser, browser.get(done))
    assert error(browser.get(done)) == "saml_expired"

    # Even if the record of the sign-in could be put back
    store.setex(saml_routes._LOGIN + relay, 60, '{"provider": "%s", "request": "%s", "browser": "x"}' % (provider.id, request_id))
    assert error(post(browser, provider, good, relay)) == "saml_refused"


def test_an_answer_to_another_sign_in_is_refused(browser, admin, svc):
    provider = add(browser, admin, svc)
    (first, _), (_, relay) = start(browser, provider), start(browser, provider)
    assert error(post(browser, provider, idp.answer(provider, first), relay)) == "saml_refused"


@pytest.mark.parametrize("relay", ["", "x", "A" * 43, "*"])
def test_an_answer_nobody_asked_for_is_refused(browser, admin, svc, relay):
    provider = add(browser, admin, svc)
    assert error(post(browser, provider, idp.answer(provider, "any"), relay)) == "saml_expired"


def test_a_forged_answer_is_refused(browser, admin, svc):
    who = person()
    assert error(sign_in(browser, add(browser, admin, svc), subject=who, signer="attacker")) == "saml_refused"
    assert not any(who in u.sso_subject for u in svc.list_users(limit=1000))


def test_a_sign_in_belongs_to_the_browser_that_started_it(app, browser, admin, svc):
    """Nobody can be signed in to someone else's account by a link."""
    provider, who = add(browser, admin, svc), person()
    request_id, relay = start(browser, provider)
    link = post(browser, provider, idp.answer(provider, request_id, subject=who), relay).headers["location"]
    assert error(new_browser(app).get(link)) == "saml_browser"
    assert svc.get_user_by_sso(provider.id, who) is None
    assert error(browser.get(link)) == "saml_expired"


def test_two_tabs(browser, admin, svc):
    provider = add(browser, admin, svc)
    tabs = [start(browser, provider) for _ in range(2)]
    for request_id, relay in tabs:
        r = post(browser, provider, idp.answer(provider, request_id), relay)
        assert "/finish" in r.headers["location"]
    assert me(browser, browser.get(r.headers["location"]))


def test_the_request_headers_do_not_decide_who_an_answer_is_for(browser, admin, svc):
    provider = add(browser, admin, svc)
    request_id, relay = start(browser, provider)
    other = {"X-Forwarded-Host": "evil.invalid", "X-Forwarded-Proto": "https", "Host": "evil.invalid"}
    encoded = idp.answer(provider, request_id, audience="https://evil.invalid" + urlsplit(provider.sp_entity_id).path,
                         recipient="https://evil.invalid" + urlsplit(provider.sp_acs_url).path)
    r = browser.post(f"/api/v1/auth/sso/saml/acs/{provider.id}", headers=other, data={"SAMLResponse": encoded, "RelayState": relay})
    assert error(r) == "saml_refused"


def test_the_cookie(browser, admin, svc):
    provider = add(browser, admin, svc)
    cookie = browser.get(f"/api/v1/auth/sso/saml/login/{provider.id}").headers["set-cookie"]
    assert all(part in cookie for part in ("HttpOnly", "Secure", "SameSite=lax", "Path=/api/v1/auth/sso/saml"))


# ---------- Off until it is turned on, and ordinary sign-in beside it ----------

def test_a_new_provider_is_off_until_it_is_turned_on(browser, admin, svc):
    body = settings()
    del body["enabled"]
    made = browser.post("/api/v1/auth/sso/providers", headers=admin, json=body).json()
    url = f"/api/v1/auth/sso/saml/login/{made['id']}"

    def offered():
        return made["id"] in [p["id"] for p in browser.get("/api/v1/auth/status").json()["sso_providers"] if p["enabled"]]
    assert made["enabled"] is False and not offered() and browser.get(url).status_code == 404
    assert browser.get(f"/api/v1/auth/sso/saml/metadata/{made['id']}").status_code == 200
    assert browser.patch(f"/api/v1/auth/sso/providers/{made['id']}", headers=admin, json={"enabled": True}).json()["enabled"]
    assert offered() and browser.get(url).status_code == 302


def test_a_provider_from_an_older_version_stays_off(browser, admin, svc):
    provider = add(browser, admin, svc)
    conn = svc._get_conn()
    conn.cursor().execute("UPDATE tbl_sso_providers SET saml_checked = FALSE, enabled = TRUE, default_role = 'admin' WHERE id = %s", (provider.id,))
    conn.commit()
    url = f"/api/v1/auth/sso/providers/{provider.id}"
    assert svc.get_sso_provider(provider.id).enabled is False
    assert browser.get(f"/api/v1/auth/sso/saml/login/{provider.id}").status_code == 404
    assert browser.patch(url, headers=admin, json={"enabled": True}).status_code == 422, "its default role is administrator"
    assert browser.patch(url, headers=admin, json={"default_role": "viewer"}).json()["enabled"] is False
    assert browser.patch(url, headers=admin, json={"enabled": True}).json()["enabled"] is True

    # Its own addresses were entered by hand then
    conn.cursor().execute("UPDATE tbl_sso_providers SET saml_checked = FALSE, sp_entity_id = 'spiderfoot', "
                          "sp_acs_url = 'https://sf.example.invalid/saml/acs' WHERE id = %s", (provider.id,))
    conn.commit()
    r = browser.patch(url, headers=admin, json={"enabled": True})
    assert r.status_code == 422 and "address people open SpiderFoot at" in r.json()["detail"]
    r = browser.patch(url, headers=admin, json={"enabled": True, "public_url": BASE}).json()
    assert r["enabled"] and r["sp_acs_url"] == provider.sp_acs_url and r["sp_entity_id"] == provider.sp_entity_id


def test_settings_are_checked_when_they_are_saved(browser, admin, svc):
    url = "/api/v1/auth/sso/providers"
    for bad in ({"public_url": ""}, {"idp_certificate": "x"}, {"idp_entity_id": ""}, {"default_role": "admin"}):
        assert browser.post(url, headers=admin, json=settings(**bad)).status_code == 422, bad
    provider = add(browser, admin, svc)
    assert provider.sp_acs_url == f"{BASE}/api/v1/auth/sso/saml/acs/{provider.id}"
    for bad in ({"idp_certificate": "x"}, {"default_role": "admin"}, {"protocol": "oauth2"}, {"sp_acs_url": "https://evil.invalid"},
                {"idp_sso_url": None}):
        assert browser.patch(f"{url}/{provider.id}", headers=admin, json=bad).status_code == 422, bad
    moved = browser.patch(f"{url}/{provider.id}", headers=admin, json={"public_url": "https://new.example.invalid"}).json()
    assert moved["sp_acs_url"].startswith("https://new.example.invalid/") and moved["enabled"]
    assert browser.patch(f"{url}/none", headers=admin, json={"name": "x"}).status_code == 404


def test_only_administrators_see_or_change_the_settings(browser, admin, svc):
    provider = add(browser, admin, svc)
    public = browser.get("/api/v1/auth/sso/providers").json()["items"]
    assert next(p for p in public if p["id"] == provider.id) == \
        {"id": provider.id, "name": provider.name, "protocol": "saml", "enabled": True}, "only what the sign-in page needs"
    user = me(browser, sign_in(browser, provider, subject=person()))
    assert user["role"] == "viewer"
    r = sign_in(browser, provider, subject=person())
    viewer = {"Authorization": "Bearer " + parse_qs(urlsplit(r.headers["location"]).fragment)["access_token"][0]}
    assert browser.get("/api/v1/auth/sso/providers/all", headers=viewer).status_code == 403
    assert browser.post("/api/v1/auth/sso/providers", headers=viewer, json=settings()).status_code == 403
    assert browser.post("/api/v1/auth/sso/providers", json=settings()).status_code in (401, 403), "not signed in"
    assert browser.patch(f"/api/v1/auth/sso/providers/{provider.id}", headers=viewer, json={"enabled": False}).status_code == 403


def test_ordinary_sign_in_works_whatever_state_saml_is_in(browser, admin, svc, monkeypatch):
    provider = add(browser, admin, svc)
    monkeypatch.setattr(routes, "_get_redis", lambda: None)
    assert error(browser.get(f"/api/v1/auth/sso/saml/login/{provider.id}")) == "saml_unavailable"
    conn = svc._get_conn()
    conn.cursor().execute("UPDATE tbl_sso_providers SET idp_certificate = 'broken' WHERE id = %s", (provider.id,))
    conn.commit()
    name = person()
    svc.create_user(name, "", PASSWORD)
    assert browser.post("/api/v1/auth/login", json={"username": name, "password": PASSWORD}).status_code == 200
    assert browser.patch(f"/api/v1/auth/sso/providers/{provider.id}", headers=admin, json={"enabled": False}).json()["enabled"] is False
