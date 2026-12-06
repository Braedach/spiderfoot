"""Two-factor authentication (TOTP): the algorithm, and the sign-in and setup flows of AuthService.

The flows run against SQLite through a small adapter (the service writes PostgreSQL-style ``%s`` placeholders).
"""
from __future__ import annotations

import base64
import sqlite3

import pytest

from spiderfoot.auth import totp
from spiderfoot.auth.models import AuthConfig
from spiderfoot.auth.service import AuthService

# RFC 6238 appendix B: the SHA-1 secret is the ASCII string "12345678901234567890".
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize("unix_time,code", [
    (59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
    (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130"),
])
def test_rfc6238_vectors(unix_time, code):
    assert totp.code_at(RFC_SECRET, unix_time // totp.STEP) == code


def test_verify_accepts_one_step_of_drift_and_refuses_replay():
    now = 1_700_000_000
    step = now // 30
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step), 0, now=now) == step
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step - 1), 0, now=now) == step - 1
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step + 1), 0, now=now) == step + 1
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step - 2), 0, now=now) is None
    # a code already used (its step recorded) is refused
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step), step, now=now) is None
    assert totp.verify(RFC_SECRET, "12345", 0, now=now) is None
    assert totp.verify(RFC_SECRET, "abcdef", 0, now=now) is None


def test_secret_is_encrypted_and_bound_to_the_jwt_secret(monkeypatch):
    monkeypatch.setenv("SF_JWT_SECRET_KEY", "a" * 48)
    monkeypatch.delenv("SF_JWT_SECRET", raising=False)
    stored = totp.encrypt_secret(RFC_SECRET)
    assert RFC_SECRET not in stored
    assert totp.decrypt_secret(stored) == RFC_SECRET
    monkeypatch.setenv("SF_JWT_SECRET_KEY", "b" * 48)
    assert totp.decrypt_secret(stored) is None


def test_otpauth_uri_and_recovery_codes():
    uri = totp.otpauth_uri("ABC", "pat")
    assert uri.startswith("otpauth://totp/SpiderFoot%3Apat?secret=ABC&issuer=SpiderFoot")
    codes = totp.new_recovery_codes()
    assert len(codes) == 10 and len(set(codes)) == 10
    assert all(len(c) == 11 and c[5] == "-" for c in codes)
    assert totp.hash_recovery_code(codes[0].upper()) == totp.hash_recovery_code(codes[0])


# ── The service, on SQLite ──────────────────────────────────

class _Cursor:
    def __init__(self, cur):
        self._cur = cur

    def execute(self, sql, params=()):
        return self._cur.execute(sql.replace("%s", "?"), params)

    def __getattr__(self, name):
        return getattr(self._cur, name)


class _Conn:
    def __init__(self):
        self._conn = sqlite3.connect(":memory:")

    def cursor(self):
        return _Cursor(self._conn.cursor())

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()


class _Clock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def time(self):
        return self.now


@pytest.fixture()
def svc(monkeypatch):
    monkeypatch.setenv("SF_JWT_SECRET_KEY", "test-secret-" + "x" * 40)
    clock = _Clock()
    import spiderfoot.auth.service as service_mod
    monkeypatch.setattr(service_mod.time, "time", clock.time)
    monkeypatch.setattr(totp.time, "time", clock.time)
    cfg = AuthConfig()
    cfg.jwt_secret = "test-secret-" + "x" * 40
    cfg.default_admin_password = "Admin-pass-123"
    s = AuthService(cfg)
    s._db_conn = _Conn()
    s.initialize()
    cur = s._db_conn.cursor()
    for col, decl in (("mfa_enabled", "BOOLEAN NOT NULL DEFAULT 0"), ("mfa_secret", "TEXT NOT NULL DEFAULT ''"),
                      ("mfa_last_step", "INTEGER NOT NULL DEFAULT 0"), ("mfa_recovery", "TEXT NOT NULL DEFAULT '[]'")):
        try:
            cur.execute(f"ALTER TABLE tbl_users ADD COLUMN {col} {decl}")
        except sqlite3.OperationalError:
            pass
    s._db_conn.commit()
    s.clock = clock
    return s


def _admin(svc):
    return svc.get_user_by_username("admin")


def _code(secret, svc, offset=0):
    return totp.code_at(secret, int(svc.clock.now // 30) + offset)


def _turn_on(svc):
    user = _admin(svc)
    setup = svc.mfa_begin_setup(user.id)
    codes = svc.mfa_enable(user.id, _code(setup["secret"], svc))
    svc.clock.now += 30
    return user, setup["secret"], codes


def test_login_without_two_factor_is_unchanged(svc):
    result = svc.login("admin", "Admin-pass-123")
    assert result["access_token"] and "mfa_required" not in result


def test_setup_stores_only_an_encrypted_secret_and_needs_a_code(svc):
    user = _admin(svc)
    setup = svc.mfa_begin_setup(user.id)
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    assert setup["qr_svg"].startswith("data:image/svg+xml")
    cur = svc._db_conn.cursor()
    cur.execute("SELECT mfa_secret, mfa_enabled FROM tbl_users WHERE id = ?", (user.id,))
    stored, enabled = cur.fetchone()
    assert setup["secret"] not in stored and not enabled
    with pytest.raises(ValueError):
        svc.mfa_enable(user.id, "000000" if _code(setup["secret"], svc) != "000000" else "111111")
    assert svc.mfa_status(user.id)["enabled"] is False
    codes = svc.mfa_enable(user.id, _code(setup["secret"], svc))
    assert len(codes) == 10
    assert svc.mfa_status(user.id) == {"enabled": True, "recovery_codes_left": 10}
    cur.execute("SELECT mfa_recovery FROM tbl_users WHERE id = ?", (user.id,))
    assert codes[0] not in cur.fetchone()[0]  # stored hashed


def test_login_needs_the_second_step(svc):
    user, secret, _ = _turn_on(svc)
    first = svc.login("admin", "Admin-pass-123")
    assert first["mfa_required"] is True and "access_token" not in first
    result = svc.complete_mfa_login(first["mfa_token"], _code(secret, svc))
    assert result["access_token"] and result["user"]["username"] == "admin"
    # the challenge is used up
    with pytest.raises(ValueError):
        svc.complete_mfa_login(first["mfa_token"], _code(secret, svc))


def test_a_code_cannot_be_replayed(svc):
    user, secret, _ = _turn_on(svc)
    code = _code(secret, svc)
    svc.complete_mfa_login(svc.login("admin", "Admin-pass-123")["mfa_token"], code)
    with pytest.raises(ValueError):
        svc.complete_mfa_login(svc.login("admin", "Admin-pass-123")["mfa_token"], code)


def test_recovery_code_works_once(svc):
    user, secret, codes = _turn_on(svc)
    svc.complete_mfa_login(svc.login("admin", "Admin-pass-123")["mfa_token"], codes[0].upper())
    assert svc.mfa_status(user.id)["recovery_codes_left"] == 9
    with pytest.raises(ValueError):
        svc.complete_mfa_login(svc.login("admin", "Admin-pass-123")["mfa_token"], codes[0])


def test_wrong_codes_end_the_challenge_and_lock_the_account(svc):
    user, secret, _ = _turn_on(svc)
    wrong = "000000" if _code(secret, svc) != "000000" else "111111"
    token = svc.login("admin", "Admin-pass-123")["mfa_token"]
    for _ in range(4):
        with pytest.raises(ValueError, match="not right"):
            svc.complete_mfa_login(token, wrong)
    with pytest.raises(ValueError, match="Too many"):
        svc.complete_mfa_login(token, wrong)
    assert _admin(svc).is_locked()
    with pytest.raises(ValueError):
        svc.login("admin", "Admin-pass-123")


def test_expired_challenge_is_refused(svc):
    user, secret, _ = _turn_on(svc)
    token = svc.login("admin", "Admin-pass-123")["mfa_token"]
    svc.clock.now += svc.MFA_CHALLENGE_SECONDS + 1
    with pytest.raises(ValueError, match="expired"):
        svc.complete_mfa_login(token, _code(secret, svc))


def test_disable_needs_password_and_code(svc):
    user, secret, _ = _turn_on(svc)
    with pytest.raises(PermissionError):
        svc.mfa_disable(user.id, "wrong-password", _code(secret, svc))
    with pytest.raises(PermissionError):
        svc.mfa_disable(user.id, "Admin-pass-123", "000000" if _code(secret, svc) != "000000" else "111111")
    svc.mfa_disable(user.id, "Admin-pass-123", _code(secret, svc))
    assert svc.mfa_status(user.id)["enabled"] is False
    assert "access_token" in svc.login("admin", "Admin-pass-123")


def test_new_recovery_codes_replace_the_old(svc):
    user, secret, old = _turn_on(svc)
    new = svc.mfa_new_recovery_codes(user.id, "Admin-pass-123", _code(secret, svc))
    assert set(new).isdisjoint(old)
    with pytest.raises(ValueError):
        svc.complete_mfa_login(svc.login("admin", "Admin-pass-123")["mfa_token"], old[1])


def test_admin_reset(svc):
    user, secret, _ = _turn_on(svc)
    svc.mfa_admin_reset(user.id)
    assert svc.mfa_status(user.id)["enabled"] is False
    assert "access_token" in svc.login("admin", "Admin-pass-123")


def test_login_mfa_route_is_public():
    from spiderfoot.auth.middleware import _is_public_path
    assert _is_public_path("/api/v1/auth/login/mfa")
    assert not _is_public_path("/api/v1/auth/mfa/setup")
