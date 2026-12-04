"""TOTP (RFC 6238) second factor: HMAC-SHA1, 30-second steps, 6 digits.

Works with any authenticator app (Aegis, Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden ...).
The secret is stored encrypted (Fernet, with a key derived from the stack's JWT secret, as the AI provider keys are);
recovery codes are stored only as SHA-256 hashes and each works once. A code is never accepted twice: the last time
step used is stored, and a step at or before it is refused.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30
DIGITS = 6
ISSUER = "SpiderFoot"
RECOVERY_CODES = 10
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


def new_secret() -> str:
    """A new random 160-bit secret, base32 (what authenticator apps expect)."""
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 10 ** DIGITS:0{DIGITS}d}"


def verify(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """The time step the code belongs to, or None.

    One step either side is accepted (a phone clock up to 30 seconds off), and never a step at or before
    ``last_step``, so a code that was seen cannot be used again.
    """
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != DIGITS or not secret:
        return None
    current = int((time.time() if now is None else now) // STEP)
    for delta in (0, -1, 1):
        step = current + delta
        if step > int(last_step or 0) and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, account: str, issuer: str = ISSUER) -> str:
    """The address an authenticator app reads from the QR code."""
    label = quote(f"{issuer}:{account}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP}")


def qr_svg_data_uri(uri: str) -> str:
    """The QR code for ``uri`` as an SVG data URI, or "" when segno is not installed (the secret can be typed)."""
    try:
        import segno
    except ImportError:
        return ""
    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2, dark="#000000", light="#ffffff")


def new_recovery_codes(n: int = RECOVERY_CODES) -> list[str]:
    def part() -> str:
        return "".join(secrets.choice(_ALPHABET) for _ in range(5))
    return [f"{part()}-{part()}" for _ in range(n)]


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(str(code).strip().lower().replace(" ", "").encode()).hexdigest()


def looks_like_recovery_code(code: str) -> bool:
    return "-" in str(code) or any(ch.isalpha() for ch in str(code))


# ── Secret storage ─────────────────────────────────────────

def _fernet():
    secret = os.environ.get("SF_JWT_SECRET", "") or os.environ.get("SF_JWT_SECRET_KEY", "")
    if not secret:
        raise RuntimeError("SF_JWT_SECRET_KEY is not set: two-factor secrets cannot be stored")
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"spiderfoot-totp-secrets-v1").derive(secret.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def decrypt_secret(stored: str) -> str | None:
    """The secret, or None when it cannot be read (empty, damaged, or the JWT secret was changed)."""
    if not stored:
        return None
    try:
        return _fernet().decrypt(stored.encode()).decode()
    except Exception:
        return None
