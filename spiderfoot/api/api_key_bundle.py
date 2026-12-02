"""Export and import of module API keys as one encrypted file.

The file holds only the credential options of the modules (``api_key``, ``dqs_key``, ``*_token``, ``*password`` ...), each
with its module name. It is always encrypted with a passphrase chosen at export: scrypt turns the passphrase into a
256-bit key and AES-256-GCM encrypts and authenticates the content, with a fresh random salt and nonce per export. A wrong
passphrase and a changed file both fail the same way. The values are never returned by the preview, never logged, and the
passphrase is never stored.
"""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from spiderfoot.db.secret_options import is_secret_option

FORMAT = "spiderfoot-api-keys"
VERSION = 1
MIN_PASSPHRASE = 12
MAX_BUNDLE_BYTES = 2_000_000
_N, _R, _P = 2 ** 15, 8, 1


class BundleError(ValueError):
    """The file cannot be used. The message is safe to show: it never contains a value or a passphrase."""

    @property
    def public_message(self) -> str:
        """The fixed text written by this module (never data from the file or the request)."""
        return str(self.args[0]) if self.args else "The file cannot be used."


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str, what: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception as e:
        raise BundleError(f"The file is damaged ({what}).") from e


def _key(passphrase: str, salt: bytes, n: int = _N, r: int = _R, p: int = _P) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def collect(modules: dict) -> list[dict]:
    """The credential options of every module that currently has a value: ``[{module, option, value}]``."""
    items = []
    for mod, info in sorted((modules or {}).items()):
        opts = (info or {}).get("opts") or {}
        for opt, val in sorted(opts.items()):
            if is_secret_option(opt) and isinstance(val, str) and val.strip():
                items.append({"module": mod, "option": opt, "value": val})
    return items


def encrypt(items: list[dict], passphrase: str) -> dict:
    if len(passphrase or "") < MIN_PASSPHRASE:
        raise BundleError(f"Use a passphrase of at least {MIN_PASSPHRASE} characters.")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"format": FORMAT, "version": VERSION, "kdf": "scrypt", "n": _N, "r": _R, "p": _P}
    aad = json.dumps(header, sort_keys=True).encode()
    plain = json.dumps({"exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        "items": items}).encode()
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, plain, aad)
    return {**header, "salt": _b64(salt), "nonce": _b64(nonce), "ciphertext": _b64(ct)}


def decrypt(bundle: dict, passphrase: str) -> list[dict]:
    """The items of a bundle, or BundleError."""
    if not isinstance(bundle, dict) or bundle.get("format") != FORMAT:
        raise BundleError("This is not a SpiderFoot API key file.")
    if bundle.get("version") != VERSION or bundle.get("kdf") != "scrypt":
        raise BundleError("This file was made by a newer version and cannot be read here.")
    try:
        n, r, p = int(bundle["n"]), int(bundle["r"]), int(bundle["p"])
    except (KeyError, TypeError, ValueError) as e:
        raise BundleError("The file is damaged (key settings).") from e
    if n > 2 ** 17 or r > 16 or p > 4 or n < 2 ** 12:      # a hostile file must not choose an unbounded amount of work
        raise BundleError("The file is damaged (key settings).")
    salt, nonce, ct = (_unb64(str(bundle.get(k, "")), k) for k in ("salt", "nonce", "ciphertext"))
    header = {k: bundle[k] for k in ("format", "version", "kdf", "n", "r", "p")}
    try:
        plain = AESGCM(_key(passphrase or "", salt, n, r, p)).decrypt(nonce, ct, json.dumps(header, sort_keys=True).encode())
    except InvalidTag as e:
        raise BundleError("Wrong passphrase, or the file was changed.") from e
    try:
        items = json.loads(plain)["items"]
    except Exception as e:
        raise BundleError("The file is damaged (content).") from e
    clean = []
    for it in items if isinstance(items, list) else []:
        if isinstance(it, dict) and all(isinstance(it.get(k), str) and it.get(k) for k in ("module", "option", "value")):
            clean.append({"module": it["module"], "option": it["option"], "value": it["value"]})
    return clean


def plan(items: list[dict], modules: dict, overwrite: bool) -> list[dict]:
    """What importing would do to each item, without values: add, same, overwrite, keep (existing key kept), unknown_module,
    unknown_option, not_a_key."""
    out = []
    for it in items:
        mod, opt = it["module"], it["option"]
        info = (modules or {}).get(mod)
        opts = (info or {}).get("opts") if isinstance(info, dict) else None
        if opts is None:
            action = "unknown_module"
        elif opt not in opts:
            action = "unknown_option"
        elif not is_secret_option(opt):
            action = "not_a_key"            # only credential options are ever written by an import
        else:
            cur = opts.get(opt)
            if not (isinstance(cur, str) and cur.strip()):
                action = "add"
            elif cur == it["value"]:
                action = "same"
            else:
                action = "overwrite" if overwrite else "keep"
        out.append({"module": mod, "option": opt, "action": action})
    return out
