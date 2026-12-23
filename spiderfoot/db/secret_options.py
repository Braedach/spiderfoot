"""Which stored option names hold a secret.

Every scan stores a copy of its configuration in ``tbl_scan_config`` (profile, thread count, module options). That copy
used to include every API key and password in the global configuration, in plain text, once per scan. Nothing reads them
back: a rerun uses the current keys (see ``_config_from_scan`` in the scan router). So they are not stored.

Matching is by word in the option name (``api_key``, ``dqs_key``, ``github_token``, ``postgresql_password``, ``pgpassword``,
``censys_api_key``), so ``keyserver_fetch1``, ``passwordpages`` or ``keywords`` are kept.
"""
from __future__ import annotations

import re

_WORDS = frozenset({"key", "apikey", "credential", "credentials"})
# A word that ends in one of these also counts (``pgpassword``, ``socks5pwd``); ``passwordpages`` and ``keyserver`` do not.
_ENDINGS = ("password", "passwd", "pwd", "secret", "token", "apikey", "dsn")

# Connection strings that can carry a password in the address
_URL_WITH_CREDENTIALS = frozenset({
    "__database", "_redis_url", "_cache_redis_url", "_eventbus_redis_url", "_eventbus_nats_url", "_database_url", "_pgdsn",
})


def is_secret_option(opt: str) -> bool:
    """True when the option name (``name`` or ``module:name``) holds a secret."""
    name = str(opt).split(":", 1)[-1].lower()
    if name in _URL_WITH_CREDENTIALS or name == "api_hash":     # Telegram's name for its key
        return True
    return any(w in _WORDS or w.endswith(_ENDINGS) for w in re.split(r"[^a-z0-9]+", name) if w)


def without_secrets(opt_map: dict) -> dict:
    """The option map without its secrets."""
    return {k: v for k, v in opt_map.items() if not is_secret_option(k)}


def hide_password(address: str) -> str:
    """A connection string without its password: ``postgresql://user:***@host/db`` or ``host=... password=***``."""
    text = re.sub(r"(://[^:/@\s]*):.*@", r"\1:***@", str(address or ""))
    return re.sub(r"(?i)(password\s*=\s*)('(?:[^'\\]|\\.)*'|\S+)", r"\1***", text)


# What the API shows in place of a saved secret. A write that sends it back means "unchanged".
SECRET_MASK = "********"


def mask_secrets(opt_map: dict) -> dict:
    """The option map with every non-empty secret replaced by ``SECRET_MASK`` (empty ones stay empty, so "no key" shows)."""
    return {k: (SECRET_MASK if is_secret_option(k) and v not in ("", None) else v) for k, v in opt_map.items()}


def drop_masked(opt_map: dict) -> dict:
    """The option map without the values that are ``SECRET_MASK``: a form or file sent back unchanged keeps the saved secret."""
    return {k: v for k, v in opt_map.items() if v != SECRET_MASK}


def mask_config(config: dict) -> dict:
    """A copy of a full configuration (global options and ``__modules__``) with every secret masked."""
    out = mask_secrets({k: v for k, v in config.items() if k != "__modules__"})
    modules = config.get("__modules__")
    if isinstance(modules, dict):
        out["__modules__"] = {name: mask_module(meta) for name, meta in modules.items()}
    return out


def mask_module(meta):
    """A copy of one module's metadata with the secrets in its ``opts`` masked."""
    if not isinstance(meta, dict) or not isinstance(meta.get("opts"), dict):
        return meta
    return {**meta, "opts": mask_secrets(meta["opts"])}


def restore_masked(new_config: dict, current: dict) -> dict:
    """A full configuration to replace ``current`` with, where every ``SECRET_MASK`` takes the saved value back.

    An exported configuration has its secrets masked; importing it must not overwrite the real keys with the mask.
    """
    out = {k: (current.get(k, "") if v == SECRET_MASK else v) for k, v in new_config.items() if k != "__modules__"}
    new_mods, cur_mods = new_config.get("__modules__"), current.get("__modules__") or {}
    if isinstance(new_mods, dict):
        mods = {}
        for name, meta in new_mods.items():
            if isinstance(meta, dict) and isinstance(meta.get("opts"), dict):
                saved = ((cur_mods.get(name) or {}).get("opts") or {})
                meta = {**meta, "opts": {k: (saved.get(k, "") if v == SECRET_MASK else v) for k, v in meta["opts"].items()}}
            mods[name] = meta
        out["__modules__"] = mods
    return out
