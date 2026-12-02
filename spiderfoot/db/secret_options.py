"""Which stored option names hold a secret.

Every scan stores a copy of its configuration in ``tbl_scan_config`` (profile, thread count, module options). That copy
used to include every API key and password in the global configuration, in plain text, once per scan. Nothing reads them
back: a rerun uses the current keys (see ``_config_from_scan`` in the scan router). So they are not stored.

Matching is by word in the option name (``api_key``, ``dqs_key``, ``github_token``, ``postgresql_password``, ``pgpassword``,
``censys_api_key_secret``), so ``keyserver_fetch1``, ``passwordpages`` or ``keywords`` are kept.
"""
from __future__ import annotations

import re

_WORDS = frozenset({"key", "apikey", "credential", "credentials"})
# A word that ends in one of these also counts (``pgpassword``, ``socks5pwd``); ``passwordpages`` and ``keyserver`` do not.
_ENDINGS = ("password", "passwd", "pwd", "secret", "token", "apikey")

# Connection strings that can carry a password in the address
_URL_WITH_CREDENTIALS = frozenset({
    "_redis_url", "_cache_redis_url", "_eventbus_redis_url", "_eventbus_nats_url", "_database_url", "_pgdsn",
})


def is_secret_option(opt: str) -> bool:
    """True when the option name (``name`` or ``module:name``) holds a secret."""
    name = str(opt).split(":", 1)[-1].lower()
    if name in _URL_WITH_CREDENTIALS:
        return True
    return any(w in _WORDS or w.endswith(_ENDINGS) for w in re.split(r"[^a-z0-9]+", name) if w)


def without_secrets(opt_map: dict) -> dict:
    """The option map without its secrets."""
    return {k: v for k, v in opt_map.items() if not is_secret_option(k)}
