"""API key tests for modules (the "Test key" button on the Modules page).

A module that needs an API key can define ``testApiKey(self) -> KeyCheck``. It makes one cheap request that shows
whether the service accepts the key (an account or status endpoint where the service has one) and must not start
or change anything. ``run_key_check`` loads the module with the saved settings (or values typed but not yet saved),
runs the test with a time limit, and never returns or logs the key itself.
"""
from __future__ import annotations

import concurrent.futures
import logging
from copy import deepcopy
from dataclasses import dataclass

log = logging.getLogger("spiderfoot.key_check")

TIMEOUT_SECONDS = 30

OK = "ok"                    # the service accepted the key
REFUSED = "refused"          # the service rejected the key
LIMITED = "limited"          # the key is accepted but its quota or rate limit is used up
UNREACHABLE = "unreachable"  # no answer from the service: the key was not tested
NO_KEY = "no_key"            # nothing entered
NO_TEST = "no_test"          # this module has no key test yet
ERROR = "error"              # the test itself failed


@dataclass
class KeyCheck:
    status: str
    message: str


def http_check(module, url: str, headers: dict | None = None, method: str = "GET", data=None,
               service: str = "The service", spends_quota: bool = False,
               refused_codes: tuple = ("401", "403"), limited_codes: tuple = ("429",)) -> KeyCheck:
    """One request; the answer's HTTP status decides. 200 accepted, 401/403 refused, 429 limited (a service that
    uses other codes passes its own)."""
    res = module.fetch_url(url, method=method, headers=headers, data=data, timeout=20, use_cache=False,
                           useragent=module.opts.get("_useragent", "SpiderFoot")) or {}
    code = str(res.get("code") or "")
    note = " This test used one request of the key's quota." if spends_quota else ""
    if code == "200":
        return KeyCheck(OK, f"{service} accepted the key.{note}")
    if code in refused_codes:
        return KeyCheck(REFUSED, f"{service} refused the key (HTTP {code}). Check that it was copied whole and is "
                                 "still active in your account.")
    if code in limited_codes:
        return KeyCheck(LIMITED, f"{service} accepted the key, but its request limit is used up for now (HTTP {code}).")
    if not code or code.startswith("5"):
        return KeyCheck(UNREACHABLE, f"{service} did not answer (HTTP {code or 'none'}): the key was not tested. "
                                     "Try again later.")
    return KeyCheck(ERROR, f"{service} gave an unexpected answer (HTTP {code}).")


def _scrub(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s and len(s) >= 4:
            text = text.replace(s, "***")
    return text


def run_key_check(module_name: str, global_config: dict, overrides: dict | None = None,
                  timeout: float = TIMEOUT_SECONDS) -> dict:
    """{"status": ..., "message": ...} for one module, with its saved options plus ``overrides``."""
    modules = global_config.get("__modules__") or {}
    if module_name not in modules or not module_name.startswith("sfp_"):
        raise KeyError(module_name)
    meta = modules[module_name] or {}
    opts = deepcopy(meta.get("opts") or {})
    for k, v in (overrides or {}).items():
        if k in opts:
            opts[k] = v
    key_opts = [k for k in opts if _is_key_option(k)]
    secrets = [str(opts[k]) for k in key_opts if opts.get(k)]
    if key_opts and not secrets:
        return {"status": NO_KEY, "message": "No API key is entered for this module."}

    try:
        imported = __import__("modules." + module_name, globals(), locals(), [module_name])
        cls = getattr(imported, module_name)
    except Exception as e:
        return {"status": ERROR, "message": f"The module could not be loaded ({type(e).__name__})."}
    if not callable(getattr(cls, "testApiKey", None)):
        return {"status": NO_TEST, "message": "This module has no key test yet. A scan will show whether the key works."}

    config = deepcopy({k: v for k, v in global_config.items() if k != "__modules__"})
    run_opts = dict(opts)
    run_opts.update(config)

    def _run() -> KeyCheck:
        from spiderfoot import SpiderFoot
        mod = cls()
        mod.__name__ = module_name
        mod.setup(SpiderFoot(config), run_opts)
        return mod.testApiKey()

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="key-check")
    try:
        result = pool.submit(_run).result(timeout=timeout)
        status, message = result.status, result.message
    except concurrent.futures.TimeoutError:
        status, message = UNREACHABLE, f"No answer within {int(timeout)} seconds: the key was not tested."
    except Exception as e:
        log.warning("key test for %s failed: %s", module_name, _scrub(f"{type(e).__name__}: {e}", secrets))
        status, message = ERROR, f"The test failed ({type(e).__name__})."
    finally:
        pool.shutdown(wait=False)
    return {"status": status, "message": _scrub(message, secrets)}



def _is_key_option(name: str) -> bool:
    """The same rule the scan profiles use to tell which options hold credentials."""
    from spiderfoot.scan.scan_profile import _CREDENTIAL_OPT, _NOT_CREDENTIALS
    return bool(_CREDENTIAL_OPT.search(str(name))) and name not in _NOT_CREDENTIALS
