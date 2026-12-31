"""API key tests for modules (the "Test key" button on the Modules page).

A module that needs an API key can define ``testApiKey(self) -> KeyCheck``. It makes one cheap request that shows
whether the service accepts the key (an account or status endpoint where the service has one) and must not start
or change anything. ``run_key_check`` loads the module with the saved settings (or values typed but not yet saved),
runs the test with a time limit, and never returns or logs the key itself.
"""
from __future__ import annotations

import concurrent.futures
import json
import logging
from copy import deepcopy
from dataclasses import dataclass

from spiderfoot.log_redaction import remember_values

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
               refused_codes: tuple = ("401", "403"), limited_codes: tuple = ("429",),
               ok_codes: tuple = ("200",), judge=None, refused_judge=None) -> KeyCheck:
    """One request; the answer's HTTP status decides. 200 accepted, 401/403 refused, 429 limited (a service that
    uses other codes passes its own).

    ``judge(body: dict | str) -> KeyCheck | None`` reads an accepted answer for services that report a bad key inside
    a 200 answer (an error field in the JSON); return None to accept it.
    ``refused_judge`` does the same for a ``refused_codes`` answer, for services that send a used-up quota with a
    refusal's status; return None to keep it refused.
    """
    res = module.fetch_url(url, method=method, headers=headers, data=data, timeout=20, use_cache=False,
                           useragent=module.opts.get("_useragent", "SpiderFoot")) or {}
    code = str(res.get("code") or "")
    note = " This test used one request of the key's quota." if spends_quota else ""

    def read():
        body = res.get("content") or ""
        try:
            return json.loads(body) if body else {}
        except (TypeError, ValueError):
            return body

    if code in ok_codes:
        if judge is not None:
            verdict = judge(read())
            if verdict is not None:
                return verdict
        return KeyCheck(OK, f"{service} accepted the key.{note}")
    if code in refused_codes:
        verdict = refused_judge(read()) if refused_judge is not None else None
        if verdict is not None:
            return verdict
        return KeyCheck(REFUSED, f"{service} refused the key (HTTP {code}). Check that it was copied whole and is "
                                 "still active in your account.")
    if code in limited_codes:
        return KeyCheck(LIMITED, f"{service} accepted the key, but its request limit is used up for now (HTTP {code}).")
    if not code or code.startswith("5"):
        return KeyCheck(UNREACHABLE, f"{service} did not answer (HTTP {code or 'none'}): the key was not tested. "
                                     "Try again later.")
    return KeyCheck(ERROR, f"{service} gave an unexpected answer (HTTP {code}).")


def refused(service: str, detail: str = "") -> KeyCheck:
    """The service answered but refused the key (for ``judge``)."""
    extra = f" ({detail})" if detail else ""
    return KeyCheck(REFUSED, f"{service} refused the key{extra}. Check that it was copied whole and is still active "
                             "in your account.")


def limited(service: str, detail: str = "") -> KeyCheck:
    """The key is accepted but its quota is used up (for ``judge``)."""
    extra = f" ({detail})" if detail else ""
    return KeyCheck(LIMITED, f"{service} accepted the key, but its request limit is used up for now{extra}.")


def opt(module, name: str) -> str:
    """One of the module's options as a stripped string ("" when unset)."""
    return str(module.opts.get(name) or "").strip()


def no_key(detail: str) -> KeyCheck:
    """Part of what the test needs is missing (a second field such as an account e-mail)."""
    return KeyCheck(NO_KEY, detail)


_ORDER = (REFUSED, LIMITED, ERROR, UNREACHABLE, NO_KEY, NO_TEST, OK)


def combine(checks: list) -> KeyCheck:
    """One result for a module with several keys: each key that is entered is tested; the worst result wins and
    every message is kept."""
    checks = [c for c in checks if c is not None]
    if not checks:
        return KeyCheck(NO_KEY, "No API key is entered for this module.")
    worst = min(checks, key=lambda c: _ORDER.index(c.status) if c.status in _ORDER else 0)
    return KeyCheck(worst.status, " ".join(c.message for c in checks))


def _text(value) -> str:
    if isinstance(value, dict):
        return str(value.get("info") or value.get("message") or value.get("type") or value.get("code") or value)
    return str(value)


def classify(service: str, text: str) -> KeyCheck:
    """Sort an error message from a service into refused / limited / error by its wording."""
    low = text.lower()
    if any(w in low for w in ("limit", "quota", "credit", "too many", "exceeded", "throttl", "balance")):
        return limited(service, text[:160])
    if any(w in low for w in ("key", "token", "auth", "unauthori", "forbidden", "credential", "invalid user",
                              "access denied", "not allowed", "permission")):
        return refused(service, text[:160])
    return KeyCheck(ERROR, f"{service} answered with an error: {text[:200]}")


def error_field_judge(service: str, field: str = "error", ok_values: tuple = ()):
    """A ``judge`` for services that put an error in a 200 answer: ``{field: ...}`` that is present and true."""
    def judge(body):
        if isinstance(body, dict):
            value = body.get(field)
            if value and value not in ok_values and str(value).lower() not in ("false", "0", "none"):
                return classify(service, _text(value) if not isinstance(value, bool) else
                                _text(body.get("message") or body.get("errmsg") or body))
        elif isinstance(body, str) and body.strip()[:200].lower().startswith(("error", "invalid", "!")):
            return classify(service, body.strip()[:200])
        return None
    return judge


def apilayer_judge(service: str):
    """APILayer services (ipstack, ipapi, numverify, aviationstack): ``{"success": false, "error": {...}}``."""
    def judge(body):
        if not isinstance(body, dict) or not body.get("error"):
            return None
        err = body["error"]
        kind = str(err.get("type") or err.get("code") or "") if isinstance(err, dict) else str(err)
        text = _text(err)
        if kind in ("invalid_access_key", "missing_access_key", "inactive_user", "101", "102"):
            return refused(service, text)
        if "limit" in kind or kind in ("104", "106"):
            return limited(service, text)
        return KeyCheck(ERROR, f"{service} answered with an error: {text[:200]}")
    return judge


def etherscan_judge(service: str):
    """Etherscan-family explorers: ``{"status": "0", "message": "NOTOK", "result": "Invalid API Key"}``."""
    def judge(body):
        if not isinstance(body, dict) or str(body.get("status")) != "0":
            return None
        text = str(body.get("result") or body.get("message") or "")
        if "no transactions" in text.lower() or "no transactions" in str(body.get("message", "")).lower():
            return None
        return classify(service, text)
    return judge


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
    from spiderfoot.scan.scan_profile import key_options
    key_opts = [k for k in key_options(module_name) if k in opts]
    secrets = [str(opts[k]) for k in key_opts if opts.get(k)]
    remember_values(*secrets)     # a key that was typed but not saved must not reach the log either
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
