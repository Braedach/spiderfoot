"""Errors of the APILayer services (ipstack, ipapi.com, numverify), which come in the body of an HTTP 200 answer.

``{"success": false, "error": {"code": 104, "type": "usage_limit_reached", "info": "..."}}``. The codes tell a refused key
from a used-up allowance (https://docs.apilayer.com/ipstack/docs/getting-started), so a module need not guess.
"""
from __future__ import annotations

from typing import Any

REFUSED = {"101", "102", "invalid_access_key", "missing_access_key", "inactive_user"}
USED_UP = {"104", "usage_limit_reached", "monthly_limit_reached"}
AGAIN_AFTER = 60.0          # seconds until a request that hit a passing limit is made again
PASSING = {"429", "rate_limit_reached", "too_many_requests"}


def handle_error(module: Any, data: Any, url: str, asked: str) -> bool:
    """True when ``data`` is an error answer, after dealing with it.

    A refused key stops the module, a used-up monthly allowance does so as a quota, a passing limit has the event handled
    again later in the scan, and any other error is about this one request.
    """
    if not isinstance(data, dict) or not (data.get("error") or data.get("success") is False):
        return False
    error = data.get("error")
    error = error if isinstance(error, dict) else {"info": error}
    said = {str(error.get("code") or ""), str(error.get("type") or "")}
    text = str(error.get("info") or error.get("message") or error.get("type") or "no reason given")
    service = (module.meta.get("dataSource") or {}).get("name") or module.meta["name"]
    if said & USED_UP:
        module.quotaExceeded(url=url, detail="The monthly allowance of the key is used up.")
        module.errorState = True
    elif said & PASSING:
        module.info(f"{service} limits requests for the moment. {asked} is asked about again later in this scan.")
        module.handleLater("rate-limited", after=AGAIN_AFTER)
    elif said & REFUSED:
        module.error(f"{service} refused the API key: {text}")
        module.errorState = True
    else:
        module.error(f"{service} gave an error for {asked}: {text} (code {error.get('code') or 'none'})")
    return True
