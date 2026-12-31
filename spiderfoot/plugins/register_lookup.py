"""One lookup in a public register: cached for a day, and never read as "not listed" when it failed."""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from spiderfoot.plugins.json_reply import json_object

CACHE_HOURS = 24
RETRY_AFTER = 1.0


def lookup(module: Any, register: str, label: str, url: str, usable: Callable[[dict], bool],
           useragent: str) -> dict | None:
    """The reply at ``url`` as an object, or None with the gap noted when it could not be had."""
    kept = module.sf.cacheGet(label, CACHE_HOURS)
    if kept:
        try:
            body = json_object(kept)
            if usable(body):
                return body
        except json.JSONDecodeError:
            pass

    for attempt in range(2):  # the SEC's search answers "Internal server error" now and then: ask a second time
        if attempt:
            time.sleep(RETRY_AFTER)
        res = module.fetch_url(url, timeout=module.opts.get("_fetchtimeout", 30), useragent=useragent,
                               headers={"User-Agent": useragent}) or {}  # the plain fetch path drops `useragent`
        code = str(res.get("code") or "")
        if code in ("403", "429"):
            module.errorState = True
            said = f"{register} refused the request (HTTP {code}), so names were not all checked there."
            if module.opts.get("contact_email") == "":
                said += " The SEC asks callers to say who they are: set a contact email in this module's settings."
            module.noteGap("refused", said, "rate-limited" if code == "429" else "refused")
            module.error(said)
            return None
        if code == "200":
            try:
                body = json_object(res.get("content"))
                if usable(body):
                    module.sf.cachePut(label, res["content"])
                    return body
            except json.JSONDecodeError:
                pass
    module.noteGap("failed", f"{register} did not give a usable answer for at least one name, which was not checked.",
                   "unreachable")
    return None
