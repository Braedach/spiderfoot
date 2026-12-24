"""Web search through the administrator's own SearXNG server, for modules.

The server address, the switch and the limits are the global settings under Settings > Web Search. One
:class:`WebSearch` belongs to one module in one scan: it counts that module's searches and paces them.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode, urlsplit


def configured_base(opts: dict) -> str | None:
    """The SearXNG address without a trailing slash, or None when the feature is off or the address unusable."""
    enabled = opts.get('_searxng_enabled', False)
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() in ("1", "true", "yes", "on")
    url = str(opts.get('_searxng_url') or "").strip()
    if not enabled or not url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def setting(opts: dict, key: str, default: float) -> float:
    """A numeric setting, or its default when it is missing or not a number."""
    try:
        return float(opts.get(key, default))
    except (TypeError, ValueError):
        return default


class WebSearch:
    """Searches a module makes during one scan: configured server, limit per scan, pause between searches, clear errors."""

    def __init__(self, module: Any) -> None:
        """Read the settings from the module's options; a module without a configured server stands down."""
        self.module = module
        self.base = configured_base(module.opts)
        self.sent = 0
        self._limit_noted = False
        # Every module and every running scan searches the same server: they take turns, and a refused search is tried again
        module.shared_gap = max(0.0, setting(module.opts, '_searxng_delay', 2.0))
        module.rate_limit_wait = True
        if self.base is None:
            module.info("Web Search (SearXNG) is not configured (Settings > Web Search: turn it on and enter the address of "
                        f"your SearXNG server), so {module.meta['name']} is skipped.")
            module.errorState = True

    @property
    def keep(self) -> int:
        """How many results of one search are used."""
        return max(1, int(setting(self.module.opts, '_searxng_results', 10)))

    def search(self, query: str) -> list[dict] | None:
        """The results of one search (each with at least a ``url``), or None when it was not made or failed."""
        module = self.module
        if module.errorState or module.checkForStop():
            return None
        limit = int(setting(module.opts, '_searxng_max_queries', 6))
        if self.sent >= limit:
            if not self._limit_noted:
                self._limit_noted = True
                module.info(f"Web Search: the limit of {limit} searches for this scan is reached "
                            "(Settings > Web Search); further terms are not searched.")
            return None
        self.sent += 1

        url = f"{self.base}/search?{urlencode({'q': query, 'format': 'json', 'safesearch': 0})}"
        res = module.fetch_url(url, timeout=max(1, int(setting(module.opts, '_searxng_timeout', 20))),
                               useragent=module.opts.get('_useragent', 'SpiderFoot'))
        code = str((res or {}).get('code') or "")
        host = urlsplit(self.base).netloc

        if not res or not code:
            module.error(f"No answer from the SearXNG server at {host}.")
            return None
        if code == "403":
            module.error(f"The SearXNG server at {host} refused the search. Its JSON format is probably disabled: add 'json' "
                         "under search.formats in its settings.yml.")
            module.errorState = True
            return None
        if code == "429":
            module.error(f"The SearXNG server at {host} is still rate-limiting requests after pauses, so Web Search stops for "
                         "this scan. The limit can come from SearXNG's own rate limiter or from a reverse proxy in front of "
                         "it, and another scan searching at the same time counts towards it.")
            module.errorState = True
            return None
        if code != "200":
            module.error(f"The SearXNG server at {host} answered HTTP {code}.")
            return None
        try:
            data = json.loads(res.get('content') or "")
        except ValueError:
            data = None
        if not isinstance(data, dict):
            module.error(f"The SearXNG server at {host} did not answer JSON (is the json format enabled?).")
            return None

        unresponsive = data.get('unresponsive_engines') or []
        if unresponsive:
            module.info("SearXNG could not reach some engines for this search: "
                        + ", ".join(f"{e[0]} ({e[1]})" for e in unresponsive if isinstance(e, (list, tuple)) and len(e) > 1))
        return [r for r in (data.get('results') or [])[:self.keep] if isinstance(r, dict) and r.get('url')]
