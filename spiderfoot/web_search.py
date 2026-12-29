"""Web search through the administrator's own SearXNG server, for modules.

The server address, the switch and the limits are the global settings under Settings > Web Search. One
:class:`WebSearch` belongs to one module in one scan: it counts that module's searches and paces them.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import urlencode, urlsplit

from spiderfoot.plugins import shared_rate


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


class Answer:
    """What one search brought in one scan, from the engines that answered so far."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.asked_at: float | None = None          # monotonic time of the last answer, None before the first
        self.again = 0                              # times it was asked again
        self.results: dict[str, dict] = {}          # address -> result, the first one that came kept as it was
        self.refused: dict[str, str] = {}           # engine -> why it gave no answer, when asking again can help
        self.broken: dict[str, str] = {}            # the same for an engine that is broken on that server


_scans: "OrderedDict[str, dict[str, Answer]]" = OrderedDict()
_scans_lock = threading.Lock()
KEEP_SCANS = 4                                      # a worker process runs one scan at a time


def _answers_of(module: Any) -> dict[str, Answer] | None:
    """The searches of the module's scan, shared by its modules, so that none is sent twice. None outside a scan."""
    try:
        scan_id = str(module.getScanId())
    except Exception:                               # no scan: a test, or the settings page
        return None
    with _scans_lock:
        answers = _scans.setdefault(scan_id, {})
        _scans.move_to_end(scan_id)
        while len(_scans) > KEEP_SCANS:
            _scans.popitem(last=False)
        return answers


# What SearXNG says about an engine that is broken on that server; asking again does not help and no scan can change it
_BROKEN = re.compile(r"pars(ing|er) error|unexpected crash|ssl error|certificate", re.IGNORECASE)
_CAPTCHA = re.compile(r"captcha", re.IGNORECASE)
_SUSPENDED = re.compile(r"suspended", re.IGNORECASE)
_LIMITED = re.compile(r"too many requests|access denied|captcha", re.IGNORECASE)


class WebSearch:
    """Searches a module makes during one scan: configured server, limit per scan, pause between searches, clear errors.

    SearXNG answers with what its engines gave it, also when Google refused and DuckDuckGo asked for a CAPTCHA. Such a thin
    answer is used at once, and the engines that refused are asked again later in the scan (docs/design/second-chances.md).
    What is still missing then is named in ``module.not_checked``, for the scan page and the AI.
    """

    AGAIN_AFTER = (60.0, 150.0, 240.0)      # seconds before each new try. SearXNG leaves an engine that refused alone for minutes
    LEAST_BETWEEN = 30.0                    # another module may have asked the same search again just now

    def __init__(self, module: Any) -> None:
        """Read the settings from the module's options; a module without a configured server stands down."""
        self.module = module
        self.base = configured_base(module.opts)
        self.queries: list[str] = []        # the searches this module made or shared
        self.over: list[str] = []           # and those it did not make because of the limit
        self._own_answers: dict[str, Answer] = {}
        module.not_checked = ""
        module.not_checked_reason = "rate-limited"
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

    def _answers(self) -> dict[str, Answer]:
        shared = _answers_of(self.module)
        return self._own_answers if shared is None else shared

    def search(self, query: str) -> list[dict] | None:
        """The results of one search (each with at least a ``url``), or None when it was not made or failed.

        Called again for the same event, it asks only the engines that gave no answer the first time, and returns the
        earlier results with the new ones after them.
        """
        module = self.module
        if module.errorState or module.checkForStop():
            return None
        if query not in self.queries:
            limit = int(setting(module.opts, '_searxng_max_queries', 6))
            if len(self.queries) >= limit:
                self._note_limit(query, limit)
                return None
            self.queries.append(query)

        answers = self._answers()
        with _scans_lock:
            answer = answers.setdefault(query, Answer())
        with answer.lock:                   # another module with the same search waits for the answer instead of sending it too
            asked = answer.asked_at
            if asked is None:
                if not self._ask(query, answer):
                    return None
            elif answer.refused and module._late and time.monotonic() - asked >= self.LEAST_BETWEEN:
                answer.again += 1
                self._ask(query, answer)
            results, refused, again = list(answer.results.values()), dict(answer.refused), answer.again
        self._note_missing()
        if refused and not (again and all(_CAPTCHA.search(why) for why in refused.values())):     # that lasts an hour or more
            module.handleLater("rate-limited", after=self.AGAIN_AFTER[min(again, len(self.AGAIN_AFTER) - 1)])
        return results

    def _note_limit(self, query: str, limit: int) -> None:
        if query in self.over:
            return
        self.over.append(query)
        if len(self.over) == 1:
            self.module.info(f"Web Search: the limit of {limit} searches for this scan is reached "
                             "(Settings > Web Search); further terms are not searched.")
        self._note_missing()

    def _note_missing(self) -> None:
        """Keep the module's account of what was not covered up to date."""
        answers = self._answers()
        thin = [q for q in self.queries if q in answers and (answers[q].refused or answers[q].broken)]
        engines: dict[str, str] = {}
        for query in thin:
            for engine, why in {**answers[query].broken, **answers[query].refused}.items():
                engines[engine] = _SUSPENDED.sub("", why).strip(" :") or why
        parts = []
        if thin:
            parts.append(f"{len(thin)} of {len(self.queries)} web searches got no answer from "
                         + ", ".join(f"{engine} ({why})" for engine, why in sorted(engines.items()))
                         + ". Searches: " + "; ".join(thin) + ".")
        if self.over:
            parts.append(f"{len(self.over)} web search(es) were not made, because of the limit of {len(self.queries)} for each "
                         "module in Settings > Web Search: " + "; ".join(self.over) + ".")
        self.module.not_checked = " ".join(parts)
        limited = any(answers[q].refused for q in thin)
        self.module.not_checked_reason = "rate-limited" if limited else "unreachable" if thin else "own-limit"

    def _ask(self, query: str, answer: Answer) -> bool:
        """Send the search, or for one that was answered in part, ask only the engines that are missing. False: no answer."""
        module = self.module
        params = {'q': query, 'format': 'json', 'safesearch': 0}
        if answer.refused:
            params['engines'] = ",".join(sorted(answer.refused))
        res = module.fetch_url(f"{self.base}/search?{urlencode(params)}",
                               timeout=max(1, int(setting(module.opts, '_searxng_timeout', 20))),
                               useragent=module.opts.get('_useragent', 'SpiderFoot'))
        code = str((res or {}).get('code') or "")
        host = urlsplit(self.base).netloc

        if not res or not code:
            module.error(f"No answer from the SearXNG server at {host}.")
            return False
        if code == "403":
            module.error(f"The SearXNG server at {host} refused the search. Its JSON format is probably disabled: add 'json' "
                         "under search.formats in its settings.yml.")
            module.errorState = True
            return False
        if code == "429":
            module.error(f"The SearXNG server at {host} is still rate-limiting requests after pauses. The limit can come from "
                         "SearXNG's own rate limiter or from a reverse proxy in front of it, and another scan searching at the "
                         "same time counts towards it. A limit set on a reverse proxy must be above 300 requests a second.")
            module.errorState = True
            return False
        if code != "200":
            module.error(f"The SearXNG server at {host} answered HTTP {code}.")
            return False
        try:
            data = json.loads(res.get('content') or "")
        except ValueError:
            data = None
        if not isinstance(data, dict):
            module.error(f"The SearXNG server at {host} did not answer JSON (is the json format enabled?).")
            return False

        first = answer.asked_at is None
        answer.asked_at = time.monotonic()
        silent = {str(e[0]): str(e[1]) for e in data.get('unresponsive_engines') or [] if isinstance(e, (list, tuple)) and len(e) > 1}
        answer.refused = {engine: why for engine, why in silent.items() if not _BROKEN.search(why)}
        answer.broken.update((engine, why) for engine, why in silent.items() if engine not in answer.refused)
        new = 0
        for item in (data.get('results') or [])[:self.keep]:
            if isinstance(item, dict) and item.get('url') and str(item['url']) not in answer.results:
                answer.results[str(item['url'])] = item
                new += 1
        if silent:
            module.info(("SearXNG could not reach some engines for this search: " if first else
                         f"Asked again, still without an answer from some engines, for {query}: ")
                        + ", ".join(f"{engine} ({why})" for engine, why in silent.items())
                        + (f". {query} is asked again later in this scan." if first and answer.refused else ""))
        elif not first:
            module.info(f"The engines that refused {query} answer again: {new} new result(s).")
        if module.shared_gap and any(_LIMITED.search(why) and not _SUSPENDED.search(why) for why in silent.values()):
            # An engine refused just now: every running scan searches more slowly for ten minutes
            shared_rate.limited(str(urlsplit(self.base).hostname or "").lower(), 1.0, first_gap=module.shared_gap * 2)
        return True
