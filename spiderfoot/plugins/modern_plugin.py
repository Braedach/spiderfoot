#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# Name:         modern_plugin
# Purpose:      Modernized SpiderFootPlugin base class that integrates the
#               extracted service layer (HttpService, DnsService, CacheService,
#               DataService, EventBus, Metrics) via ServiceMixin.
#
#               Existing modules continue to work unchanged via self.sf.
#               New/migrated modules can use self.http, self.dns, self.cache, etc.
#
# Author:       Van1sh 
# Created:      2025-07-08
# Copyright:    (c) Van1sh  2025
# Licence:      MIT
# -------------------------------------------------------------------------------

"""
SpiderFoot Modern Plugin Base

.. deprecated:: 6.0.0
    This class is retained for **backward compatibility** and as the base for
    storage modules (``sfp__stor_*``). New modules should subclass
    :class:`~spiderfoot.plugins.async_plugin.SpiderFootAsyncPlugin` instead.

Extends SpiderFootPlugin with direct service access and metrics instrumentation.

Usage (new-style module)::

    from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin

    class sfp_example(SpiderFootModernPlugin):
        meta = { ... }

        def setup(self, sfc, userOpts=dict()):
            super().setup(sfc, userOpts)
            # self.http, self.dns, self.cache, self.event_bus now available

        def handleEvent(self, event):
            # Option A: modern service API
            result = self.fetch_url("https://api.example.com/lookup")

            # Option B: legacy (still works)
            result = self.sf.fetchUrl("https://api.example.com/lookup")

Backward Compatibility:
    - Inherits from SpiderFootPlugin, so all legacy methods work
    - self.sf is still injected by setup()
    - Services are lazily resolved from ServiceRegistry
    - If no registry is configured, gracefully falls back to self.sf
"""

from __future__ import annotations

import logging
import queue
import re
import time
import urllib.parse
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from requests.utils import requote_uri

from .plugin import SpiderFootPlugin
from ..config.constants import DEFAULT_TTL_ONE_HOUR
from . import quota_guard, refusal, second_chance, shared_rate
from ..module_type import ReachOut
from ..scan.scan_state_map import DB_STATUS_FINISHED
from ..sflib.network import redirects_checked
from .. import auth_headers


log = logging.getLogger("spiderfoot.modern_plugin")


class SpiderFootModernPlugin(second_chance.SecondChance, SpiderFootPlugin):
    """
    Enhanced SpiderFootPlugin with first-class service integration.

    Provides:
        - self.http → HttpService (extracted HTTP client)
        - self.dns  → DnsService (extracted DNS resolver)
        - self.cache → CacheService (extracted cache layer)
        - self.data  → DataService (extracted DB layer)
        - self.event_bus → EventBus (publish/subscribe)
        - self.emit_metric() → Prometheus metrics
    """

    # Override in subclass to disable auto-metrics
    _enable_metrics = True

    # Quota guard (docs/design/quota-guard.md). Once a provider says the key's quota is used up, the module logs one
    # error with the reset time, goes into error state and sends no more requests to that host for the scan.
    quota_guard: bool | None = None     # None: on when an API key option is set; True: always; False: off
    quota_codes: tuple = ("429",)       # HTTP codes that mean "quota used up" for this provider
    quota_reset: str | None = None      # "hourly-utc", "daily-utc" or "monthly-utc" when the provider resets on the clock
    # 429s in a row before the guard trips (2 for modules that retry once); other quota codes trip at once
    quota_429_strikes: int = 1
    quota_stop_module: bool = True      # False for modules that use several providers: only the host is cut off

    # Scans that run at the same time share a provider's rate limit (docs/design/simultaneous-scans.md). A 429 that does
    # not name a long wait is waited out and the request made again, before it counts as a used-up quota.
    RATE_LIMIT_WAITS: tuple = (20, 65)  # seconds before each new try when the provider names none; 65 outlasts a minute
    rate_limit_wait: bool | None = None  # None: on for a module with an API key or one that asks a single service
    # The same for the sites a module opens (the target's pages): the web server counts all requests from one address.
    SITE_WAITS: tuple = (5, 15)         # seconds before each new try when the site names none
    SITE_LONGEST_WAIT = 60              # a site that names a longer wait is not waited for at once
    SITE_PATIENCE = 300                 # most seconds a module waits for new tries in one scan
    _site_waited = 0.0
    SITE_GAPS = (0.25, 1.0)             # seconds between two requests after a refusal: the first, and the most
    read_refusals: bool = True          # look for "limit exceeded" and the like in answers with HTTP 200 (refusal.py)
    _refusal_text = ""
    shared_gap: float = 0.0             # least seconds between two requests to one host, over all running scans

    _finishing = False                  # inside finish(), at the end of the scan

    def __init__(self) -> None:
        """Initialize the SpiderFootModernPlugin."""
        super().__init__()
        self._registry = None
        self._http_service = None
        self._dns_service = None
        self._cache_service = None
        self._data_service = None
        self._event_bus = None
        self._metrics_imported = False
        self._busy = False
        self._log = None
        self._took: deque[float] = deque(maxlen=50)     # seconds the last events took
        self._limited = ("", 0.0)                       # a host that limits requests, and until when we wait for it
        self._start_second_chance()

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    @property
    def log(self) -> logging.Logger:
        """Module-specific logger."""
        if self._log is None:
            name = getattr(self, "__name__", None) or self.__class__.__name__
            self._log = logging.getLogger(f"spiderfoot.module.{name}")
        return self._log

    # ------------------------------------------------------------------
    # Setup (called by scan engine)
    # ------------------------------------------------------------------

    def setup(self, sfc: Any, userOpts: dict | None = None) -> None:
        """Initialize the module with SpiderFoot facade and user options.

        Extends the legacy setup to also resolve services from the registry
        if available.
        """
        if userOpts is None:
            userOpts = {}

        # Set self.sf and merge user opts (legacy parent setup is a no-op)
        self.sf = sfc
        self._quota_hosts = None            # a new scan starts with every host allowed again
        self._quota_said = {}               # host -> the words of its last answer about a used-up quota, and the request
        self._refusal_text = ""
        self._refused_words = {}            # host -> the words of its last refusal in an ordinary answer
        self._dns_missed = set()
        if self.__dict__.pop("_gaps", None):
            self.not_checked = ""
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

        # Try to attach to the service registry
        try:
            from spiderfoot.service_registry import get_registry
            self._registry = get_registry()
        except ImportError:
            self._registry = None

    # ------------------------------------------------------------------
    # Service accessors (lazy resolution)
    # ------------------------------------------------------------------

    @property
    def http(self) -> Any | None:
        """Access the HttpService."""
        if self._http_service is None:
            self._http_service = self._get_service("http")
        return self._http_service

    @property
    def dns(self) -> Any | None:
        """Access the DnsService."""
        if self._dns_service is None:
            self._dns_service = self._get_service("dns")
        return self._dns_service

    @property
    def cache(self) -> Any | None:
        """Access the CacheService."""
        if self._cache_service is None:
            self._cache_service = self._get_service("cache")
        return self._cache_service

    @cache.setter
    def cache(self, value: Any) -> None:
        """Set a custom cache implementation."""
        self._cache_service = value

    @property
    def data(self) -> Any | None:
        """Access the DataService."""
        if self._data_service is None:
            self._data_service = self._get_service("data")
        return self._data_service

    @property
    def event_bus(self) -> Any | None:
        """Access the EventBus."""
        if self._event_bus is None:
            self._event_bus = self._get_service("event_bus")
        return self._event_bus

    def _get_service(self, name: str):
        """Resolve a service from the registry, returning None if unavailable."""
        if self._registry is None:
            return None
        try:
            from spiderfoot.service_registry import (
                SERVICE_HTTP, SERVICE_DNS, SERVICE_CACHE,
                SERVICE_DATA, SERVICE_EVENT_BUS,
            )
            mapping = {
                "http": SERVICE_HTTP,
                "dns": SERVICE_DNS,
                "cache": SERVICE_CACHE,
                "data": SERVICE_DATA,
                "event_bus": SERVICE_EVENT_BUS,
            }
            svc_name = mapping.get(name)
            if svc_name and self._registry.has(svc_name):
                return self._registry.get(svc_name)
        except (KeyError, AttributeError):
            pass
        return None

    # ------------------------------------------------------------------
    # Modern convenience methods (delegate to services or fallback)
    # ------------------------------------------------------------------

    def _scope_egress_blocked(self, url: str) -> dict | None:
        """Scope guard on outbound web requests (docs/design/scope-guard.md).

        Returns a failed-fetch result when the request must not be made, else None. In log mode it only records.
        Never raises: a problem in the guard must not stop a scan.
        """
        try:
            policy = getattr(self.getTarget(), "scopePolicy", None)
            if policy is None or policy.mode == "off":
                return None
            meta = getattr(self, "meta", {}) or {}
            vendor = [meta.get("dataSource", {}).get("website", ""), meta.get("toolDetails", {}).get("website", "")]
            vendor += [str(v) for k, v in (getattr(self, "opts", {}) or {}).items() if "url" in k.lower() and isinstance(v, str)]
            from spiderfoot.scan.scope_policy import host_of
            vendor_hosts = [host_of(v) or "" for v in vendor]
            decision = policy.egress(self.__name__, url, vendor_hosts)
            # and as requests writes it: "in.example .other.test" is judged here as a name of its own, not as in.example
            sent = requote_uri(url.strip())
            if decision.allowed and sent != url:
                decision = policy.egress(self.__name__, sent, vendor_hosts)
            if decision.allowed:
                return None
            from spiderfoot.scan.scope_policy import active_modules
            blocks = policy.mode == "enforce" and self.__name__ in active_modules()   # others are only ever logged
            policy.record(self.__name__, url, decision, "egress blocked" if blocks else "egress would block")
            if blocks:
                return {"content": None, "code": None, "headers": None, "realurl": url, "status": "scope-guard"}
        except Exception:
            return None
        return None

    def scope_enforced(self) -> bool:
        """True when the scope guard holds this module back: an active module in a scan whose guard enforces."""
        try:
            policy = getattr(self.getTarget(), "scopePolicy", None)
            if policy is None or policy.mode != "enforce":
                return False
            from spiderfoot.scan.scope_policy import active_modules
            return self.__name__ in active_modules()
        except Exception:
            return False

    def fetch_bytes(self, url: str, **kwargs) -> tuple[bytes | None, str | None]:
        """``sf.fetchBytes`` with the scope guard on the address and on every redirect.

        Returns ``(content, refused)``: ``refused`` is an address that was not requested because it is out of scope.
        """
        if self._scope_egress_blocked(url):
            return None, url
        with redirects_checked(lambda to: self._scope_egress_blocked(to) is None) as redirects:
            content = self.sf.fetchBytes(url, **kwargs)
        return content, redirects.refused

    def followed_url(self, url: str, timeout: int = 30) -> tuple[str, str | None]:
        """The address to give an external tool that is told not to follow redirects, because it would follow them anywhere.

        Returns ``(address, refused)``. The address is where the redirects of ``url`` end while they stay in scope. It is
        ``url`` itself when a redirect leaves the scope (``refused`` is then where it pointed), when a redirect would drop
        the parameters a tool is to test, or when the scope guard does not hold this module back.

        The headers of an authenticated test are sent, so that the end is not the sign-in page. They go to the host of
        ``url`` only: redirects that lead elsewhere are looked up without them, and then ``url`` is what the tool gets.
        """
        if not self.scope_enforced():
            return url, None
        signed = dict(h.split(": ", 1) for h in auth_headers.from_opts(self.opts))
        here = url
        cookies: dict = {}      # what each host set on the way, given back to that host only (a cookie check loops without)
        for _ in range(10):
            headers = dict(signed) if signed and self._same_server(url, here) else {}
            host = urllib.parse.urlsplit(here).netloc.lower()
            if cookies.get(host):
                name = next((k for k in headers if k.lower() == "cookie"), "Cookie")
                own = [f"{k}={v}" for k, v in cookies[host].items()]
                headers[name] = "; ".join([headers[name], *own] if name in headers else own)
            res = self.fetch_url(here, timeout=timeout, visit=True, use_cache=False, sizeLimit=65536, verify=False,
                                 follow=False, headers=headers or None) or {}
            cookies.setdefault(host, {}).update(self._cookies_set(res))
            to = res.get("redirect_refused")
            if not to:
                break
            if self._scope_egress_blocked(to):
                return url, to
            here = to
        else:
            return url, None                        # a loop
        asked = self._parameters(url)
        if (asked and self._parameters(here) != asked) or (signed and not self._same_server(url, here)):
            return url, None
        return here, None

    @staticmethod
    def _cookies_set(res: dict) -> dict:
        """Name and value of each cookie an answer sets. Several ``Set-Cookie`` headers arrive joined by commas."""
        said = ", ".join(str(v) for k, v in (res.get("headers") or {}).items() if k.lower() == "set-cookie")
        return dict(re.findall(r"(?:^|,\s*)([^=;,\s]+)=([^;,]*)", said))

    @staticmethod
    def _parameters(url: str) -> list:
        """The query of an address, whatever way it is encoded."""
        return urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)

    @staticmethod
    def _same_server(url: str, other: str) -> bool:
        """The same host and port, or plain http moved to https on that host. Never https back to http."""
        a, b = urllib.parse.urlsplit(url), urllib.parse.urlsplit(other)
        usual = {"http": 80, "https": 443}
        if a.hostname != b.hostname or (a.scheme, b.scheme) == ("https", "http"):
            return False
        try:
            ports = a.port or usual.get(a.scheme), b.port or usual.get(b.scheme)
        except ValueError:                          # a port that is not a number
            return False
        return ports[0] == ports[1] or ((a.scheme, b.scheme) == ("http", "https") and ports == (80, 443))

    def fetch_url(self, url: str, method: str = "GET",
                  headers: dict | None = None,
                  data: Any | None = None,
                  timeout: int = 30,
                  use_cache: bool = True,
                  cache_ttl: int = DEFAULT_TTL_ONE_HOUR,
                  visit: bool = False,
                  follow: bool = True,
                  **kwargs) -> dict | None:
        """Fetch a URL using HttpService (or fallback to self.sf.fetchUrl).

        Accepts all legacy fetchUrl kwargs (useragent, postData, etc.)
        and passes them through automatically.

        ``visit`` says that the URL is a page of somebody else (a search result, a site of the target), not the source this
        module depends on: when it does not answer, the source is fine.

        Returns a dict with keys: content, code, headers, realurl, status
        """
        blocked = self._scope_egress_blocked(url)
        if blocked:
            return blocked
        host = self._quota_host(url)
        result = None if visit else self._held_back(url, host)
        if result:
            return result
        tries = 0
        while True:
            if self._quota_blocked(url):
                self._note_blocked()
                return quota_guard.blocked_result(url)
            if not self._wait_for_turn(url):
                return result or self._stopped_result(url)
            allow = (lambda to: self._scope_egress_blocked(to) is None) if follow else (lambda to: False)
            with redirects_checked(allow) as redirects:
                result = self._fetch_url_unrecorded(url, method, headers, data,
                                                    self._patience_for(host, timeout, tries, visit), time.monotonic(), **kwargs)
            if redirects.refused and result is not None:
                result = {**result, "realurl": redirects.refused, "redirect_refused": redirects.refused}
            result = self._as_rate_limit(result)
            self._record_egress(url, result)
            if not (self._failed_once(host, result, tries, visit) or self._ask_again(url, result, tries)):
                break
            tries += 1
        if visit:
            return result
        said = self._refusal_in(result)
        self._count_request(result, said[0] if said else None)
        self._note_blocked()                    # so that a used-up quota does stop the module
        self._quota_check(url, result)
        if said and not self._quota_blocked(url):
            self._note_refusal(url, host, *said, asked=f"{url} {data or kwargs.get('postData') or ''}")
        elif not self._quota_blocked(url):
            self.__dict__.setdefault("_quota_said", {}).pop(host, None)
            self._note_answer(host, result, self._last_request)
        return result

    def _as_rate_limit(self, result: dict | None) -> dict | None:
        """A provider's rate limit sent as HTTP 403 (GitHub does) is given the code of one, 429, so that it is waited out
        and never read as a refused key or as "nothing there". Never raises."""
        try:
            if str((result or {}).get("code") or "") != "403" or not self._shares_rate():
                return result
            headers = quota_guard.lower_headers(result)
            limited = str(headers.get("x-ratelimit-remaining", "")).strip() == "0" or "retry-after" in headers
            if not limited:
                said = refusal.read({**result, "code": "200"})
                limited = bool(said) and said[0] == "rate-limited"
            return {**result, "code": "429"} if limited else result
        except Exception as e:
            self.debug(f"reading a 403: {e}")
            return result

    def _refusal_in(self, result: dict | None) -> tuple[str, str] | None:
        """The reason and the words of a refusal that came as an ordinary answer (HTTP 200). Never raises."""
        try:
            return refusal.read(result) if self.read_refusals and self._shares_rate() else None
        except Exception as e:
            self.debug(f"reading a refusal: {e}")
            return None

    def _note_refusal(self, url: str, host: str, reason: str, text: str, asked: str = "") -> None:
        """A service refused with HTTP 200: the module will read "nothing found", so the scan has to say what it was.

        A passing limit is asked again later in the scan. A used-up quota stops the module when two different
        requests in a row get the same words: one odd page, however often it is asked for, does not.
        """
        self.__dict__.setdefault("_refused_words", {})
        before = self.__dict__.setdefault("_quota_said", {}).get(host)
        words = re.sub(r"\S*\d\S*", "0", text).lower()        # without counts and request numbers
        if reason == "quota" and before and before[0] == words and before[1] != asked and type(self).quotaExhausted is SpiderFootModernPlugin.quotaExhausted:
            self.quotaExceeded(url=url, detail=f'It said: "{text}".', reset=quota_guard.calendar_reset(self.quota_reset))
            return
        if self._refusal_text != text:
            self._refusal_text = text
            self.info(f'{host} refused a request, in an answer that looks like an ordinary one: "{text}"')
        if reason == "key-refused":
            return                              # asking again does not help
        if reason == "quota":
            self._quota_said[host] = before if before and before[0] == words else (words, asked)
        self._note_answer(host, {"code": "429"}, reason)
        said_before, self._refused_words[host] = self._refused_words.get(host), words
        if said_before != words:
            # A service says the same thing each time. Other words may be a document that is about such a limit, and that
            # must not keep the module's other requests waiting.
            self._down.pop(host, None)

    # ------------------------------------------------------------------
    # Rate limits shared by the scans that are running
    # ------------------------------------------------------------------

    @staticmethod
    def _stopped_result(url: str) -> dict:
        """What fetch_url returns, without sending anything, once the scan was stopped."""
        return {"content": None, "code": None, "headers": None, "realurl": url, "status": "scan-stopped"}

    def _shares_rate(self) -> bool:
        """True when all of this module's requests count towards one provider's limit."""
        if self.rate_limit_wait is not None:
            return bool(self.rate_limit_wait)
        if self._quota_guard_on():
            return True
        service = getattr(getattr(self, "module_type", None), "service", None)
        return getattr(service, "reach_out", None) == ReachOut.ONE

    def _pause(self, seconds: float) -> bool:
        """Sleep, but not on after the scan is stopped. False when it was stopped."""
        until = time.monotonic() + seconds
        while not self._stopScanning:
            left = until - time.monotonic()
            if left <= 0:
                return True
            time.sleep(min(left, 0.5))
        return False

    def _wait_for_turn(self, url: str) -> bool:
        """Wait until this request may be sent. False when the scan was stopped: nothing may be sent any more."""
        if self._stopScanning:
            return False
        if not self._shares_rate():
            site = self._site_key(url)
            wait = shared_rate.turn(site) if site else 0
            return self._pause(wait) if wait > 0 else True
        host = self._quota_host(url)
        wait = shared_rate.turn(host, float(self.shared_gap or 0)) if host else 0
        return self._pause(wait) if wait > 0 else True

    def _site_key(self, url: str) -> str:
        """The name under which the pace for a visited site is kept: its address, because sites behind one reverse proxy
        count together. Empty for a module that visits no sites, and outside a scan."""
        if not (self._handling or self._finishing) or not self._visits_sites():
            return ""
        host = self._quota_host(url)
        known = self.__dict__.setdefault("_site_addresses", {})
        if host and host not in known:
            try:
                found = [a for a in self.sf.resolveHost(host) if isinstance(a, str)]
            except Exception:
                found = []
            known[host] = "site:" + min(found, default=host)
        return known.get(host, "")

    def _site_refused(self, url: str, host: str, result: dict | None, tries: int) -> bool:
        """After "too many requests" from a visited site: every module slows down there. True to ask once more now."""
        site = self._site_key(url)
        if not site:
            return False
        asked = quota_guard.retry_after_seconds(result)
        wait = float(asked if asked is not None else self.SITE_WAITS[min(tries, len(self.SITE_WAITS) - 1)])
        again = tries < len(self.SITE_WAITS) and host not in self._rate_gave_up and wait <= self.SITE_LONGEST_WAIT \
            and self._site_waited + wait <= self.SITE_PATIENCE
        # Refused again with nobody waiting for it: keep the slower pace, but do not hold up the other sites there
        pause = max(0.5, wait) if again else 0.0
        shared_rate.limited(site, pause, self.SITE_GAPS[0], self.SITE_GAPS[1])
        self.targetRefused(url)
        if host not in self.__dict__.setdefault("_sites_limiting", set()):
            self._sites_limiting.add(host)
            self.info(f"{host} limits requests (HTTP 429). It is asked more slowly from now on.")
        if not again:
            self._rate_gave_up.add(host)
            return False
        self._site_waited += pause
        self._limited = (host, time.monotonic() + pause)
        return True

    def _ask_again(self, url: str, result: dict | None, tries: int) -> bool:
        """After an answer: True when it was a short rate limit and the request is to be made again.

        The pause itself is taken by ``_wait_for_turn``, in every running scan. Never raises.
        """
        try:
            code = str((result or {}).get("code") or "")
            host = self._quota_host(url)
            gave_up = self.__dict__.setdefault("_rate_gave_up", set())
            if code != "429":
                if code:
                    gave_up.discard(host)
                return False
            if not self._shares_rate():
                return self._site_refused(url, host, result, tries)
            if not self.RATE_LIMIT_WAITS:
                return False
            reset = quota_guard.reset_from_headers(result)
            asked = None if reset is None else (reset - datetime.now(timezone.utc)).total_seconds()
            if asked is not None and asked > quota_guard.SHORT_WAIT_SECONDS:
                return False                                    # a used-up quota: the guard reports it
            own_retry = type(self).quotaExhausted is not SpiderFootModernPlugin.quotaExhausted
            if own_retry or self.rate_limit_wait is False or tries >= len(self.RATE_LIMIT_WAITS) or host in gave_up:
                if asked is not None:
                    shared_rate.limited(host, max(1.0, asked))
                if not own_retry:
                    gave_up.add(host)       # later requests are not each held up for minutes
                return False
            wait = max(1.0, asked) if asked is not None else float(self.RATE_LIMIT_WAITS[tries])
            shared_rate.limited(host, wait)
            self._limited = (host, time.monotonic() + wait)
            self.info(f"{host} is limiting requests (HTTP 429); asking again in {wait:.0f} seconds.")
            return True
        except Exception as e:
            self.debug(f"rate limit: {e}")
            return False

    # ------------------------------------------------------------------
    # Quota guard
    # ------------------------------------------------------------------

    @staticmethod
    def _quota_host(url: str) -> str:
        try:
            return (urllib.parse.urlsplit(str(url)).hostname or "").lower()
        except ValueError:
            return ""

    def _quota_state(self) -> tuple[dict, dict]:
        """(hosts cut off -> reset time, host -> quota answers in a row), created on first use."""
        if getattr(self, "_quota_hosts", None) is None:
            self._quota_hosts = {}
            self._quota_strikes = {}
        return self._quota_hosts, self._quota_strikes

    def _quota_guard_on(self) -> bool:
        if self.quota_guard is not None:
            return bool(self.quota_guard)
        return quota_guard.has_api_key(getattr(self, "opts", None))

    def _quota_blocked(self, url: str) -> bool:
        hosts, _ = self._quota_state()
        return bool(hosts) and self._quota_host(url) in hosts

    def quotaExhausted(self, result: dict) -> bool | None:  # noqa: N802
        """Provider-specific reading of an answer: True when it says the quota is used up, False when it says it
        is not (a short rate limit the module waits out), None to use the default rule (a ``quota_codes`` answer
        that does not ask for a short wait). Override for providers that report quotas in a 200 body."""
        return None

    def quotaResetTime(self, result: dict):  # noqa: N802
        """When the quota comes back: the provider's headers first, then ``quota_reset``. Override where the
        provider has an endpoint that says which allowance is used up."""
        return quota_guard.reset_from_headers(result) or quota_guard.calendar_reset(self.quota_reset)

    def _quota_check(self, url: str, result: dict | None) -> None:
        """After each request: trip the guard on a used-up quota. Never raises."""
        try:
            if not result or not self._quota_guard_on():
                return
            hosts, strikes = self._quota_state()
            host = self._quota_host(url)
            verdict = self.quotaExhausted(result)
            if verdict is None:
                code = str(result.get("code") or "")
                if code not in tuple(str(c) for c in self.quota_codes):
                    strikes.pop(host, None)
                    return
                wait = quota_guard.retry_after_seconds(result)
                verdict = wait is None or wait > quota_guard.SHORT_WAIT_SECONDS
            if not verdict:
                return
            strikes[host] = strikes.get(host, 0) + 1
            needed = int(self.quota_429_strikes) if str(result.get("code") or "") == "429" else 1
            if strikes[host] < max(1, needed):
                return
            self.quotaExceeded(url=url, code=str(result.get("code") or ""), reset=self.quotaResetTime(result))
        except Exception as e:  # a problem in the guard must not stop a scan
            self.debug(f"quota guard: {e}")

    def quotaExceeded(self, url: str = "", code: str = "", reset=None, detail: str = "") -> None:  # noqa: N802
        """Record that the provider's quota is used up: one error in the scan log, no more requests to the host.

        Modules that learn about the quota some other way (an error field in a 200 answer) call this themselves.
        """
        self._note_blocked()                    # so that it does stop, also after a request that failed for a moment
        hosts, _ = self._quota_state()
        host = self._quota_host(url) if url else ""
        first = host not in hosts if host else not getattr(self, "_quota_logged", False)
        if host:
            hosts[host] = reset
        self._quota_logged = True
        if self.quota_stop_module:
            self.errorState = True
        if not first:
            return
        meta = getattr(self, "meta", {}) or {}
        service = (meta.get("dataSource") or {}).get("name") or meta.get("name") or host or "The provider"
        name = getattr(self, "__name__", None) or self.__class__.__name__
        what = f" (HTTP {code} Quota Exceeded)" if code else ""
        extra = f" {detail.strip()}" if detail and detail.strip() else ""
        scope = (f"{name} makes no more requests in this scan" if self.quota_stop_module
                 else f"{name} makes no more requests to {host} in this scan")
        label = service if str(service).rstrip().lower().endswith("api") else f"{service} API"
        self.error(f"{label} quota exceeded{what}.{extra} {scope}; "
                   f"the quota resets {quota_guard.describe_reset(reset)}.")

    def _count_request(self, result: dict | None, kind: str | None = None) -> None:
        """Count the answer for the module's outcome (scan/module_outcomes.py). Never raises."""
        try:
            from ..scan.module_outcomes import request_kind
            self._last_request = kind = kind or request_kind(result)
            counts = self.__dict__.setdefault("_request_counts", Counter())
            counts[kind] += 1
        except Exception as e:
            self.debug(f"request count: {e}")

    def error(self, *args, **kwargs) -> None:
        """Log an error in the scan log, and remember it as the reason if the module stops."""
        self._last_error = str(args[0]) if args else ""
        super().error(*args, **kwargs)

    def info(self, *args, **kwargs) -> None:
        """Log a line in the scan log, and remember it as the reason if the module stops."""
        if not getattr(self, "errorState", False):
            self._last_said = str(args[0]) if args else ""
        super().info(*args, **kwargs)

    def _record_egress(self, url: str, result: dict | None) -> None:
        """Tell the scan's egress health monitor whether this request got an answer. Never raises."""
        try:
            monitor = getattr(self.getTarget(), "egressHealth", None)
            if monitor is not None:
                monitor.record(url, result)
        except Exception:
            return

    _LEGACY_KWARGS = {"post_data": "postData", "head_only": "headOnly", "size_limit": "sizeLimit",
                      "disable_content_encoding": "disableContentEncoding"}
    _NOT_FOR_FETCH = frozenset({"method", "data", "use_cache", "cache_ttl", "dontMaskPassword", "fatal",
                                "useragent_for_page"})

    def _stealth_on(self) -> bool:
        """True when this scan was started with a stealth level, which only sf.fetchUrl applies."""
        level = (getattr(getattr(self, "sf", None), "opts", None) or {}).get("_stealth_level")
        return isinstance(level, str) and level.strip().lower() not in ("", "none")

    def _fetch_url_unrecorded(self, url: str, method: str, headers, data, timeout, t0, **kwargs) -> dict | None:
        try:
            if self.http is not None and not self._stealth_on() and "lineFilter" not in kwargs:
                # Translate modern kwargs to HttpService.fetch_url() params
                svc_kwargs: dict[str, Any] = dict(kwargs)
                svc_kwargs["headers"] = headers
                svc_kwargs["timeout"] = timeout
                if data is not None:
                    svc_kwargs["post_data"] = data
                if method and method.upper() == "HEAD":
                    svc_kwargs["head_only"] = True
                # Map legacy camelCase kwargs to HttpService snake_case
                if "postData" in svc_kwargs:
                    svc_kwargs.setdefault("post_data", svc_kwargs.pop("postData"))
                if "headOnly" in svc_kwargs:
                    svc_kwargs.setdefault("head_only", svc_kwargs.pop("headOnly"))
                if "sizeLimit" in svc_kwargs:
                    svc_kwargs.setdefault("size_limit", svc_kwargs.pop("sizeLimit"))
                if "disableContentEncoding" in svc_kwargs:
                    svc_kwargs.setdefault("disable_content_encoding",
                                          svc_kwargs.pop("disableContentEncoding"))
                # Drop keys that HttpService.fetch_url() doesn't accept
                for _drop in ("method", "data", "use_cache", "cache_ttl",
                              "noLog", "dontMaskPassword", "fatal",
                              "useragent_for_page"):
                    svc_kwargs.pop(_drop, None)
                result = self.http.fetch_url(url, **svc_kwargs)
                self._record_http_metric(method, result.get("code", 0), t0)
                return result

            # sf.fetchUrl, which applies the scan's stealth level — translate modern kwargs to its names
            if hasattr(self, "sf") and self.sf:
                legacy_kwargs = {self._LEGACY_KWARGS.get(k, k): v for k, v in kwargs.items() if k not in self._NOT_FOR_FETCH}
                legacy_kwargs["timeout"] = timeout
                if headers:
                    # headers is a named parameter, so it is not in kwargs: without this a module that sends its API key
                    # in a header (Authorization, X-Api-Key) sent no key at all on this path, which is the one the
                    # Test key button uses (no HTTP service is attached to the throwaway module it builds)
                    legacy_kwargs["headers"] = headers
                if data is not None:
                    legacy_kwargs["postData"] = data
                if method and method.upper() == "HEAD":
                    legacy_kwargs["headOnly"] = True
                result = self.sf.fetchUrl(url, **legacy_kwargs)
                self._record_http_metric(method, 200, t0)
                return result

        except Exception as e:
            self.error(f"fetch_url error: {e}")
            self._record_http_metric(method, 0, t0)

        return None

    def isTargetsName(self, host: str) -> bool:
        """Whether a host name belongs to the target of a domain scan: under its name, or under the same registered domain.

        A scan of anything else (an address, a network, a person) has no domain to compare with, so there it is always True.
        """
        target = self.getTarget()
        if target.targetType != "INTERNET_NAME" or target.matches(host):
            return True
        tlds = self.opts.get("_internettlds")
        own = self.sf.hostDomain(target.targetValue.lower(), tlds)
        return bool(own) and self.sf.hostDomain(str(host).lower(), tlds) == own

    def hostNameType(self, host: str) -> str:
        """The type to report a host name under: INTERNET_NAME for the target's own, else AFFILIATE_INTERNET_NAME.

        A name that merely shares an address with the target, such as a cloud provider's reverse DNS name, is not the
        target's: other modules would search on from it.
        """
        return "INTERNET_NAME" if self.isTargetsName(host) else "AFFILIATE_INTERNET_NAME"

    def resolve_host(self, hostname: str) -> list[str]:
        """Resolve a hostname to IPv4 addresses."""
        try:
            if self.dns is not None:
                return self.dns.resolve_host(hostname)

            if hasattr(self, "sf") and self.sf:
                return self.sf.resolveHost(hostname) or []

        except Exception as e:
            self.error(f"resolve_host error: {e}")

        return []

    def resolve_host6(self, hostname: str) -> list[str]:
        """Resolve a hostname to IPv6 addresses."""
        try:
            if self.dns is not None:
                return self.dns.resolve_host6(hostname)

            if hasattr(self, "sf") and self.sf:
                return self.sf.resolveHost6(hostname) or []

        except Exception as e:
            self.error(f"resolve_host6 error: {e}")

        return []

    def reverse_resolve(self, ip_address: str) -> list[str]:
        """Reverse-resolve an IP address."""
        try:
            if self.dns is not None:
                return self.dns.reverse_resolve(ip_address)

            if hasattr(self, "sf") and self.sf:
                return self.sf.resolveIP(ip_address) or []

        except Exception as e:
            self.error(f"reverse_resolve error: {e}")

        return []

    def cache_get(self, key: str, ttl: int = 0) -> Any | None:
        """Get a value from the cache.

        Args:
            key: Cache key to look up.
            ttl: Cache TTL in hours (used by legacy cacheGet; ignored by dict cache).
        """
        try:
            if self.cache is not None:
                return self.cache.get(key)

            if hasattr(self, "sf") and self.sf:
                return self.sf.cacheGet(key, ttl or 24)

        except (KeyError, OSError) as e:
            self.log.debug("cache_get error for %s: %s", key, e)

        return None

    def cache_put(self, key: str, value: Any, ttl: int = DEFAULT_TTL_ONE_HOUR) -> bool:
        """Put a value into the cache. A refusal is not kept: later scans would read it as the source's answer."""
        try:
            if self.read_refusals and refusal.read({"code": "200", "content": value}):
                return False
            if self.cache is not None:
                self.cache.put(key, value, ttl=ttl)
                return True

            if hasattr(self, "sf") and self.sf:
                self.sf.cachePut(key, value)
                return True

        except (TypeError, ValueError, OSError) as e:
            self.log.debug("cache_put error for %s: %s", key, e)

        return False

    def store_event(self, event: Any) -> None:
        """Store an event to the data service."""
        try:
            if self.data is not None:
                self.data.event_store({
                    "scan_id": self.getScanId(),
                    "event_type": event.eventType,
                    "data": event.data,
                    "module": self.__name__,
                    "source_event": getattr(event, "sourceEventHash", ""),
                })
                return

            # Legacy: scan engine handles storage
        except Exception as e:
            self.error(f"store_event error: {e}")

    def publish_event(self, topic: str, data: Any) -> None:
        """Publish an event to the event bus."""
        try:
            if self.event_bus is not None:
                self.event_bus.publish(topic, data)
        except (AttributeError, RuntimeError) as e:
            self.log.debug("publish_event error for %s: %s", topic, e)

    # ------------------------------------------------------------------
    # Enhanced event dispatch with metrics
    # ------------------------------------------------------------------

    def notifyListeners(self, sfEvent: Any) -> None:
        """Override to add metrics instrumentation."""
        # Record event production metric
        self._record_event_produced(sfEvent.eventType)
        if self._already_sent(sfEvent):
            return

        # Delegate to parent implementation
        super().notifyListeners(sfEvent)

    def sendEvent(self, eventType: str, eventData: str, parentEvent: Any,
                  confidenceLevel: int = 100) -> None:
        """Enhanced sendEvent with metrics."""
        self._record_event_produced(eventType)
        super().sendEvent(eventType, eventData, parentEvent, confidenceLevel)

    # ------------------------------------------------------------------
    # Metrics helpers
    # ------------------------------------------------------------------

    def _record_http_metric(self, method: str, status_code: int,
                            start_time: float) -> None:
        """Record HTTP request metric."""
        if not self._enable_metrics:
            return
        try:
            from spiderfoot.observability.metrics import HTTP_REQUESTS, HTTP_DURATION
            HTTP_REQUESTS.labels(
                method=method, status_code=str(status_code)
            ).inc()
            HTTP_DURATION.observe(time.monotonic() - start_time)
        except ImportError:
            pass

    def _record_event_produced(self, event_type: str) -> None:
        """Record event production metric."""
        if not self._enable_metrics:
            return
        try:
            from spiderfoot.observability.metrics import EVENTS_PRODUCED
            EVENTS_PRODUCED.labels(event_type=event_type).inc()
        except ImportError:
            pass

    def _record_module_duration(self, duration: float) -> None:
        """Record module handleEvent duration."""
        if not self._enable_metrics:
            return
        try:
            from spiderfoot.observability.metrics import MODULE_DURATION, EVENTS_PROCESSED
            MODULE_DURATION.observe(duration)
            EVENTS_PROCESSED.labels(module=self.__name__).inc()
        except ImportError:
            pass

    def _record_module_error(self, error_type: str) -> None:
        """Record module error metric."""
        if not self._enable_metrics:
            return
        try:
            from spiderfoot.observability.metrics import MODULE_ERRORS
            MODULE_ERRORS.labels(
                module=self.__name__, error_type=error_type
            ).inc()
        except ImportError:
            pass

    # ------------------------------------------------------------------
    # Instrumented handleEvent wrapper
    # ------------------------------------------------------------------

    @property
    def running(self) -> bool:
        """True while this module is actively inside handleEvent().

        This overrides SpiderFootPlugin.running (which only checks
        sharedThreadPool task state) because threadWorker() below calls
        handleEvent() directly on this module's own dedicated thread,
        never submitting to sharedThreadPool at all - so the base check
        is permanently blind to activity here. Every module in the
        codebase subclasses SpiderFootModernPlugin/SpiderFootAsyncPlugin,
        so without this, threadsFinished() (scan-completion detection AND
        the scan-progress "modules running" count) never sees a modern
        plugin as busy, even mid-handleEvent - risking the scanner
        deciding the scan is finished while a slow module (e.g.
        sfp_accounts checking hundreds of sites) is still working.
        """
        # The worker marks itself busy before it takes an event to ask again, and puts it back before it is no longer busy.
        # So in this order one of the three sees the event; in another, the scan could end while it is being asked again.
        if self._waits_to_ask_again() or self._busy or super().running or self._waits_to_ask_again():
            return True
        # An event that was taken from the queue but not marked as busy yet: the scan must not end in between
        waiting = self.incomingEventQueue
        return self._enable_metrics and isinstance(waiting, queue.Queue) and waiting.unfinished_tasks > waiting.qsize()

    def work_left(self) -> dict:
        """For the scan log and the scan page: ``waiting``, the events this module still has to handle, and ``left_s``,
        roughly how long they take at the pace of the last ones (None when that is not known yet)."""
        queued = self.incomingEventQueue.qsize() if isinstance(self.incomingEventQueue, queue.Queue) else 0
        waiting = queued + len(self._missed)
        took = list(self._took)
        if not waiting or len(took) < 5:
            return {"waiting": waiting, "left_s": None}
        limit, runs = self.runs_left(), waiting
        if limit is not None:
            # A tool with a limit only takes note of what is past it, and of targets it has had: those cost no time.
            long = [seconds for seconds in took if seconds >= 1]
            if limit and not long:
                return {"waiting": waiting, "left_s": None}
            runs = min(limit, round(waiting * len(long) / len(took)))
            took = long or [0.0]
        return {"waiting": waiting, "left_s": round(sum(took) / len(took) * runs)}

    def runs_left(self) -> int | None:
        """How many more targets the module's limit lets it work on, or None when it has no limit."""
        return getattr(self, "_targets_left", None)

    def threadWorker(self) -> None:
        """Override threadWorker to instrument handleEvent with metrics.

        This wraps each handleEvent call with timing and error tracking.
        """
        if not self._enable_metrics:
            super().threadWorker()
            return

        while True:
            if self.checkForStop():
                break

            if self._missed and self.incomingEventQueue.empty():
                self._busy = True               # before it is taken: the scan must not end in between
                missed = self._next_missed()
                if missed is not None:
                    self._handle(missed.event, missed)
                    continue
                self._busy = False

            try:
                sfEvent = self.incomingEventQueue.get(timeout=0.2 if self._missed else 1)
            except queue.Empty:
                continue

            if sfEvent is None:
                # Poison pill
                break

            # Handle DB_STATUS_FINISHED signal (string, not an event object)
            if sfEvent == DB_STATUS_FINISHED:
                self.log.debug(
                    "%s.threadWorker() got FINISHED from incomingEventQueue.",
                    self.__name__,
                )
                self._busy = True       # some modules do most of their work here: the scan waits for it
                self._give_up_missed()
                self._finishing = True
                try:
                    self.finish()
                except Exception as e:
                    self.error(f"Module {self.__name__} finish() failed: {e}")
                finally:
                    self._finishing = self._busy = False
                self.incomingEventQueue.task_done()
                continue

            if not self._set_aside(sfEvent):
                self._handle(sfEvent)

            self.incomingEventQueue.task_done()

    def _handle(self, sfEvent: Any, missed: Any = None) -> None:
        """Give the module one event; ``missed`` is set for an event whose source did not answer the first time."""
        self._currentEvent = sfEvent
        self._busy = True
        raised = False
        try:
            t0 = time.monotonic()
            self._begin_event(missed)
            self.handleEvent(sfEvent)
            self._record_module_duration(time.monotonic() - t0)
            self._took.append(time.monotonic() - t0)
        except Exception as e:
            raised = True
            self._handle_event_exception(e, sfEvent)
        finally:
            self._end_event(sfEvent, missed, raised)
            self._busy = False

    # A module that raises on this many events is switched off for the rest of the scan.
    MAX_EVENT_FAILURES = 5

    def _handle_event_exception(self, exc: Exception, event: Any) -> None:
        """Record an exception raised by handleEvent, and keep the module running unless it keeps failing.

        Before, the first exception was written only to the worker log and switched the module off for the whole
        scan. One unusual event (a certificate with no host list, a header in a different case) silently disabled
        sfp_sslcert, sfp_cloudfront and sfp_subfinder, and nothing in the scan's own error list said so. Now every
        failure is written to the scan log with its exception type and message (the traceback goes to the worker
        log), and the module is disabled only after MAX_EVENT_FAILURES of them, with a message saying so.
        """
        etype = getattr(event, "eventType", "?")
        if self._handling and self.ask_again_later and self._last_verdict != second_chance.FINE:
            self.info(f"{self.__name__} could not finish a {etype} event, because its source did not answer "
                      f"({type(exc).__name__}: {exc}). It is asked again later in this scan.")
            return
        self._event_failures = getattr(self, "_event_failures", 0) + 1
        self.error(f"Module {self.__name__} failed on a {etype} event: {type(exc).__name__}: {exc}")
        self.log.debug("Traceback for the failure in module %s", self.__name__, exc_info=True)
        self._record_module_error(type(exc).__name__)
        if self._event_failures >= self.MAX_EVENT_FAILURES:
            self.error(f"Module {self.__name__} is switched off for the rest of this scan after "
                       f"{self._event_failures} failures")
            self._note_blocked()
            self.errorState = True

    # ------------------------------------------------------------------
    # Module info
    # ------------------------------------------------------------------

    def asdict(self) -> dict:
        """Enhanced module serialization with service status."""
        d = super().asdict()
        d["modern_plugin"] = True
        d["services"] = {
            "http": self.http is not None,
            "dns": self.dns is not None,
            "cache": self.cache is not None,
            "data": self.data is not None,
            "event_bus": self.event_bus is not None,
        }
        return d
