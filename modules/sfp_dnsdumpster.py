from __future__ import annotations

"""SpiderFoot plug-in module: dnsdumpster."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_dnsdumpster
# Purpose:     SpiderFoot plug-in for subdomain enumeration using
#              dnsdumpster.com
#
# Author:      TheTechromancer
#
# Created:     05/21/2021
# Copyright:   (c) Steve Micallef 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_dnsdumpster(SpiderFootAsyncPlugin):
    """SpiderFoot plugin for passive subdomain enumeration using HackerTarget's DNSDumpster."""
    module_type = ModuleType(
        category=Category.PASSIVE_DNS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('DNSDumpster', 'https://dnsdumpster.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        "name": "DNSDumpster",
        "summary": "Passive subdomain enumeration using HackerTarget's DNSDumpster",
        "useCases": ["Investigate", "Footprint"],
        "dataSource": {
            "website": "https://dnsdumpster.com/",
            "model": "FREE_AUTH_LIMITED",
            "references": ["https://dnsdumpster.com/developer/"],
            "apiKeyInstructions": [
                "Create a free account at https://dnsdumpster.com/membership/",
                "Sign in: the API key is shown on the account dashboard",
                "Free accounts get up to 50 records per domain and one request every 2 seconds",
            ],
            "description": "DNSdumpster.com is a domain research tool that can discover hosts related to a domain.",
        }
    }

    # Default options
    opts = {
        "api_key": "",
    }

    # Option descriptions
    optdescs = {
        "api_key": "DNSDumpster API key (free account). Required: the web page this module used to read now needs a "
        "browser check, so only the API works.",
    }

    _API = "https://api.dnsdumpster.com/domain/"
    _MIN_INTERVAL = 2.0  # the API allows one request every 2 seconds
    _last_call = 0.0

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.debug("Setting up sfp_dnsdumpster")
        self.results = self.tempStorage()

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: DNSDumpster has no account endpoint, so this looks up example.com."""
        return http_check(self, self._API + "example.com", headers={"X-API-Key": self.opts["api_key"]},
                          service="DNSDumpster", spends_quota=True)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "INTERNET_NAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["INTERNET_NAME", "INTERNET_NAME_UNRESOLVED"]

    def query(self, domain: str) -> list:
        """The host names DNSDumpster's API lists for ``domain`` (A, NS, MX and CNAME records)."""
        wait = self._MIN_INTERVAL - (time.monotonic() - self._last_call)
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.monotonic()
        res = self.fetch_url(
            self._API + urllib.parse.quote(domain, safe=""),
            headers={"X-API-Key": self.opts["api_key"]},
            timeout=self.opts.get("_fetchtimeout", 30),
            useragent=self.opts.get("_useragent", "SpiderFoot"),
        ) or {}
        code = str(res.get("code") or "")
        if code in ("401", "403"):
            self.error("DNSDumpster refused the saved API key (invalid or expired); this module stops for the rest of "
                       "the scan. Replace the key on the Modules page.")
            self.errorState = True
            return []
        if code == "429":
            # a free key allows 50 requests a day: once it is used up, every further request is refused too
            self.error(f"DNSDumpster rate limit reached (a free key allows 50 requests a day); {domain} was not "
                       "checked and this module stops for the rest of the scan.")
            self.errorState = True
            return []
        if code != "200":
            self.error(f"DNSDumpster did not answer for {domain} (HTTP {code or 'none'}); it was not checked.")
            return []
        try:
            data = json.loads(res.get("content") or "{}")
        except ValueError:
            self.error(f"DNSDumpster sent an unreadable answer for {domain}; it was not checked.")
            return []
        hosts = set()
        for kind in ("a", "ns", "mx", "cname"):
            for rec in data.get(kind) or []:
                host = rec.get("host") if isinstance(rec, dict) else None
                if host:
                    hosts.add(str(host).strip().rstrip(".").lower())
        return sorted(hosts)

    def _emitEvent(self, source: str, host: str) -> None:
        """SendEvent."""
        if self.resolve_host(host) or self.resolve_host6(host):
            e = SpiderFootEvent("INTERNET_NAME", host, self.__name__, source)
        else:
            e = SpiderFootEvent("INTERNET_NAME_UNRESOLVED",
                                host, self.__name__, source)
        self.notifyListeners(e)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return

        if not self.opts.get("api_key"):
            self.error("You did not set an API key for sfp_dnsdumpster: DNSDumpster now answers only through its API "
                       "(a free account gives a key).")
            self.errorState = True
            return

        query = str(event.data).lower()

        self.debug(f"Received event, {event.eventType}, from {event.module}")

        # One request answers for a whole domain, and a free key allows 50 a day: ask only for the target's own
        # names (the target and its aliases), once each. Any other name (a subdomain, a parent, a co-hosted or
        # third-party host, every name an IP target finds) would spend a request on records this module then drops.
        target = self.getTarget()
        eventDataHash = self.sf.hashstring(query)
        if eventDataHash in self.results:
            self.debug(f"Skipping already-processed event, {event.eventType}, from {event.module}")
            return
        if not target.matches(query, includeParents=False, includeChildren=False):
            self.debug(f"Skipping {query}: not one of the target's own names")
            return
        self.results[eventDataHash] = True

        for hostname in self.query(query):
            if target.matches(hostname, includeParents=True) and not \
                    target.matches(hostname, includeChildren=False):
                self._emitEvent(event, hostname)
            else:
                self.debug(f"Invalid subdomain: {hostname}")
