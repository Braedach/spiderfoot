from __future__ import annotations

"""SpiderFoot plug-in module: rocketreach."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:     sfp_rocketreach
# Purpose:    Search RocketReach for contact information using the official API.
#
# Author:    Agostino Panico <van1sh@van1shland.io>
#
# Created:    01/02/2025
# Copyright: (c) poppopjmp
# Licence:    MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import quota_guard
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_rocketreach(SpiderFootAsyncPlugin):
    """Look up contact information from RocketReach using the official API."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('RocketReach (Official API)', 'https://rocketreach.co/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        "name": "RocketReach (Official API)",
        "summary": "Look up contact information from RocketReach using the official API.",
        "dataSource": {
            "website": "https://rocketreach.co/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://rocketreach.co/api",
                "https://github.com/rocketreach/rocketreach_python",
            ],
            "apiKeyInstructions": [
                "Visit https://rocketreach.co/",
                "Register a free account",
                "Navigate to https://rocketreach.co/api",
                "Your API key will be listed under 'API Key'",
            ],
            "favIcon": "https://rocketreach.co/favicon.ico",
            "logo": "https://rocketreach.co/logo.png",
            "description": "RocketReach is a search engine for finding contact information of professionals.",
        },
    }

    # quota guard (docs/design/quota-guard.md): a 429 with a short Retry-After is waited out once; a used-up
    # allowance stops the module for the rest of the scan
    quota_429_strikes = 2

    API = "https://api.rocketreach.co/api/v2"

    opts = {
        "api_key": "",
        "delay": 1,
        "max_results": 100,
        "lookup_emails": True,
        "max_lookups": 25,
    }

    optdescs = {
        "api_key": "RocketReach API key.",
        "delay": "Delay between API requests (in seconds).",
        "max_results": "Most people to list for each domain from RocketReach's people search (searches use no credits).",
        "lookup_emails": "Look up each email address found (a person lookup, which uses one lookup credit when "
                         "RocketReach has the person).",
        "max_lookups": "Most email lookups in one scan (each can use a lookup credit). 0 means no limit.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._lookups = 0

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account endpoint (no lookup credits used)."""
        return http_check(self, f"{self.API}/account/", headers={"Api-Key": opt(self, "api_key")},
                          service="RocketReach")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "EMAILADDR"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "EMAILADDR",
            "PERSON_NAME",
            "PHONE_NUMBER",
            "SOCIAL_MEDIA",
            "RAW_RIR_DATA",
        ]

    def _request(self, path: str, method: str = "GET", body: dict | None = None) -> dict | None:
        """One API call through fetch_url (so the quota guard sees it). Returns the parsed answer or None."""
        if self.errorState:
            return None
        headers = {"Api-Key": str(self.opts.get("api_key") or "").strip(), "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        res = None
        for attempt in range(2):
            res = self.fetch_url(f"{self.API}/{path}", method=method, headers=headers,
                                 data=json.dumps(body) if body is not None else None,
                                 timeout=self.opts.get("_fetchtimeout", 30),
                                 useragent=self.opts.get("_useragent", "SpiderFoot"))
            code = str((res or {}).get("code") or "")
            if code == "429" and not self.errorState and attempt == 0:
                wait = quota_guard.retry_after_seconds(res)
                time.sleep(min(max(wait if wait is not None else 2, 1), quota_guard.SHORT_WAIT_SECONDS))
                continue
            break
        time.sleep(float(self.opts.get("delay", 1) or 0))

        if res is None or self.errorState:
            return None
        code = str(res.get("code") or "")
        if code in ("200", "201"):
            try:
                data = json.loads(res.get("content") or "")
            except ValueError as e:
                self.error(f"Error processing JSON response from RocketReach: {e}")
                return None
            return data if isinstance(data, dict) else None
        if code == "404":
            return None
        if code in ("401", "403"):
            self.error(f"RocketReach refused the API key (HTTP {code}). No more RocketReach requests in this scan.")
            self.errorState = True
            return None
        if code == "429":
            self.error("RocketReach is still rate-limiting after a pause; skipping this lookup.")
            return None
        self.error(f"RocketReach answered HTTP {code or 'nothing'} for {path.split('?')[0]}.")
        return None

    def searchDomain(self, domain: str) -> list:
        """People whose current employer is the domain (search results carry no contact details, no credits)."""
        wanted = max(1, int(self.opts.get("max_results", 100) or 100))
        people, start = [], 1
        while len(people) < wanted and not self.checkForStop():
            data = self._request("person/search", method="POST", body={
                "query": {"current_employer": [domain]},
                "start": start,
                "page_size": min(100, wanted - len(people)),
            })
            if not data:
                break
            page = [p for p in (data.get("profiles") or []) if isinstance(p, dict)]
            people.extend(page)
            nxt = (data.get("pagination") or {}).get("next")
            if not page or not isinstance(nxt, int) or nxt <= start:
                break
            start = nxt
        return people[:wanted]

    def lookupEmail(self, email: str) -> dict | None:
        """The full profile of the person with this address (uses a lookup credit when RocketReach has them)."""
        limit = int(self.opts.get("max_lookups", 25) or 0)
        if limit and self._lookups >= limit:
            if self._lookups == limit:
                self.info(f"RocketReach: the limit of {limit} email lookups for this scan is reached "
                          "(option max_lookups); further addresses are not looked up.")
                self._lookups += 1
            return None
        self._lookups += 1
        person = self._request("person/lookup?" + urllib.parse.urlencode({"email": email}))
        # a lookup can still be running; RocketReach says to poll checkStatus until it is complete
        for _ in range(5):
            if not person or person.get("status") not in ("searching", "progress", "waiting") or not person.get("id"):
                break
            time.sleep(2)
            status = self._request("person/checkStatus?" + urllib.parse.urlencode({"ids": person["id"]}))
            if isinstance(status, list):
                status = status[0] if status else None
            elif isinstance(status, dict) and isinstance(status.get("profiles"), list):
                status = (status["profiles"] or [None])[0]
            person = status if isinstance(status, dict) else person
        if not person or person.get("status") == "failed":
            return None
        return person

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle incoming events, query RocketReach, and emit relevant events."""
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.opts["api_key"] == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True

        if eventName == "DOMAIN_NAME":
            people = self.searchDomain(eventData)
        elif eventName == "EMAILADDR" and self.opts.get("lookup_emails", True):
            person = self.lookupEmail(eventData)
            people = [person] if person else []
        else:
            return

        if not people:
            self.debug(f"No RocketReach info found for {eventData}")
            return

        for person in people:
            if self.checkForStop():
                return
            self._emitPerson(person, event)

    def _emit(self, evt_type: str, data: str, source: SpiderFootEvent) -> None:
        key = f"{evt_type}|{data}"
        if key in self.results:
            return
        self.results[key] = True
        self.notifyListeners(SpiderFootEvent(evt_type, data, self.__class__.__name__, source))

    def _emitPerson(self, person: dict, source: SpiderFootEvent) -> None:
        if person.get("name"):
            self._emit("PERSON_NAME", str(person["name"]), source)

        emails = [person.get("current_work_email"), person.get("current_personal_email")]
        emails += [e.get("email") for e in person.get("emails") or [] if isinstance(e, dict)]
        for email in emails:
            if email and "@" in str(email):
                self._emit("EMAILADDR", str(email).strip().lower(), source)

        for phone in person.get("phones") or []:
            if isinstance(phone, dict) and phone.get("number"):
                self._emit("PHONE_NUMBER", str(phone["number"]), source)

        links = dict(person.get("links") or {}) if isinstance(person.get("links"), dict) else {}
        if person.get("linkedin_url"):
            links.setdefault("linkedin", person["linkedin_url"])
        for network, url in sorted(links.items()):
            if url:
                self._emit("SOCIAL_MEDIA", f"{network}: {url}", source)

        self._emit("RAW_RIR_DATA", json.dumps(person, sort_keys=True), source)

# End of sfp_rocketreach class
