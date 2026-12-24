from __future__ import annotations

"""SpiderFoot plug-in module: zoomeye."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:   sfp_zoomeye
# Purpose:  Search ZoomEye for domain, IP address, and other information.
#
# Author:   Agostino Panico <van1sh@van1shland.io>
#
# Created:  01/02/2025
# Copyright:  (c) poppopjmp
# Licence:  MIT
# -------------------------------------------------------------------------------

import time
import base64
import json

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_zoomeye(SpiderFootAsyncPlugin):
    """Look up domain, IP address, and other information from ZoomEye."""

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
        service=Service('ZoomEye', 'https://www.zoomeye.ai/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        "name": "ZoomEye",
        "summary": "Look up domain, IP address, and other information from ZoomEye.",
        "dataSource": {
            "website": "https://www.zoomeye.ai/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://www.zoomeye.ai/doc",
            ],
            "apiKeyInstructions": [
                "Visit https://www.zoomeye.ai/",
                "Register a free account",
                "Navigate to https://www.zoomeye.ai/profile",
                "Your API key will be listed under 'API Key'",
            ],
            "favIcon": "https://www.zoomeye.ai/favicon.ico",
            "logo": "https://www.zoomeye.ai/logo.png",
            "description": "ZoomEye is a search engine for cyberspace that lets researchers find specific network components, such as routers, servers, and IoT devices.",
        },
    }

    opts = {
        "api_key": "",
        "delay": 1,
        "max_pages": 10,
    }

    optdescs = {
        "api_key": "ZoomEye API key.",
        "delay": "Delay between API requests (in seconds).",
        "max_pages": "Maximum number of pages to iterate through, to avoid exceeding ZoomEye API usage limits.",
    }

    results = None
    errorState = False

    API = "https://api.zoomeye.ai/v2/"
    SUCCESS = 60000     # "code" in the body of a good reply
    PAGE_SIZE = 20

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        if not self.opts["api_key"]:
            self.error("ZoomEye API key is required.")
            self.errorState = True

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account endpoint (no query credits used)."""
        return http_check(self, self.API + "userinfo", method="POST", data="{}",
                          headers={"API-KEY": opt(self, "api_key"), "Content-Type": "application/json"},
                          service="ZoomEye")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "IP_ADDRESS", "IPV6_ADDRESS"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "INTERNET_NAME",
            "DOMAIN_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE",
            "RAW_RIR_DATA",
        ]

    def query(self, qry: str, querytype: str) -> list | None:
        """Search ZoomEye for a domain ("web") or an address ("host").

        Returns the reply pages, each with its records under "matches", or None when there are none.
        """
        if self.errorState:
            return None

        dork = f'domain="{qry}"' if querytype == "web" else f'ip="{qry}"'
        headers = {
            "API-KEY": self.opts["api_key"],
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        pages = []
        for page in range(1, int(self.opts["max_pages"]) + 1):
            if self.checkForStop():
                break
            body = {
                "qbase64": base64.b64encode(dork.encode("utf-8")).decode("ascii"),
                "sub_type": "v6" if ":" in qry else "v4",
                "page": page,
                "pagesize": self.PAGE_SIZE,
            }
            res = self.fetch_url(self.API + "search", postData=json.dumps(body), headers=headers,
                                 timeout=self.opts["_fetchtimeout"], useragent="SpiderFoot")
            time.sleep(self.opts["delay"])
            code = str((res or {}).get("code") or "none")
            if code != "200":
                self.error(f"ZoomEye answered HTTP {code}: {str((res or {}).get('content') or '')[:200]}")
                if code in ("401", "402", "403", "429"):
                    self.errorState = True
                break
            try:
                data = json_object(res["content"])
            except ValueError as e:
                self.error(f"ZoomEye sent a reply that can't be read: {e}")
                break
            if data.get("code") not in (None, self.SUCCESS):
                self.error(f"ZoomEye refused the search: {data.get('message') or data.get('code')}")
                self.errorState = True
                break

            records = [r for r in data.get("data") or [] if isinstance(r, dict)]
            if not records:
                break
            pages.append({"matches": records})
            if int(data.get("total") or 0) <= page * self.PAGE_SIZE:
                break
        if not pages:
            self.info(f"No ZoomEye info found for {qry}")
            return None
        return pages

    def _is_targets(self, name: str) -> bool:
        """True when the name belongs to the target."""
        return self.getTarget().matches(name, includeChildren=True, includeParents=True)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """
        Handle incoming events, query ZoomEye, and emit relevant events.
        Deduplicate emitted events to avoid duplicates.
        """
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True
        emitted = set()

        def emit(evt_type: str, data: str) -> None:
            """Emit."""
            key = (evt_type, data)
            if key in emitted:
                return
            emitted.add(key)
            e = SpiderFootEvent(evt_type, data, self.__class__.__name__, event)
            self.notifyListeners(e)

        if eventName == "DOMAIN_NAME":
            ret = self.query(eventData, "web")
            if ret is None:
                self.info(f"No web info for {eventData}")
                return

            for rec in ret:
                matches = rec.get("matches")
                if not matches:
                    continue

                self.debug("Found web results in ZoomEye")
                for match in matches:
                    host = match.get("hostname") or self.sf.urlFQDN(match.get("url") or "") or match.get("domain")
                    if host:
                        # Not confirmed as the target's: kept as an affiliate, not as one of its own hosts
                        emit("INTERNET_NAME" if self._is_targets(host) else "AFFILIATE_INTERNET_NAME", host.lower())

                    emit("RAW_RIR_DATA", str(match))

        elif eventName in ["IP_ADDRESS", "IPV6_ADDRESS"]:
            ret = self.query(eventData, "host")
            if ret is None:
                self.info(f"No host info for {eventData}")
                return

            for rec in ret:
                matches = rec.get("matches")
                if not matches:
                    continue

                self.debug("Found host results in ZoomEye")
                for match in matches:
                    # Other customers of a shared address turn up here too: those are co-hosted sites, not the target's
                    domain = match.get("domain")
                    if domain:
                        emit("DOMAIN_NAME" if self._is_targets(domain) else "CO_HOSTED_SITE", domain.lower())

                    emit("RAW_RIR_DATA", str(match))
