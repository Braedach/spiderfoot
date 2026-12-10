from __future__ import annotations

"""SpiderFoot plug-in module: googlesafebrowsing."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googlesafebrowsing
# Purpose:      SpiderFoot plug-in to check if the URL is included on any of the
#               Google Safe Browsing lists
#
# Author:      Filip Aleksić <faleksicdev@gmail.com>
#
# Created:     2020-08-18
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
from urllib.parse import urlencode

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_googlesafebrowsing(SpiderFootAsyncPlugin):

    """Check if the URL is included on any of the Safe Browsing lists."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Google SafeBrowsing', 'https://developers.google.com/safe-browsing/reference', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        "name": "Google SafeBrowsing",
        "summary": "Check if the URL is included on any of the Safe Browsing lists. Free for non-commercial use only.",
        "dataSource": {
            "website": "https://developers.google.com/safe-browsing/reference",
            "model": "FREE_AUTH_UNLIMITED",
            "references": [
                "https://developers.google.com/safe-browsing/reference/rest/v5/urls/search"
            ],
            "apiKeyInstructions": [
                "The key is free, but Google allows the Safe Browsing API for non-commercial use only (commercial use needs Google's Web Risk API, which this module does not use)",
                "Visit https://console.developers.google.com/",
                "Register a free Google account or sign in",
                "Create or select existing Google Developer Console project",
                "Go to the Cloud Console API Library https://console.cloud.google.com/apis/library",
                "From the projects list, select the project you want to use",
                "In the API Library select 'Safe Browsing APIs'",
                "On the API page, click ENABLE",
                "Navigate to the APIs & Services→Credentials panel in Cloud Console",
                "Select Create credentials, then select API key from the dropdown menu",
                "The API key created dialog box displays your newly created key",
            ],
            "favIcon": "https://www.gstatic.com/devrel-devsite/prod/v1241c04ebcb2127897d6c18221acbd64e7ed5c46e5217fd83dd808e592c47bf6/developers/images/favicon.png",
            "logo": "https://developers.google.com/safe-browsing/images/SafeBrowsing_Icon.png",
            "description": "The Safe Browsing API (v5) lets your client applications check URLs "
            "against Google's constantly updated lists of unsafe web resources. "
            "Any URL found on a Safe Browsing list is considered unsafe.",
        },
    }

    opts = {"api_key": ""}

    optdescs = {
        "api_key": "Google Safe Browsing API key.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    SEARCH = "https://safebrowsing.googleapis.com/v5/urls:search"

    def _search_url(self, address: str, key: str) -> str:
        # alt=json: v5 answers in protocol buffers unless JSON is asked for
        return f"{self.SEARCH}?{urlencode({'urls': address, 'alt': 'json', 'key': key})}"

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address."""
        return http_check(self, self._search_url("http://example.com/", opt(self, "api_key")),
                          service="Google Safe Browsing", refused_codes=("400", "401", "403"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "INTERNET_NAME",
            "IP_ADDRESS",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_IPADDR",
            "CO_HOSTED_SITE",
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
            "RAW_RIR_DATA",
        ]

    def query(self, qry: str) -> list | None:
        """The threats Safe Browsing lists for a host name or address; None when there are none or it was not checked."""
        host = f"[{qry}]" if ":" in qry else qry
        res = self.fetch_url(
            self._search_url(f"http://{host}/", self.opts["api_key"]),
            timeout=self.opts["_fetchtimeout"],
            useragent=self.opts["_useragent"],
        ) or {}
        code = str(res.get("code") or "")

        if code != "200":
            reason = {"400": "refused the request (check the API key)", "401": "refused the API key",
                      "403": "refused the API key (is the Safe Browsing API enabled for it?)",
                      "429": "says the rate limit is reached"}.get(code, f"answered HTTP {code or 'nothing'}")
            self.error(f"Google Safe Browsing {reason}; {qry} was not checked.")
            self.errorState = True
            return None

        try:
            threats = json.loads(res.get("content") or "{}").get("threats") or []
        except (ValueError, AttributeError) as e:
            self.error(f"Error reading the Google Safe Browsing answer, {qry} was not checked: {e}")
            return None

        if not threats:
            self.info("No Google Safe Browsing matches found for " + qry)
            return None
        return threats

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                "You enabled sfp_googlesafebrowsing but did not set an API key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        evtType = ""
        if eventName in ["IP_ADDRESS", "AFFILIATE_IPADDR"]:
            if eventName == "IP_ADDRESS":
                evtType = "MALICIOUS_IPADDR"
            else:
                evtType = "MALICIOUS_AFFILIATE_IPADDR"

        if eventName in ["INTERNET_NAME", "CO_HOSTED_SITE", "AFFILIATE_INTERNET_NAME"]:
            if eventName == "INTERNET_NAME":
                evtType = "MALICIOUS_INTERNET_NAME"
            if eventName == "AFFILIATE_INTERNET_NAME":
                evtType = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            if eventName == "CO_HOSTED_SITE":
                evtType = "MALICIOUS_COHOST"

        rec = self.query(eventData)

        if rec is None:
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", str(rec), self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(
            evtType, "Google SafeBrowsing [" +
            eventData + "]", self.__name__, event
        )
        self.notifyListeners(evt)


# End of sfp_googlesafebrowsing class
