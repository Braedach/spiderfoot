# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:     sfp_fofa
# Purpose:   Search Fofa for domain, IP address, and other information.
#
# Author:    [Your Name]
#
# Created:   [Date]
# Copyright:  (c) [Your Name]
# Licence:   MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: fofa."""

import json
import time
import urllib.parse
import base64
from typing import Any
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, no_key, error_field_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_fofa(SpiderFootAsyncPlugin):
    """SpiderFoot plugin for querying Fofa API to look up domain, IP address, and other information."""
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
        service=Service('Fofa', 'https://fofa.info/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Fofa",
        'summary': "Look up domain, IP address, and other information from Fofa.",
        'dataSource': {
            'website': "https://fofa.info/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://en.fofa.info/api",
            ],
            'apiKeyInstructions': [
                "Visit https://fofa.info/user/register",
                "Register a free account",
                "Visit https://en.fofa.info/api",
                "Your API Key will be listed under 'API Key'.",
            ],
            'favIcon': "https://en.fofa.info/favicon.ico",
            'logo': "https://en.fofa.info/static/img/logo.png",
            'description': "Fofa is a search engine for Internet-connected devices and assets."
        }
    }

    opts = {
        "api_email": "",
        "api_key": "",
        "max_age_days": 30,  # limit results to the past X days.
    }

    optdescs = {
        "api_email": "Fofa API email.",
        "api_key": "Fofa API key.",
        "max_age_days": "Limit results to assets discovered within this many days.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """
        Setup plugin with SpiderFoot context and user options.
        :param sfc: SpiderFoot context
        :param userOpts: User-supplied options (dict)
        """
        if userOpts is None:
            userOpts = {}
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account endpoint (no query credits used)."""
        from urllib.parse import quote, urlencode

        if not opt(self, "api_email"):
            return no_key("FOFA needs the account e-mail as well as the key.")
        return http_check(self, "https://fofa.info/api/v1/info/my?" + urlencode({"email": opt(self, "api_email"),
                          "key": opt(self, "api_key")}), service="FOFA", judge=error_field_judge("FOFA"))

    def watchedEvents(self) -> list:
        """Return a list of event types this module watches."""
        return ["DOMAIN_NAME", "IP_ADDRESS", "IPV6_ADDRESS"]

    def producedEvents(self) -> list:
        """Return a list of event types this module produces."""
        return ["INTERNET_NAME", "DOMAIN_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "RAW_RIR_DATA",
                "AFFILIATE_INTERNET_NAME", "AFFILIATE_DOMAIN_NAME", "AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS"]

    def query(self, query: str) -> dict[str, Any] | None:
        """
        Query the Fofa API for the given search string.
        :param query: The search string (domain, IP, etc.)
        :return: Parsed JSON response or None
        """
        api_email = self.opts.get('api_email', '')
        api_key = self.opts.get('api_key', '')
        max_age_days = self.opts.get('max_age_days', 30)
        if not api_key or not api_email:
            self.error("You enabled sfp_fofa but did not set an API key or email!")
            self.errorState = True
            return None
        try:
            query_encoded = base64.b64encode(query.encode('utf-8')).decode('utf-8')
            params = urllib.parse.urlencode({
                'email': api_email,
                'key': api_key,
                'qbase64': query_encoded,
                'size': 100,
                'fields': 'host,ip,domain,ipv6',
                'time': f'-{max_age_days}d',
            })
            url = f"https://fofa.info/api/v1/search/all?{params}"
            res = self.fetch_url(
                url,
                useragent=self.opts.get('_useragent', 'SpiderFoot')
            )
            time.sleep(1)
            if not res:
                self.debug("No response from Fofa API endpoint")
                return None
            return self.parseApiResponse(res)
        except Exception as e:
            self.error(f"Exception during Fofa API query: {e}")
            return None

    def parseApiResponse(self, res: dict) -> dict[str, Any] | None:
        """
        Parse the Fofa API response.
        :param res: Response dict from fetchUrl
        :return: Parsed JSON or None
        """
        if not res:
            self.error("No response from Fofa API.")
            return None
        if res.get('code') != 200:
            errmsg = res.get('errmsg', 'Unknown error')
            self.error(f"Fofa API error: {errmsg}")
            self.errorState = True
            return None
        try:
            return json.loads(res.get('content', '{}'))
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """
        Handle incoming events, query Fofa, and emit results as SpiderFootEvents.
        :param event: SpiderFootEvent
        """
        if self.errorState:
            return

        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.debug(f"Received event, {eventName}, from {srcModuleName}")
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True
        if self.opts.get("api_key", "") == "" or self.opts.get("api_email", "") == "":
            self.error(f"You enabled {self.__class__.__name__} but did not set an API key or email!")
            self.errorState = True
            return
        if eventName not in self.watchedEvents():
            self.debug(f"Event {eventName} not in watched events, skipping.")
            return
        data = self.query(eventData)
        if not data or 'results' not in data:
            self.debug(f"No results from Fofa for {eventData}")
            return
        # Emit the raw data event
        self._emit_event("RAW_RIR_DATA", str(data), event)
        # Deduplicate emitted values
        emitted = set()
        results = data['results'] if isinstance(data['results'], list) else []
        for result in results:
            if not isinstance(result, dict):
                continue
            # FOFA searches its whole index for the text, so a row can be about someone else's host that mentions the target
            named = [str(result[key]) for key in ('host', 'domain') if result.get(key)]
            others = bool(named) and not any(self.isTargetsName(self._hostname(name)) for name in named)
            for key, event_type in [
                ('host', 'INTERNET_NAME'),
                ('domain', 'DOMAIN_NAME'),
                ('ip', 'IP_ADDRESS'),
                ('ipv6', 'IPV6_ADDRESS')
            ]:
                value = result.get(key)
                if others and value != eventData:
                    event_type = "AFFILIATE_IPADDR" if event_type == "IP_ADDRESS" else f"AFFILIATE_{event_type}"
                if value and (event_type, value) not in emitted:
                    self._emit_event(event_type, value, event)
                    emitted.add((event_type, value))

    @staticmethod
    def _hostname(value: str) -> str:
        """The name in FOFA's ``host`` field, which can have a scheme and a port."""
        return value.split("://")[-1].split("/")[0].split(":")[0]

    def _emit_event(self, event_type: str, data: str, parent_event: SpiderFootEvent):
        """
        Helper to emit a SpiderFootEvent with debug logging.
        :param event_type: The event type to emit
        :param data: The event data
        :param parent_event: The parent SpiderFootEvent
        """
        self.debug(f"Emitting event {event_type}: {data}")
        evt = SpiderFootEvent(event_type, data, self.__class__.__name__, parent_event)
        self.notifyListeners(evt)
