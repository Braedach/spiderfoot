from __future__ import annotations

"""SpiderFoot plug-in module: ipapico."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_ipapico
# Purpose:     SpiderFoot plug-in to identify the Geo-location of IP addresses
#              identified by other modules using ipapi.co
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     02/02/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_ipapico(SpiderFootAsyncPlugin):

    """Queries ipapi.co to identify geolocation of IP Addresses using ipapi.co API"""

    module_type = ModuleType(
        category=Category.REAL_WORLD,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('ipapi.co', 'https://ipapi.co/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "ipapi.co",
        'summary': "Queries ipapi.co to identify geolocation of IP Addresses using ipapi.co API",
        'dataSource': {
            'website': "https://ipapi.co/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://ipapi.co/api/"
            ],
            'favIcon': "https://ipapi.co/static/images/favicon.b64f1de785e1.ico",
            'logo': "https://ipapi.co/static/images/favicon.34f0ec468301.png",
            'description': "Powerful & Simple REST API for IP Address Geolocation."
            "ipapi.co provides a REST API to find the location of an IP address.",
        }
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "GEOINFO",
            "RAW_RIR_DATA"
        ]

    def query(self, qry: str) -> dict | None:
        """Query the data source."""
        queryString = f"https://ipapi.co/{qry}/json/"

        res = self.fetch_url(queryString,
                               timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'])
        time.sleep(1.5)

        # It answers every request with JSON, also for an address it knows nothing about: anything else is no answer
        try:
            data = json_object(res['content'])
        except Exception:
            data = None
        if not data:
            self.info(f"ipapi.co gave an empty or unreadable answer for {qry} (HTTP {res['code'] or 'none'}).")
            self.handleLater()
            return None
        if data.get('error'):
            self.info(f"ipapi.co: {data.get('reason') or data.get('message') or 'error'} ({qry})")
            if "limit" in str(data.get('reason') or data.get('message')).lower():
                self.handleLater("rate-limited")
            return None
        return data

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)

        if data is None:
            self.info("No results returned from ipapi.co")
            return

        if data.get('country'):
            location = ', '.join(filter(None, [data.get('city'), data.get('region'), data.get(
                'region_code'), data.get('country_name'), data.get('country')]))
            evt = SpiderFootEvent('GEOINFO', location, self.__name__, event)
            self.notifyListeners(evt)

            evt = SpiderFootEvent(
                'RAW_RIR_DATA', str(data), self.__name__, event)
            self.notifyListeners(evt)


# End of sfp_ipapico class
