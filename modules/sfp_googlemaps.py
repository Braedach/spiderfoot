from __future__ import annotations

"""SpiderFoot plug-in module: googlemaps."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googlemaps
# Purpose:      SpiderFoot plug-in to identify historical certificates for a domain
#               from googlemaps.sh, and from this identify hostnames.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     18/03/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)

API = "https://geocode.googleapis.com/v4/geocode/address/"


class sfp_googlemaps(SpiderFootAsyncPlugin):

    """Identifies potential physical addresses and latitude/longitude coordinates."""

    module_type = ModuleType(
        category=Category.REAL_WORLD,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Google Maps', 'https://cloud.google.com/maps-platform/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Google Maps",
        'summary': "Identifies potential physical addresses and latitude/longitude coordinates.",
        'dataSource': {
            'website': "https://cloud.google.com/maps-platform/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://developers.google.com/maps/documentation/?_ga=2.135220017.1220421370.1587340370-900596925.1587340370"
            ],
            'apiKeyInstructions': [
                "Open the [Google Cloud console](https://console.cloud.google.com/) and create or choose a project",
                "Set up billing for the project; Google requires it, though the first 10,000 requests a month are free "
                "(then US$5 per 1,000, as listed in December 2026)",
                "Enable the Geocoding API for the project",
                "Create an API key under [Credentials](https://console.cloud.google.com/apis/credentials) and restrict "
                "it to the Geocoding API",
                "Enter the key here",
            ],
            'favIcon': "https://www.gstatic.com/devrel-devsite/prod/v2210deb8920cd4a55bd580441aa58e7853afc04b39a9d9ac4198e1cd7fbe04ef/cloud/images/favicons/onecloud/favicon.ico",
            'logo': "https://www.gstatic.com/devrel-devsite/prod/v2210deb8920cd4a55bd580441aa58e7853afc04b39a9d9ac4198e1cd7fbe04ef/cloud/images/cloud-logo.svg",
            'description': "Explore where real-world insights and immersive location experiences can take your business.\n"
            "Build with reliable, comprehensive data for over 200 countries and territories.\n"
            "has been done here. If line breaks are needed for breaking up\n"
            "Scale confidently, backed by our infrastructure.",
        }
    }

    opts = {
        "api_key": ""
    }
    optdescs = {
        "api_key": "Google Cloud API key with the Geocoding API enabled. The Google Cloud project needs billing set up."
    }
    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one geocoding request (uses one request of the free allowance)."""
        # The address is fixed and valid, so a 400 here means the key
        return http_check(self, API + quote("Sydney Opera House"), headers={"X-Goog-Api-Key": opt(self, "api_key")},
                          service="Google Maps", spends_quota=True, refused_codes=("400", "401", "403"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['DOMAIN_NAME', 'PHYSICAL_ADDRESS']

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["PHYSICAL_ADDRESS", "PHYSICAL_COORDINATES", "RAW_RIR_DATA"]

    def query(self, address: str) -> dict | None:
        """Query the data source."""
        # A "/" would split the address into path segments
        res = self.fetch_url(
            API + quote(address.replace("/", " "), safe=""),
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            headers={"X-Goog-Api-Key": self.opts['api_key']}
        )

        code = str(res.get('code'))
        if code in ("401", "403", "429"):
            self.error(f"Google Geocoding refused the request (HTTP {code}). Check the API key and its quota.")
            self.errorState = True
            return None

        if code != "200" or res['content'] is None:
            self.info(f"No location info found for {address}")
            return None

        return res

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API key!"
            )
            self.errorState = True
            return

        res = self.query(eventData)

        if not res or not res['content']:
            self.debug(f"No information found for {eventData}")
            return

        evt = SpiderFootEvent(
            "RAW_RIR_DATA",
            res['content'],
            self.__name__,
            event
        )
        self.notifyListeners(evt)

        try:
            data = json.loads(res['content'])['results'][0]
        except Exception as e:
            self.debug(f"No usable result: {e}")
            return

        if srcModuleName == "sfp_googlemaps":
            return

        location = data.get('location') or {}
        lat = location.get('latitude')
        lng = location.get('longitude')
        if lat is not None and lng is not None:
            self.notifyListeners(SpiderFootEvent("PHYSICAL_COORDINATES", f"{lat},{lng}", self.__name__, event))

        if data.get('formattedAddress'):
            self.notifyListeners(SpiderFootEvent("PHYSICAL_ADDRESS", data['formattedAddress'], self.__name__, event))

# End of sfp_googlemaps class
