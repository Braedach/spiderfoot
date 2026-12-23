from __future__ import annotations

"""SpiderFoot plug-in module: ipstack."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ipstack
# Purpose:      SpiderFoot plug-in to identify the Geo-location of IP addresses
#               identified by other modules using ipstack.com.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     20/08/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt, apilayer_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_ipstack(SpiderFootAsyncPlugin):

    """Identifies the physical location of IP addresses identified using ipstack.com."""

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
        service=Service('ipstack', 'https://ipstack.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "ipstack",
        'summary': "Identifies the physical location of IP addresses identified using ipstack.com.",
        'dataSource': {
            'website': "https://ipstack.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://ipstack.com/documentation",
                "https://ipstack.com/faq"
            ],
            'apiKeyInstructions': [
                "Visit https://ipstack.com/product",
                "Click on 'Get Free API Key'",
                "Click on 'Dashboard'",
                "The API key is listed under 'Your API Access Key'"
            ],
            'favIcon': "https://ipstack.com/ipstack_images/ipstack_logo.svg",
            'logo': "https://ipstack.com/ipstack_images/ipstack_logo.svg",
            'description': "Locate and identify website visitors by IP address.\n"
            "ipstack offers one of the leading IP to geolocation APIS "
            "and global IP database services worldwide.",
        }
    }

    # Default options
    opts = {
        "api_key": ""
    }
    optdescs = {
        "api_key": "Ipstack.com API key."
    }
    results = None
    errorState = False
    plain_http = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.plain_http = False
        self.results = self.tempStorage()
        self.errorState = False
    def _lookup(self, address: str, key: str, **fetch) -> dict | None:
        """One ipstack request, over HTTPS. Free plans may not include HTTPS (error 105); only then plain HTTP."""
        path = f"api.ipstack.com/{quote(address, safe=':')}?access_key={quote(key, safe='')}"
        fetch.setdefault("useragent", self.opts.get("_useragent", "SpiderFoot"))
        if not self.plain_http:
            res = self.fetch_url("https://" + path, **fetch)
            if "https_access_restricted" not in str((res or {}).get("content") or ""):
                return res
            self.plain_http = True
            self.info("Your ipstack plan does not include HTTPS: using plain HTTP, so the API key travels unencrypted.")
        return self.fetch_url("http://" + path, **fetch)

    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address (uses one request of the monthly quota)."""
        path = f"api.ipstack.com/8.8.8.8?access_key={quote(opt(self, 'api_key'), safe='')}"

        def check(url):
            return http_check(self, url, service="ipstack", spends_quota=True, judge=apilayer_judge("ipstack"))

        result = check("https://" + path)
        if result.status == "ok":
            return result
        # a free plan without HTTPS is not a bad key: ask again the way the scan will
        res = self.fetch_url("https://" + path, timeout=20, use_cache=False)
        if "https_access_restricted" in str((res or {}).get("content") or ""):
            return check("http://" + path)
        return result

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['IP_ADDRESS']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["GEOINFO"]

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_ipstack but did not set an API key!")
            self.errorState = True
            return

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        res = self._lookup(eventData, self.opts['api_key'], timeout=self.opts['_fetchtimeout'])
        if not res or not res.get('content'):
            self.info("No GeoIP info found for " + eventData)
            return

        try:
            hostip = json_object(res['content'])
            if 'success' in hostip and hostip['success'] is False:
                self.error(
                    "Invalid ipstack.com API key or usage limits exceeded.")
                self.errorState = True
                return
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return

        geoinfo = hostip.get('country_name')
        if geoinfo:
            self.info(f"Found GeoIP for {eventData}: {geoinfo}")
            evt = SpiderFootEvent("GEOINFO", geoinfo, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_ipstack class
