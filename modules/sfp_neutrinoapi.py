# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_neutrinoapi
# Purpose:     SpiderFoot plug-in to search NeutrinoAPI for IP address info,
#              check IP address reputation, and search for phone location.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-11-30
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: neutrinoapi."""

import json

from spiderfoot import SpiderFootEvent, phone_facts
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, no_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_neutrinoapi(SpiderFootAsyncPlugin):

    """Search NeutrinoAPI for phone location information, IP address information, and host reputation."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('NeutrinoAPI', 'https://www.neutrinoapi.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "NeutrinoAPI",
        'summary': "Search NeutrinoAPI for a phone number's location, original network and line type, IP address information, and host reputation.",
        'dataSource': {
            'website': "https://www.neutrinoapi.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://www.neutrinoapi.com/api/api-basics/",
                "https://www.neutrinoapi.com/api/phone-validate/",
                "https://www.neutrinoapi.com/api/ip-info/",
                "https://www.neutrinoapi.com/api/ip-blocklist/",
                "https://www.neutrinoapi.com/api/host-reputation/",
            ],
            'apiKeyInstructions': [
                "Visit https://www.neutrinoapi.com/",
                "Sign up for a free account",
                "Click on 'My Account'",
                "The API key is listed under 'Master Key'"
            ],
            'favIcon': "https://www.neutrinoapi.com/favicon.png",
            'logo': "https://www.neutrinoapi.com/favicon.png",
            'description': "Neutrino API - The general-purpose API - Build smarter applications."
        }
    }

    # Default options
    # quota guard: this provider answers 402 when the paid credits or points are used up
    quota_codes = ("402", "429")

    opts = {
        'user_id': '',
        'api_key': '',
        'timeout': 30
    }

    # Option descriptions
    optdescs = {
        'user_id': "NeutrinoAPI user ID.",
        'api_key': "NeutrinoAPI API key.",
        'timeout': "Query timeout, in seconds."
    }

    results = None
    errorState = False

    # Initialize module and module options
    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.__dataSource__ = "NeutrinoAPI"
        self.results = self.tempStorage()
        self.errorState = False
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address (uses one request of the daily quota)."""
        from urllib.parse import quote, urlencode

        if not opt(self, "user_id"):
            return no_key("NeutrinoAPI needs the user ID as well as the key.")
        return http_check(self, "https://neutrinoapi.com/ip-info", method="POST", data=urlencode({"output-format": "json",
                          "ip": "8.8.8.8", "user-id": opt(self, "user_id"), "api-key": opt(self, "api_key")}),
                          headers={"Content-Type": "application/x-www-form-urlencoded"}, service="NeutrinoAPI", spends_quota=True,
                          limited_codes=("402", "429"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['IP_ADDRESS', 'IPV6_ADDRESS', 'PHONE_NUMBER']

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            'RAW_RIR_DATA',
            'BLACKLISTED_IPADDR',
            'MALICIOUS_IPADDR',
            'PROXY_HOST',
            'VPN_HOST',
            'TOR_EXIT_NODE',
            'GEOINFO',
            'PROVIDER_TELCO',
            'PHONE_NUMBER_TYPE',
        ]

    # Query the phone-validate REST API
    # https://www.neutrinoapi.com/api/phone-validate/
    def queryPhoneValidate(self, qry: str) -> dict:
        """Query PhoneValidate."""
        res = self.fetch_url(
            'https://neutrinoapi.com/phone-validate',
            postData={"output-format": "json", "number": qry,
                      "user-id": self.opts['user_id'], "api-key": self.opts['api_key']},
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent']
        )

        return self.parseApiResponse(res)

    # Query the ip-info REST API
    # https://www.neutrinoapi.com/api/ip-info/
    def queryIpInfo(self, qry: str) -> dict:
        """Query IpInfo."""
        res = self.fetch_url(
            "https://neutrinoapi.com/ip-info",
            postData={"output-format": "json", "ip": qry,
                      "user-id": self.opts['user_id'], "api-key": self.opts['api_key']},
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent']
        )

        return self.parseApiResponse(res)

    # Query the ip-blocklist REST API
    # https://www.neutrinoapi.com/api/ip-blocklist/
    def queryIpBlocklist(self, qry: str) -> dict:
        """Query IpBlocklist."""
        res = self.fetch_url(
            "https://neutrinoapi.com/ip-blocklist",
            postData={"output-format": "json", "ip": qry, "vpn-lookup": True,
                      "user-id": self.opts['user_id'], "api-key": self.opts['api_key']},
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent']
        )

        return self.parseApiResponse(res)

    # Query the host-reputation REST API
    # https://www.neutrinoapi.com/api/host-reputation/
    def queryHostReputation(self, qry: str) -> dict:
        """Query HostReputation."""
        res = self.fetch_url(
            "https://neutrinoapi.com/host-reputation",
            postData={"output-format": "json", "host": qry,
                      "user-id": self.opts['user_id'], "api-key": self.opts['api_key']},
            timeout=self.opts['timeout'],
            useragent=self.opts['_useragent']
        )

        return self.parseApiResponse(res)

    # Parse API response
    def parseApiResponse(self, res: dict) -> dict | None:
        """Parse ApiResponse."""
        if not res:
            self.error("No response from NeutrinoAPI.")
            return None

        if res['code'] == "403":
            self.error("Authentication failed")
            self.errorState = True
            return None

        if res['content'] is None:
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if res['code'] == "400":
            if data.get('api-error-msg'):
                self.error("Error: " + data.get('api-error-msg'))
                if "EXCEED" in data.get('api-error-msg'):
                    self.errorState = True
                    return None
            else:
                self.error("Error: HTTP 400")
            return None

        return data

    def handlePhone(self, event: SpiderFootEvent) -> None:
        """Report what phone-validate says about a number: location, carrier and line type."""
        data = self.queryPhoneValidate(phone_facts.e164(event.data))
        if not data:
            self.debug("No phone info results found for " + event.data)
            return

        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(data, indent=2), self.__name__, event))

        if data.get('valid') is False:
            self.debug(f"NeutrinoAPI says {event.data} is not a valid phone number.")
            return

        location = phone_facts.clean(data.get('location'))
        country = phone_facts.clean(data.get('country'))
        if location or country:
            place = ", ".join(p for p in dict.fromkeys((location, country)) if p)
            self.notifyListeners(SpiderFootEvent("GEOINFO", place, self.__name__, event))

        # The network the number's prefix was allocated to (not the current one when the number has been ported)
        network = phone_facts.clean(data.get('prefix-network'))
        if network:
            self.notifyListeners(SpiderFootEvent("PROVIDER_TELCO", network, self.__name__, event))

        line_type = phone_facts.line_type(data.get('type'))
        if not line_type and data.get('is-mobile') is True:
            line_type = "Mobile"
        if line_type:
            self.notifyListeners(SpiderFootEvent("PHONE_NUMBER_TYPE", line_type, self.__name__, event))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if self.opts['api_key'] == "":
            self.error(
                "You enabled sfp_neutrinoapi but did not set an API key!")
            self.errorState = True
            return

        if self.opts['user_id'] == "":
            self.error("You enabled sfp_neutrinoapi but did not set a user ID!")
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == 'PHONE_NUMBER':
            self.handlePhone(event)
            return

        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            data = self.queryIpInfo(eventData)
            # Always emit GEOINFO, even if data is None
            if data and data.get('city') is not None and data.get('region') is not None and data.get('country-code') is not None:
                location = data.get('city') + ', ' + data.get('region') + ', ' + data.get('country-code')
            else:
                location = ''
            evt = SpiderFootEvent(
                "GEOINFO", location, "sfp_neutrinoapi", event)
            self.notifyListeners(evt)
            # Always emit RAW_RIR_DATA, even if data is None
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", str(data) if data else '{}', "sfp_neutrinoapi", event)
            self.notifyListeners(evt)

            data = self.queryIpBlocklist(eventData)

            if data and data.get('is-listed'):
                evt = SpiderFootEvent(
                    "MALICIOUS_IPADDR", f"NeutrinoAPI - IP Blocklist [{eventData}]", "sfp_neutrinoapi", event)
                self.notifyListeners(evt)
                evt = SpiderFootEvent(
                    "BLACKLISTED_IPADDR", f"NeutrinoAPI - IP Blocklist [{eventData}]", "sfp_neutrinoapi", event)
                self.notifyListeners(evt)
                evt = SpiderFootEvent(
                    "RAW_RIR_DATA", str(data), "sfp_neutrinoapi", event)
                self.notifyListeners(evt)
                if data.get('is-proxy'):
                    evt = SpiderFootEvent(
                        "PROXY_HOST", eventData, "sfp_neutrinoapi", event)
                    self.notifyListeners(evt)
                if data.get('is-vpn'):
                    evt = SpiderFootEvent(
                        "VPN_HOST", eventData, "sfp_neutrinoapi", event)
                    self.notifyListeners(evt)
                if data.get('is-tor'):
                    evt = SpiderFootEvent(
                        "TOR_EXIT_NODE", eventData, "sfp_neutrinoapi", event)
                    self.notifyListeners(evt)
            data = self.queryHostReputation(eventData)
            if data and data.get('is-listed'):
                evt = SpiderFootEvent(
                    "MALICIOUS_IPADDR", f"NeutrinoAPI - Host Reputation [{eventData}]", "sfp_neutrinoapi", event)
                self.notifyListeners(evt)
                evt = SpiderFootEvent(
                    "BLACKLISTED_IPADDR", f"NeutrinoAPI - Host Reputation [{eventData}]", "sfp_neutrinoapi", event)
                self.notifyListeners(evt)
                evt = SpiderFootEvent(
                    "RAW_RIR_DATA", str(data), "sfp_neutrinoapi", event)
                self.notifyListeners(evt)
# End of sfp_neutrinoapi class
