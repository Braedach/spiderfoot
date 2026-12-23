from __future__ import annotations

"""SpiderFoot plug-in module: seon."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_seon
# Purpose:      Spiderfoot plugin to query seon.io to gather intelligence about
#               IP Addresses, email addresses, and phone numbers.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     08/02/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt, classify
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_seon(SpiderFootAsyncPlugin):

    """Queries seon.io to gather intelligence about IP Addresses, email addresses, and phone numbers"""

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
        service=Service('Seon', 'https://seon.io/', ReachOut.ONE, Cost.PAID),
    )

    meta = {
        'name': "Seon",
        'summary': "Queries seon.io to gather intelligence about IP Addresses, email addresses, and phone numbers",
        'dataSource': {
            'website': "https://seon.io/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://docs.seon.io/api-reference",
            ],
            'apiKeyInstructions': [
                "Visit https://seon.io/",
                "Register an account",
                "Visit https://docs.seon.io/api-reference",
                "Your API key is listed under 'License key'",
            ],
            'favIcon': "https://seon.io/assets/favicons/favicon-16x16.png",
            'logo': "https://seon.io/assets/favicons/apple-touch-icon-152.png",
            'description': "SEON Fraud Prevention tools help organisations reduce "
            "the costs and resources lost to fraud. Spot fake accounts, slash manual reviews and cut chargebacks now.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'fraud_threshold': 80,
    }

    # Option descriptions
    optdescs = {
        'api_key': "seon.io API Key",
        'fraud_threshold': 'Minimum fraud score for target to be marked as malicious (0-100)',
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address (uses quota)."""
        def judge(body):
            if isinstance(body, dict) and body.get("success") is False:
                return classify("SEON", str((body.get("error") or {}).get("message") if isinstance(body.get("error"), dict) else body.get("error") or "request failed"))
            return None
        return http_check(self, "https://api.seon.io/SeonRestService/ip-api/v1/8.8.8.8", headers={"X-API-KEY": opt(self, "api_key")},
                          service="SEON", spends_quota=True, judge=judge)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "EMAILADDR",
            "PHONE_NUMBER"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "GEOINFO",
            "MALICIOUS_IPADDR",
            "TCP_PORT_OPEN",
            "MALICIOUS_EMAILADDR",
            "EMAILADDR_DELIVERABLE",
            "EMAILADDR_UNDELIVERABLE",
            "EMAILADDR_COMPROMISED",
            "MALICIOUS_PHONE_NUMBER",
            "PROVIDER_TELCO",
            "PHONE_NUMBER_TYPE",
            "WEBSERVER_TECHNOLOGY",
            "RAW_RIR_DATA",
            "TOR_EXIT_NODE",
            "VPN_HOST",
            "PROXY_HOST",
            "EMAILADDR_DISPOSABLE",
            "PHYSICAL_COORDINATES",
        ]

    def query(self, qry: str, eventName: str) -> dict | None:
        """Query the data source."""
        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            queryString = f"https://api.seon.io/SeonRestService/ip-api/v1/{qry}"
            body = None
        elif eventName == "EMAILADDR":
            queryString = "https://api.seon.io/SeonRestService/email-api/v3"
            body = {"email": qry}
        else:
            queryString = "https://api.seon.io/SeonRestService/phone-api/v2"
            body = {"phone": qry}

        headers = {
            'Accept': "application/json",
            'X-API-KEY': self.opts['api_key']
        }
        if body:
            headers['Content-Type'] = "application/json"

        res = self.fetch_url(
            queryString,
            postData=json.dumps(body) if body else None,
            headers=headers,
            timeout=15,
            useragent=self.opts['_useragent']
        )

        if res['code'] == '429':
            self.error("You are being rate-limited by seon.io")
            return None

        if res['code'] != "200":
            self.error("Error retrieving search results from seon.io")
            return None

        if res['code'] == '404':
            self.error("API Endpoint not found")
            return None

        try:
            reply = json_object(res['content'])
        except json.JSONDecodeError as e:
            self.error(f"Error parsing JSON response from seon.io: {e}")
            return None
        if reply.get('success') is False:
            problem = reply.get('error') or {}
            self.error("SEON refused the lookup: "
                       + str(problem.get('message') or problem.get('code') if isinstance(problem, dict) else problem))
            return None
        return reply

    @staticmethod
    def _registrations(result: dict) -> str:
        """The kinds of site an address or number is registered on, such as "dating (1), social media (4)".

        SEON gives counts for each kind of site, and no longer names the sites."""
        found = []
        for group in ("personal", "business"):
            for kind, counts in ((result.get("account_aggregates") or {}).get(group) or {}).items():
                if isinstance(counts, dict) and counts.get("registered"):
                    found.append(f"{kind.replace('_', ' ')} ({counts['registered']})")
        return ", ".join(sorted(found))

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
            self.error("You enabled sfp_seon but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        def emit(event_type: str, data: str) -> None:
            self.notifyListeners(SpiderFootEvent(event_type, data, self.__name__, event))

        dataFound = False
        if eventName in ['IP_ADDRESS', 'IPV6_ADDRESS']:
            data = self.query(eventData, eventName)
            if data is None:
                return

            resultSet = data.get('data')
            if resultSet:
                if (resultSet.get('score') or 0) >= self.opts['fraud_threshold']:
                    maliciousDesc = f"SEON [{eventData}]\n - FRAUD SCORE: {resultSet.get('score')}"
                    evt = SpiderFootEvent(
                        "MALICIOUS_IPADDR", maliciousDesc, self.__name__, event)
                    self.notifyListeners(evt)
                    dataFound = True

                    if resultSet.get('tor'):
                        evt = SpiderFootEvent(
                            "WEBSERVER_TECHNOLOGY", f"Server is TOR node: {resultSet.get('tor')}", self.__name__, event)
                        self.notifyListeners(evt)

                        evt = SpiderFootEvent(
                            "TOR_EXIT_NODE", eventData, self.__name__, event)
                        self.notifyListeners(evt)

                    if resultSet.get('vpn'):
                        evt = SpiderFootEvent(
                            "WEBSERVER_TECHNOLOGY", f"Server is VPN: {resultSet.get('vpn')}", self.__name__, event)
                        self.notifyListeners(evt)

                        evt = SpiderFootEvent(
                            "VPN_HOST", eventData, self.__name__, event)
                        self.notifyListeners(evt)

                    if resultSet.get('web_proxy'):
                        evt = SpiderFootEvent(
                            "WEBSERVER_TECHNOLOGY", f"Server is Web Proxy: {resultSet.get('web_proxy')}", self.__name__, event)
                        self.notifyListeners(evt)

                        evt = SpiderFootEvent(
                            "PROXY_HOST", eventData, self.__name__, event)
                        self.notifyListeners(evt)

                    if resultSet.get('public_proxy'):
                        evt = SpiderFootEvent(
                            "WEBSERVER_TECHNOLOGY", f"Server is Public Proxy: {resultSet.get('public_proxy')}", self.__name__, event)
                        self.notifyListeners(evt)

                        evt = SpiderFootEvent(
                            "PROXY_HOST", eventData, self.__name__, event)
                        self.notifyListeners(evt)

                if resultSet.get('country'):
                    location = ', '.join(filter(None, [resultSet.get(
                        'city'), resultSet.get('state_prov'), resultSet.get('country')]))
                    evt = SpiderFootEvent(
                        'GEOINFO', location, self.__name__, event)
                    self.notifyListeners(evt)

                    evt = SpiderFootEvent(
                        'PHYSICAL_COORDINATES', f"{resultSet.get('latitude')}, {resultSet.get('longitude')}", self.__name__, event)
                    self.notifyListeners(evt)
                    dataFound = True

                if resultSet.get('open_ports'):
                    for port in resultSet.get('open_ports'):
                        evt = SpiderFootEvent(
                            'TCP_PORT_OPEN', f"{eventData}:{port}", self.__name__, event)
                        self.notifyListeners(evt)
                        dataFound = True

                if dataFound:
                    evt = SpiderFootEvent('RAW_RIR_DATA', str(
                        resultSet), self.__name__, event)
                    self.notifyListeners(evt)

        elif eventName == "EMAILADDR":
            data = self.query(eventData, eventName)
            if data is None:
                return

            resultSet = data.get('data')
            if resultSet:
                score = (resultSet.get('risk_scores') or {}).get('global_network_score') or 0
                if score >= self.opts['fraud_threshold']:
                    emit("MALICIOUS_EMAILADDR", f"SEON [{eventData}]\n - FRAUD SCORE: {score}")

                # deliverable is null when SEON could not find out
                deliverable = (resultSet.get('email_details') or {}).get('deliverable')
                if deliverable is not None:
                    emit("EMAILADDR_DELIVERABLE" if deliverable else "EMAILADDR_UNDELIVERABLE", eventData)

                if (resultSet.get('email_domain_details') or {}).get('disposable'):
                    emit("EMAILADDR_DISPOSABLE", eventData)

                registered = self._registrations(resultSet)
                if registered:
                    emit("RAW_RIR_DATA", f"SEON: {eventData} is registered on sites of these kinds: {registered}")

                for breach in (resultSet.get('breach_details') or {}).get('breaches') or []:
                    emit("EMAILADDR_COMPROMISED", f"{eventData} [{breach.get('name') or 'Unknown'}]")

                emit("RAW_RIR_DATA", str(resultSet))

        elif eventName == "PHONE_NUMBER":
            data = self.query(eventData, eventName)
            if data is None:
                return

            resultSet = data.get('data')
            if resultSet:
                score = (resultSet.get('risk_scores') or {}).get('global_network_score') or 0
                if score >= self.opts['fraud_threshold']:
                    emit("MALICIOUS_PHONE_NUMBER", f"SEON [{eventData}]\n - FRAUD SCORE: {score}")

                registered = self._registrations(resultSet)
                if registered:
                    emit("RAW_RIR_DATA", f"SEON: {eventData} is registered on sites of these kinds: {registered}")

                carrier = resultSet.get('provider_carrier_details') or {}
                if carrier.get('type'):
                    emit("PHONE_NUMBER_TYPE", str(carrier['type']))
                if carrier.get('carrier'):
                    emit("PROVIDER_TELCO", str(carrier['carrier']))

                emit("RAW_RIR_DATA", str(resultSet))

# End of sfp_seon class
