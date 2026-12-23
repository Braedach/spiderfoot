from __future__ import annotations

"""SpiderFoot plug-in module: etherscan."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_etherscan
# Purpose:      SpiderFoot plug-in to look up a ethereum wallet's balance by
#               querying etherscan.io.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     26/01/2021
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt, etherscan_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_etherscan(SpiderFootAsyncPlugin):
    """SpiderFoot plugin for querying Etherscan API."""
    module_type = ModuleType(
        category=Category.PUBLIC_REGISTRIES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Etherscan', 'https://etherscan.io', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Etherscan",
        'summary': "Queries etherscan.io to find the balance of identified ethereum wallet addresses.",
        'dataSource': {
            'website': "https://etherscan.io",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://etherscan.io/apis"
            ],
            'apiKeyInstructions': [
                "Visit https://etherscan.io",
                "Register a free account",
                "Browse to https://etherscan.io/myapikey",
                "Click on Add beside API Key",
                "Your API Key will be listed under API Key Token",
            ],
            'favIcon': "https://etherscan.io/images/favicon3.ico",
            'logo': "https://etherscan.io/images/brandassets/etherscan-logo-circle.png",
            'description': "Etherscan allows you to explore and search the Ethereum blockchain "
            "for transactions, addresses, tokens, prices and other activities taking place on Ethereum (ETH)",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'pause': 1
    }

    # Option descriptions
    optdescs = {
        'api_key': "API Key for etherscan.io",
        'pause': "Number of seconds to wait between each API call."
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the price endpoint (no lookup of a target)."""
        from urllib.parse import quote, urlencode

        return http_check(self, f"https://api.etherscan.io/v2/api?chainid=1&module=stats&action=ethprice&apikey={quote(opt(self, 'api_key'), safe='')}",
                          service="Etherscan", judge=etherscan_judge("Etherscan"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "ETHEREUM_ADDRESS"
        ]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "ETHEREUM_BALANCE",
            "RAW_RIR_DATA"
        ]

    def query(self, qry: str) -> dict | None:
        """Query the data source."""
        queryString = f"https://api.etherscan.io/v2/api?chainid=1&module=account&action=balance&address={qry}&tag=latest&apikey={self.opts['api_key']}"
        # Wallet balance
        res = self.fetch_url(queryString,
                               timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'])

        time.sleep(self.opts['pause'])

        if res['content'] is None:
            self.info(f"No Etherscan data found for {qry}")
            return None

        try:
            return json_object(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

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
            self.error("You enabled sfp_etherscan but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        data = self.query(eventData)
        if data is None:
            self.info(f"No Etherscan data found for {eventData}")
            return

        # Value returned by etherscan was too large in comparison to actual wallet balance
        try:
            balance = float(data.get('result')) / 1000000000000000000
        except (TypeError, ValueError):
            # an error is reported in "result" (or "message") with status 0
            self.error(f"Etherscan gave no balance for {eventData}: {data.get('result') or data.get('message')}")
            return

        evt = SpiderFootEvent("ETHEREUM_BALANCE",
                              f"{str(balance)} ETH", self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_etherscan class
