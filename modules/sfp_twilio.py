from __future__ import annotations

"""SpiderFoot plug-in module: twilio."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_twilio
# Purpose:      Extract data from phone numbers.
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     14/06/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import base64
import json
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, no_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_twilio(SpiderFootAsyncPlugin):

    """Look up a phone number's caller name with Twilio. Paid: Twilio charges for each lookup."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key_account_sid', 'api_key_auth_token',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Twilio', 'https://www.twilio.com/', ReachOut.ONE, Cost.PAID),
    )

    meta = {
        'name': "Twilio",
        'summary': "Look up a phone number's caller name with Twilio. Paid: Twilio charges for each lookup.",
        'dataSource': {
            'website': "https://www.twilio.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://www.twilio.com/docs/all",
                "https://www.twilio.com/blog/what-does-twilio-do"
            ],
            'apiKeyInstructions': [
                "Visit https://www.twilio.com",
                "Register an account. Twilio charges for each caller name lookup (US numbers only); the 'Test key' button is free",
                "Navigate to https://www.twilio.com/console",
                "The API key combination is listed under 'Account SID' and 'Auth Token'"
            ],
            'favIcon': "https://www.datasource.com/favicon.ico",
            'logo': "https://www.datasource.com/logo.gif",
            'description': "Twilio is a cloud communications platform as a service company based in San Francisco, California. "
            "Twilio allows software developers to programmatically make and receive phone calls, "
            "send and receive text messages, and perform other communication functions using its web service APIs.",
        }
    }

    opts = {
        'api_key_account_sid': '',
        'api_key_auth_token': ''
    }

    optdescs = {
        'api_key_account_sid': 'Twilio Account SID',
        'api_key_auth_token': 'Twilio Auth Token'
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account endpoint (no lookups charged)."""
        from base64 import b64encode

        sid, token = opt(self, "api_key_account_sid"), opt(self, "api_key_auth_token")
        if not sid or not token:
            return no_key("Twilio needs both the Account SID and the Auth Token.")
        auth = b64encode(f"{sid}:{token}".encode()).decode()
        return http_check(self, f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json", headers={"Authorization": f"Basic {auth}"},
                          service="Twilio", refused_codes=("401", "403", "404"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["PHONE_NUMBER"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["COMPANY_NAME", "RAW_RIR_DATA"]

    # When querying third parties, it's best to have a dedicated function
    # to do so and avoid putting it in handleEvent()
    def queryPhoneNumber(self, phoneNumber: str):

        """Query PhoneNumber."""
        token = (base64.b64encode(self.opts['api_key_account_sid'].encode(
            'utf8') + ":".encode('utf-8') + self.opts['api_key_auth_token'].encode('utf-8'))).decode('utf-8')

        headers = {
            'Accept': "application/json",
            'Authorization': "Basic " + token
        }

        res = self.fetch_url(
            f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(phoneNumber, safe='')}?Fields=caller_name",
            headers=headers,
            timeout=15,
            useragent=self.opts['_useragent']
        )

        if res['code'] in ('401', '403'):
            self.error("Twilio refused the Account SID and Auth Token.")
            self.errorState = True
            return None

        if res['code'] == '400':
            self.error("Bad request.")
            return None

        if res['code'] == '404':
            self.debug("Phone number not found.")
            return None

        if res['code'] == '429':
            self.error("API usage limit reached.")
            return None

        if res['code'] == '503':
            self.error("Service unavailable.")
            return None

        if res['code'] != '200':
            self.error("Could not fetch data.")
            return None

        return res.get('content')

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Always check if the API key is set and complain if it isn't, then set
        # self.errorState to avoid this being a continual complaint during the scan.
        if self.opts['api_key_account_sid'] == "" or self.opts['api_key_auth_token'] == "":
            self.error(
                "You enabled sfp_twilio but did not set account sid/auth token")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        content = self.queryPhoneNumber(eventData)

        if content is None:
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            self.error("Failed to parse Twilio response as JSON")
            return

        # Lookup v2 answers 200 for a number it does not know, with "valid": false
        if data.get('valid') is False:
            self.debug(f"Twilio says {eventData} is not a valid phone number.")
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
        self.notifyListeners(evt)

        callerName = data.get('caller_name')
        if callerName:
            callerName = callerName.get('caller_name')

        if callerName:
            evt = SpiderFootEvent(
                "COMPANY_NAME", callerName, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_twilio class
