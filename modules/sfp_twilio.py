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

from spiderfoot import SpiderFootEvent, phone_facts
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, no_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_twilio(SpiderFootAsyncPlugin):

    """Look up a phone number's current carrier, line type and caller name with Twilio Lookup."""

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
        'summary': "Look up a phone number with Twilio Lookup: the carrier it is on now (after any porting) and its line type, worldwide; the caller name for US numbers; and, when turned on, whether the line is active. Paid: Twilio charges for each data package asked for.",
        'dataSource': {
            'website': "https://www.twilio.com/",
            'model': "COMMERCIAL_ONLY",
            'references': [
                "https://www.twilio.com/docs/lookup/v2-api",
                "https://www.twilio.com/docs/lookup/v2-api/line-type-intelligence",
                "https://www.twilio.com/docs/lookup/v2-api/line-status",
                "https://www.twilio.com/blog/what-does-twilio-do"
            ],
            'apiKeyInstructions': [
                "Visit https://www.twilio.com",
                "Register an account. Twilio charges for each data package (line type intelligence, caller name, line status) asked for; the 'Test key' button is free",
                "Navigate to https://www.twilio.com/console",
                "The API key combination is listed under 'Account SID' and 'Auth Token'"
            ],
            'favIcon': "https://www.twilio.com/favicon.ico",
            'logo': "https://www.twilio.com/favicon.ico",
            'description': "Twilio is a cloud communications platform as a service company based in San Francisco, California. "
            "Twilio allows software developers to programmatically make and receive phone calls, "
            "send and receive text messages, and perform other communication functions using its web service APIs.",
        }
    }

    opts = {
        'api_key_account_sid': '',
        'api_key_auth_token': '',
        'line_type_intelligence': True,
        'caller_name': True,
        'line_status': False,
    }

    optdescs = {
        'api_key_account_sid': 'Twilio Account SID',
        'api_key_auth_token': 'Twilio Auth Token',
        'line_type_intelligence': "Ask for the carrier the number is on now (after any porting) and its line type "
                                  "(mobile, landline, fixed or non-fixed VoIP and so on). Works worldwide; Canadian "
                                  "numbers need Twilio's approval. Charged per lookup.",
        'caller_name': "Ask for the registered caller name and whether it is a business or a person. Twilio has caller "
                       "names only for US numbers, so it is asked only for numbers starting +1. Charged per lookup.",
        'line_status': "Ask whether the line is active, reachable, switched off or not assigned to anyone (Twilio public "
                       "beta, 140+ countries, not every network). Charged per lookup.",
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
        return ["COMPANY_NAME", "HUMAN_NAME", "PROVIDER_TELCO", "PHONE_NUMBER_TYPE", "DESCRIPTION_ABSTRACT",
                "RAW_RIR_DATA"]

    # What Twilio's line status values mean (https://www.twilio.com/docs/lookup/v2-api/line-status)
    _LINE_STATUS = {
        "active": "active on the mobile network (not necessarily reachable)",
        "reachable": "active, and the handset is connected and reachable",
        "unreachable": "active, but the handset is switched off or out of reach",
        "inactive": "not assigned to any subscriber, or invalid",
    }

    def _fields(self, number: str) -> list[str]:
        """The paid data packages to ask Twilio for, from the options. None at all is the free basic lookup."""
        fields = []
        if self.opts.get('line_type_intelligence', True):
            fields.append("line_type_intelligence")
        if self.opts.get('caller_name', True) and number.startswith("+1"):
            fields.append("caller_name")
        if self.opts.get('line_status', False):
            fields.append("line_status")
        return fields

    # When querying third parties, it's best to have a dedicated function
    # to do so and avoid putting it in handleEvent()
    def queryPhoneNumber(self, phoneNumber: str, fields: list[str] | None = None):

        """Query PhoneNumber."""
        token = (base64.b64encode(self.opts['api_key_account_sid'].encode(
            'utf8') + ":".encode('utf-8') + self.opts['api_key_auth_token'].encode('utf-8'))).decode('utf-8')

        headers = {
            'Accept': "application/json",
            'Authorization': "Basic " + token
        }

        url = f"https://lookups.twilio.com/v2/PhoneNumbers/{quote(phoneNumber, safe='')}"
        if fields:
            url += "?Fields=" + quote(",".join(fields), safe=",")

        res = self.fetch_url(
            url,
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

    @staticmethod
    def _package(data: dict, name: str) -> dict:
        """One data package of the answer, or {} when it is missing or carries an error code."""
        package = data.get(name)
        if not isinstance(package, dict) or package.get('error_code'):
            return {}
        return package

    def _emit(self, etype: str, value: str, source: SpiderFootEvent) -> None:
        self.notifyListeners(SpiderFootEvent(etype, value, self.__name__, source))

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

        number = phone_facts.e164(eventData)
        content = self.queryPhoneNumber(number, self._fields(number))

        if content is None:
            return

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            self.error("Failed to parse Twilio response as JSON")
            return

        if not isinstance(data, dict):
            return

        # Lookup v2 answers 200 for a number it does not know, with "valid": false
        if data.get('valid') is False:
            self.debug(f"Twilio says {eventData} is not a valid phone number.")
            return

        self._emit("RAW_RIR_DATA", json.dumps(data, indent=2), event)

        for name in ("line_type_intelligence", "caller_name", "line_status"):
            package = data.get(name)
            if isinstance(package, dict) and package.get('error_code'):
                self.info(f"Twilio gave no {name.replace('_', ' ')} for {eventData} (error {package.get('error_code')}).")

        lti = self._package(data, "line_type_intelligence")
        carrier = phone_facts.clean(lti.get('carrier_name'))
        if carrier:
            self._emit("PROVIDER_TELCO", carrier, event)
        line_type = phone_facts.line_type(lti.get('type'))
        if line_type:
            self._emit("PHONE_NUMBER_TYPE", line_type, event)

        cnam = self._package(data, "caller_name")
        caller = phone_facts.clean(cnam.get('caller_name'))
        if caller:
            # A consumer's caller name is a person's name; anything else is kept as an organisation, as before
            kind = str(cnam.get('caller_type') or "").upper()
            self._emit("HUMAN_NAME" if kind == "CONSUMER" else "COMPANY_NAME", caller, event)

        status = str(self._package(data, "line_status").get('status') or "").strip().lower()
        if status in self._LINE_STATUS:
            self._emit("DESCRIPTION_ABSTRACT",
                       f"Twilio line status for {number}: {status.capitalize()}, {self._LINE_STATUS[status]}.", event)

# End of sfp_twilio class
