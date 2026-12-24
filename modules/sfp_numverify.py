from __future__ import annotations

"""SpiderFoot plug-in module: numverify."""

# -------------------------------------------------------------------------------
# Name:        sfp_numverify
# Purpose:     SpiderFoot plug-in to search numverify.com API for a phone number
#              and retrieve location and carrier information.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2019-05-25
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, phone_facts
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, apilayer_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_numverify(SpiderFootAsyncPlugin):

    """Lookup phone number location and carrier information from numverify.com."""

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
        service=Service('numverify', 'http://numverify.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "numverify",
        'summary': "Look up a phone number's location, original carrier and line type (mobile, landline, toll free and so on) from numverify.com.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'scans',
                'reason': "Carrier, line type and region of a phone number.",
                'plan': "Free: 100 requests a month.",
            },
            'website': "http://numverify.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://numverify.com/documentation",
                "https://numverify.com/faq"
            ],
            'apiKeyInstructions': [
                "Visit https://numverify.com",
                "Sign up for a free account",
                "Navigate to https://numverify.com/dashboard",
                "The API key is listed under 'Your API Access Key'"
            ],
            'favIcon': "https://numverify.com/images/icons/numverify_shortcut_icon.ico",
            'logo': "https://numverify.com/images/logos/numverify_header.png",
            'description': "Global Phone Number Validation & Lookup JSON API.\n"
            "NumVerify offers a full-featured yet simple RESTful JSON API for "
            "national and international phone number validation and information lookup for a total of 232 countries around the world.\n"
            "Requested numbers are processed in real-time, cross-checked with the latest international numbering plan databases "
            "and returned in handy JSON format enriched with useful carrier, geographical location and line type data.",
        }
    }

    # Default options
    opts = {
        'api_key': ''
    }

    # Option descriptions
    optdescs = {
        'api_key': 'numverify API key.'
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one validation of a fixed number (uses one request of the monthly quota)."""
        from urllib.parse import quote, urlencode

        return http_check(self, "http://apilayer.net/api/validate?" + urlencode({"access_key": opt(self, "api_key"),
                          "number": "14158586273"}), service="numverify", spends_quota=True, judge=apilayer_judge("numverify"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['PHONE_NUMBER']

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ['RAW_RIR_DATA', 'GEOINFO', 'PROVIDER_TELCO', 'PHONE_NUMBER_TYPE']

    # numverify answers HTTP 200 for every error and gives the reason in the body
    _FATAL_ERRORS = {
        101: "invalid API key",
        102: "user account deactivated",
        104: "monthly usage limit reached",
    }

    # Query numverify API for the specified phone number
    # https://numverify.com/documentation
    def query(self, qry: str) -> dict | None:
        """Query the data source."""
        params = {
            'number': phone_facts.e164(qry).lstrip('+'),
            'country_code': '',
            'format': '0',  # set to "1" for prettified debug output
            'access_key': self.opts['api_key']
        }

        # Free API does not support HTTPS for no adequately explained reason
        res = self.fetch_url("http://apilayer.net/api/validate?" + urllib.parse.urlencode(params),
                               timeout=self.opts['_fetchtimeout'],
                               useragent=self.opts['_useragent'])

        time.sleep(1)

        if res['content'] is None:
            self.debug('No response from apilayer.net')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if not isinstance(data, dict):
            return None

        error = data.get('error')
        if error:
            code = error.get('code') if isinstance(error, dict) else None
            info = (error.get('info') or error.get('type')) if isinstance(error, dict) else error
            if code in self._FATAL_ERRORS:
                self.error(f"numverify API error: {self._FATAL_ERRORS[code]}")
                self.errorState = True
            else:
                self.error(f"numverify API error: {info}")
            return None

        return data

    # numverify's line types, in the Phone Number Extractor's words
    _LINE_TYPES = {
        "special_services": "Special services",
        "toll_free": "Toll free",
        "premium_rate": "Premium rate",
        "paging": "Pager",
    }

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if self.opts['api_key'] == "":
            self.error("You enabled sfp_numverify but did not set an API key!")
            self.errorState = True
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        data = self.query(eventData)

        if data is None:
            self.debug("No phone information found for " + eventData)
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", json.dumps(data, indent=2), self.__name__, event)
        self.notifyListeners(evt)

        if data.get('valid') is False:
            self.debug(f"numverify says {eventData} is not a valid phone number.")
            return

        country_code = phone_facts.clean(data.get('country_code'))
        if country_code:
            country = phone_facts.clean(data.get('country_name')) or \
                SpiderFootHelpers.countryNameFromCountryCode(country_code)
            location = ', '.join(
                [_f for _f in [phone_facts.clean(data.get('location')), country] if _f])
            evt = SpiderFootEvent("GEOINFO", location, self.__name__, event)
            self.notifyListeners(evt)
        else:
            self.debug("No location information found for " + eventData)

        carrier = phone_facts.clean(data.get('carrier'))
        if carrier:
            evt = SpiderFootEvent("PROVIDER_TELCO", carrier, self.__name__, event)
            self.notifyListeners(evt)
        else:
            self.debug("No carrier information found for " + eventData)

        raw_type = phone_facts.clean(data.get('line_type'))
        line_type = self._LINE_TYPES.get(raw_type) if raw_type else None
        line_type = line_type or phone_facts.line_type(raw_type)
        if line_type:
            evt = SpiderFootEvent("PHONE_NUMBER_TYPE", line_type, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_numverify class
