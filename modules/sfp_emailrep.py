from __future__ import annotations

"""SpiderFoot plug-in module: emailrep."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_emailrep
# Purpose:      Searches EmailRep.io for email address reputation.
#
# Author:      <bcoles[at]gmail[.]com>
#
# Created:     2019-08-07
# Copyright:   (c) bcoles 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_emailrep(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to search EmailRep.io for email address reputation."""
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
        service=Service('EmailRep', 'https://emailrep.io/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "EmailRep",
        'summary': "Search EmailRep.io for email address reputation.",
        'useCases': ['Footprint', 'Investigate'],
        'dataSource': {
            'website': "https://emailrep.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.emailrep.io/"
            ],
            'apiKeyInstructions': [
                "Visit https://emailrep.io/free",
                "Request a free API Key",
                "The API key will be sent to registered email account on approval"
            ],
            'favIcon': "https://emailrep.io/assets/img/favicon.png",
            'logo': "https://emailrep.io/assets/img/logo-light.png",
            'description': "Illuminate the \"reputation\" behind an email address.\n"
            "EmailRep uses hundreds of factors like domain age, traffic rankings, "
            "presence on social media sites, professional networking sites, personal connections, "
            "public records, deliverability, data breaches, dark web credential leaks, "
            "phishing emails, threat actor emails, and more to answer these types of questions.",
        }
    }

    opts = {
        'api_key': '',
    }

    optdescs = {
        'api_key': 'EmailRep API key.',
    }

    results = None
    errorState = False
    errorWarned = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address (uses quota)."""
        return http_check(self, "https://emailrep.io/bill@microsoft.com", headers={"Key": opt(self, "api_key"),
                          "Accept": "application/json", "User-Agent": "SpiderFoot"}, service="EmailRep", spends_quota=True)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['EMAILADDR']

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ['RAW_RIR_DATA', 'EMAILADDR_COMPROMISED', 'MALICIOUS_EMAILADDR']

    # https://emailrep.io/docs/
    def query(self, qry: str) -> dict | None:
        """Query the data source."""
        headers = {
            'Accept': "application/json"
        }

        if self.opts['api_key'] != '':
            headers['Key'] = self.opts['api_key']

        res = self.fetch_url(
            'https://emailrep.io/' + qry,
            headers=headers,
            useragent='SpiderFoot',
            timeout=self.opts['_fetchtimeout']
        )

        # Documentation does not indicate rate limit threshold (50 queries/day)
        time.sleep(1)

        if res['content'] is None:
            return None

        if res['code'] == '400':
            self.error('API error: Bad request')
            self.errorState = True
            return None

        if res['code'] == '401':
            self.error('API error: Invalid API key')
            self.errorState = True
            return None

        if res['code'] == '429':
            self.error('API error: Too Many Requests')
            self.errorState = True
            return None

        if res['code'] != '200':
            self.error('Unexpected reply from EmailRep.io: ' + res['code'])
            self.errorState = True
            return None

        try:
            return json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts['api_key'] == '' and not self.errorWarned:
            self.error(
                "Warning: You enabled sfp_emailrep but did not set an API key! Queries will be rate limited.")
            self.errorWarned = True

        res = self.query(eventData)

        if res is None:
            return

        details = res.get('details')

        if not details:
            return

        credentials_leaked = details.get('credentials_leaked')
        if credentials_leaked:
            evt = SpiderFootEvent('EMAILADDR_COMPROMISED',
                                  eventData + " [Unknown]", self.__name__, event)
            self.notifyListeners(evt)

        malicious_activity = details.get('malicious_activity')
        if malicious_activity:
            evt = SpiderFootEvent(
                'MALICIOUS_EMAILADDR', 'EmailRep [' + eventData + ']', self.__name__, event)
            self.notifyListeners(evt)

        if malicious_activity or credentials_leaked:
            evt = SpiderFootEvent(
                'RAW_RIR_DATA', str(res), self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_emailrep class
