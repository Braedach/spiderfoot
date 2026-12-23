from __future__ import annotations

"""SpiderFoot plug-in module: snov."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_snov
# Purpose:      Spiderfoot plugin to search Snov.IO API for emails
#               associated to target domain
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     16/05/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import time
import urllib.parse

from spiderfoot import SpiderFootEvent, SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt, no_key, refused
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_snov(SpiderFootAsyncPlugin):

    """Gather available email IDs from identified domains"""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key_client_id', 'api_key_client_secret',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Snov', 'https://snov.io/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Snov",
        'summary': "Gather available email IDs from identified domains",
        'dataSource': {
            'website': "https://snov.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://snov.io/api"
            ],
            'apiKeyInstructions': [
                "Visit https://snov.io",
                "Register a free account",
                "Navigate to https://app.snov.io/api-setting",
                "The API key combination is listed under 'API User ID' and 'API Secret'"
            ],
            'favIcon': "https://snov.io/img/favicon/favicon-96x96.png",
            'logo': "https://cdn.snov.io/img/common/icon-logo.svg?cf6b11aa56fa13f6c94c969282424cfc",
            'description': "Snov.io API allows to get a list of all emails from a particular domain, "
            "find email addresses by name and domain, verify emails, add prospects to a list, "
            "change a recipient's status and more.",
        }
    }

    opts = {
        'api_key_client_id': '',
        'api_key_client_secret': '',
        'max_pages': 10
    }

    # Option descriptions. Delete any options not applicable to this module.
    optdescs = {
        'api_key_client_id': "Snov.io API Client ID",
        'api_key_client_secret': "Snov.io API Client Secret",
        'max_pages': "Most pages of 50 addresses to fetch for a domain. Each page costs one Snov.io credit."
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    # What events is this module interested in for input
    # For a list of all events, check sfdb.py.
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the token request the module makes first (no credits used)."""
        from urllib.parse import quote, urlencode

        if not opt(self, "api_key_client_id") or not opt(self, "api_key_client_secret"):
            return no_key("Snov.io needs both the client ID and the client secret.")
        def judge(body):
            if isinstance(body, dict) and not body.get("access_token"):
                return refused("Snov.io", str(body.get("message") or body.get("error") or "no access token was given"))
            return None
        return http_check(self, "https://api.snov.io/v1/oauth/access_token", method="POST", data=urlencode({
                          "grant_type": "client_credentials", "client_id": opt(self, "api_key_client_id"),
                          "client_secret": opt(self, "api_key_client_secret")}),
                          headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
                          service="Snov.io", refused_codes=("400", "401", "403"), judge=judge)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "INTERNET_NAME"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "EMAILADDR",
            "EMAILADDR_GENERIC",
            "RAW_RIR_DATA",
        ]

    # Get Authentication token from Snov.IO API
    def queryAccessToken(self) -> str | None:
        """Query AccessToken."""
        params = {
            'grant_type': "client_credentials",
            'client_id': self.opts['api_key_client_id'],
            'client_secret': self.opts['api_key_client_secret']
        }

        headers = {
            'Accept': "application/json",
            'Content-Type': "application/x-www-form-urlencoded",
        }

        res = self.fetch_url(
            'https://api.snov.io/v1/oauth/access_token',
            postData=urllib.parse.urlencode(params),
            headers=headers,
            timeout=30,
            useragent=self.opts['_useragent']
        )

        if res['code'] != '200':
            self.error(
                "No access token received from snov.io for the provided Client ID and/or Client Secret")
            self.errorState = True
            return None
        try:
            # Extract access token from response
            content = res.get('content')
            accessToken = json_object(content).get('access_token')

            if accessToken is None:
                self.error(
                    "No access token received from snov.io for the provided Client ID and/or Client Secret")
                return None

            return str(accessToken)
        except Exception as e:
            self.error(
                "No access token received from snov.io for the provided Client ID and/or Client Secret")
            self.errorState = True
            return None

    # Snov.io prepares each search in the background: how often to ask whether it is ready, and the wait between
    POLLS = 15
    POLL_WAIT = 2

    def _call(self, url: str, accessToken: str, postData: str | None = None) -> dict | None:
        """One API call. None when it failed (the reason is logged)."""
        headers = {
            'Accept': "application/json",
            'Authorization': f"Bearer {accessToken}",
        }
        if postData is not None:
            headers['Content-Type'] = "application/x-www-form-urlencoded"
        res = self.fetch_url(url, postData=postData, headers=headers, timeout=30, useragent=self.opts['_useragent'])
        # 202 is "accepted, still working"
        if not res or str(res.get('code')) not in ('200', '201', '202'):
            self.error(f"Snov.io answered HTTP {(res or {}).get('code') or 'none'}; addresses for this domain are "
                       "incomplete")
            return None
        try:
            return json_object(res['content'])
        except ValueError as e:
            self.error(f"Snov.io sent a reply that can't be read: {e}")
            return None

    def queryDomainName(self, qry: str, accessToken: str, after: str = "") -> dict | None:
        """One page (up to 50) of the email addresses Snov.io knows for a domain. `after` is the previous page's "next"."""
        params = {'domain': qry.encode('raw_unicode_escape').decode("ascii", errors='replace')}
        if after:
            params['next'] = after
        started = self._call('https://api.snov.io/v2/domain-search/domain-emails/start', accessToken,
                             urllib.parse.urlencode(params))
        task = ((started or {}).get('meta') or {}).get('task_hash')
        if not task:
            return None

        url = 'https://api.snov.io/v2/domain-search/domain-emails/result/' + urllib.parse.quote(str(task), safe='')
        for _ in range(self.POLLS):
            if self.checkForStop():
                return None
            page = self._call(url, accessToken)
            if page is None or page.get('status') == 'completed':
                return page
            time.sleep(self.POLL_WAIT)
        self.error(f"Snov.io did not finish the search for {qry} in time")
        return None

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
        if self.opts['api_key_client_id'] == "" or self.opts['api_key_client_secret'] == "":
            self.error(
                "You enabled sfp_snov but did not set a Client ID and/or Client Secret")
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        # Get access token from Snov IO API
        accessToken = self.queryAccessToken()
        if accessToken is None or accessToken == '':
            self.error(
                "No access token received from snov.io for the provided Client ID and/or Client Secret")
            self.errorState = True
            return

        after = ""
        for _ in range(int(self.opts['max_pages'])):
            if self.checkForStop():
                return

            page = self.queryDomainName(eventData, accessToken, after)
            if not page or not page.get('data'):
                break

            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", str(page), self.__name__, event))

            for record in page['data']:
                email = str((record or {}).get('email') or '')
                if not email or email in self.results or not SpiderFootHelpers.validEmail(email):
                    continue
                self.results[email] = True

                if email.split("@")[0] in self.opts['_genericusers'].split(","):
                    evttype = "EMAILADDR_GENERIC"
                else:
                    evttype = "EMAILADDR"
                self.notifyListeners(SpiderFootEvent(evttype, email, self.__name__, event))

            after = str((page.get('meta') or {}).get('next') or '')
            if not after:
                break

# End of sfp_snov class
