from __future__ import annotations

"""SpiderFoot plug-in module: opencorporates."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_opencorporates
# Purpose:      SpiderFoot plug-in for retrieving company information from
#               OpenCorporates.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-21
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import urllib

import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_opencorporates(SpiderFootAsyncPlugin):

    """Look up company information from OpenCorporates."""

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
        service=Service('OpenCorporates', 'https://opencorporates.com', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "OpenCorporates",
        'summary': "Look up company information from OpenCorporates.",
        'useCases': ['Footprint', 'Investigate'],
        'dataSource': {
            'website': "https://opencorporates.com",
            'model': "FREE_AUTH_LIMITED",  # a key is required for every request since 2026; free for open-data projects
            'references': [
                "https://api.opencorporates.com/documentation/API-Reference"
            ],
            'apiKeyInstructions': [
                "Visit https://opencorporates.com/api_accounts/new"
                "Register a new account with an email",
                "Navigate to https://opencorporates.com/users/account and select 'Get Account'",
                "Select the plan required",
                "Navigate to https://opencorporates.com/users/account",
                "The API key is listed under 'API Account'",
            ],
            'favIcon': "https://opencorporates.com/assets/favicons/favicon.png",
            'logo': "https://opencorporates.com/contents/ui/theme/img/oc-logo.svg",
            'description': "The largest open database of companies in the world.\n"
            "As the largest, open database of companies in the world, "
            "our business is making high-quality, official company data openly available. "
            "Data that can be trusted, accessed, analysed and interrogated when and how it’s needed.",
        }
    }

    opts = {
        'confidence': 100,
        'api_key': ''
    }

    optdescs = {
        'confidence': "Confidence that the search result objects are correct (numeric value between 0 and 100).",
        'api_key': "OpenCorporates.com API key. Required: the API refuses every request without one (free for open-data"
        " projects under its open licence, otherwise a paid plan)."
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account status endpoint."""
        return http_check(self, "https://api.opencorporates.com/v0.4/account_status?api_token="
                          + urllib.parse.quote(str(self.opts["api_key"]), safe=""), service="OpenCorporates",
                          # OpenCorporates answers 403 when rate limiting and 401 for a wrong token
                          refused_codes=("401",), limited_codes=("403", "429"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["COMPANY_NAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["COMPANY_NAME", "PHYSICAL_ADDRESS", "RAW_RIR_DATA"]

    def searchCompany(self, qry: str) -> list | None:
        """Search for company name.

        Args:
            qry (str): company name

        Returns:
            str
        """

        version = '0.4'

        apiparam = ""
        if self.opts['api_key']:
            apiparam = "&api_token=" + self.opts['api_key']

        params = urllib.parse.urlencode({
            'q': qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
            'format': 'json',
            'order': 'score',
            'confidence': self.opts['confidence']
        })

        res = self.fetch_url(
            f"https://api.opencorporates.com/v{version}/companies/search?{params}{apiparam}",
            timeout=60,  # High timeouts as they can sometimes take a while
            useragent=self.opts['_useragent']
        )

        if not res:
            return None

        if res['code'] == "401":
            self._invalid_key()
            return None

        if res['code'] == "403":
            self.error("You are being rate-limited by OpenCorporates.")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if 'results' not in data:
            return None

        return data['results']

    def retrieveCompanyDetails(self, jurisdiction_code: str, company_number: str) -> dict | None:
        """RetrieveCompanyDetails."""
        url = f"https://api.opencorporates.com/companies/{jurisdiction_code}/{company_number}"

        if self.opts['api_key']:
            url += "?api_token=" + self.opts['api_key']

        res = self.fetch_url(
            url,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent']
        )

        if not res:
            return None

        if res['code'] == "401":
            self._invalid_key()
            return None

        if res['code'] == "403":
            self.error("You are being rate-limited by OpenCorporates.")
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        if 'results' not in data:
            return None

        return data['results']

    # Extract company address, previous names, and officer names
    def extractCompanyDetails(self, company: dict, sevt: SpiderFootEvent) -> None:

        # Extract registered address
        """Extract CompanyDetails."""
        location = company.get('registered_address_in_full')

        if location:
            if len(location) < 3 or len(location) > 100:
                self.debug("Skipping likely invalid location.")
            else:
                if company.get('registered_address'):
                    country = company.get('registered_address').get('country')
                    if country:
                        if not location.endswith(country):
                            location += ", " + country

                location = location.replace("\n", ',')
                self.info("Found company address: " + location)
                e = SpiderFootEvent("PHYSICAL_ADDRESS",
                                    location, self.__name__, sevt)
                self.notifyListeners(e)

        # Extract previous company names
        previous_names = company.get('previous_names')

        if previous_names:
            for previous_name in previous_names:
                p = previous_name.get('company_name')
                if p:
                    self.info("Found previous company name: " + p)
                    e = SpiderFootEvent("COMPANY_NAME", p, self.__name__, sevt)
                    self.notifyListeners(e)

        # Extract officer names
        officers = company.get('officers')

        if officers:
            for officer in officers:
                n = officer.get('name')
                if n:
                    self.info("Found company officer: " + n)
                    e = SpiderFootEvent(
                        "RAW_RIR_DATA", "Possible full name: " + n, self.__name__, sevt)
                    self.notifyListeners(e)


    def _invalid_key(self) -> None:
        """The saved key was refused: say so once and stop, instead of failing and logging on every event."""
        if not self.errorState:
            self.error("OpenCorporates refused the saved API key (invalid or expired); this module stops for the rest "
                       "of the scan. Replace the key on the Modules page.")
        self.errorState = True

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if not self.opts['api_key']:
            # rc.62 reported "refused the saved API key" with no key saved: the API now answers 401 to every
            # request without one, so nothing was ever checked keyless.
            self.error(f"You did not set an API key for {self.__class__.__name__}: OpenCorporates now requires one, so "
                       "no company was looked up.")
            self.errorState = True
            return

        res = self.searchCompany(f"{eventData}*")

        if res is None:
            self.debug("Found no results for " + eventData)
            return

        companies = res.get('companies')

        if not companies:
            self.debug("Found no results for " + eventData)
            return

        for c in companies:
            if self.checkForStop():
                return
            company = c.get('company')

            if not company:
                continue

            # Check for match
            if eventData.lower() != company.get('name').lower():
                continue

            # Extract company details from search results
            self.extractCompanyDetails(company, event)

            # Retrieve further details
            jurisdiction_code = company.get('jurisdiction_code')
            company_number = company.get('company_number')

            if not company_number or not jurisdiction_code:
                continue

            res = self.retrieveCompanyDetails(
                jurisdiction_code, company_number)

            if not res:
                continue

            c = res.get('company')

            if not c:
                continue

            self.extractCompanyDetails(c, event)

# End of sfp_opencorporates class
