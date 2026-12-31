from __future__ import annotations

"""SpiderFoot plug-in module: threatfox."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_threatfox
# Purpose:     Check if an IP address is malicious according to ThreatFox.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-09-20
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt, error_field_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_threatfox(SpiderFootAsyncPlugin):

    """Check if an IP address or hostname is malicious according to ThreatFox.

    Addresses are asked about one at a time. Hostnames are compared here with ThreatFox's file of domains from the
    last six months, so no hostname is sent and the check costs one download.
    """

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
        service=Service('ThreatFox', 'https://threatfox.abuse.ch', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "ThreatFox",
        'summary': "Check if an IP address or hostname is malicious according to ThreatFox.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "Whether an address or hostname appears in reports of current malware campaigns. Finding nothing is "
                          "good news.",
                'plan': "Free; the same key serves abuse.ch.",
            },
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://threatfox.abuse.ch/api/",
            ],
            'apiKeyInstructions': [
                "Visit https://auth.abuse.ch/",
                "Sign in (an account is free)",
                "Create an Auth-Key; one key works for all abuse.ch platforms",
                "Paste it into this module's API key setting"
            ],
            'website': "https://threatfox.abuse.ch",
            'favIcon': 'https://threatfox.abuse.ch/favicon.ico',
            'logo': "https://threatfox.abuse.ch/images/threatfox_logo.png",
            'description': "ThreatFox is a free platform from abuse.ch with the goal of sharing"
            "indicators of compromise (IOCs) associated with malware with the infosec community,"
            "AV vendors and threat intelligence providers.",
        }
    }

    opts = {
        'api_key': "",
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 24,
    }

    optdescs = {
        'api_key': "abuse.ch Auth-Key (free from https://auth.abuse.ch/). ThreatFox answers 401 without one.",
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to keep the downloaded domain file before fetching it again.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._domains: set | None = None
        self._domains_failed = False
    # ThreatFox's own export: the key is part of the address (log_redaction.py hides it)
    DOMAINS_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/hostfile.txt"

    # Which option switches a hostname event on, and what a find is reported as
    HOST_CHECKS = {
        'INTERNET_NAME': (None, "INTERNET_NAME"),
        'AFFILIATE_INTERNET_NAME': ('checkaffiliates', "AFFILIATE_INTERNET_NAME"),
        'CO_HOSTED_SITE': ('checkcohosts', "COHOST"),
    }

    def checkHost(self, event: SpiderFootEvent) -> None:
        """Report a hostname that is in ThreatFox's domain file."""
        option, found = self.HOST_CHECKS[event.eventType]
        if self._domains_failed or (option and not self.opts.get(option, False)):
            return

        eventData = event.data
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True

        if self._domains is None:
            key = str(self.opts.get('api_key') or "").strip()
            self._domains = kept_list.load(self, "threatfox_domains", "The ThreatFox domain file",
                                           [self.DOMAINS_URL.format(key=key)], self.opts["cacheperiod"], 5000)
            if self._domains is None:
                self._domains_failed = True
                return

        # The name itself only: ThreatFox lists exact hosts, some of them on shared hosting
        if str(eventData).lower().rstrip(".") not in self._domains:
            return

        url = f"https://threatfox.abuse.ch/browse.php?search=ioc:{eventData}"
        text = f"ThreatFox [{eventData}]\n<SFURL>{url}</SFURL>"
        for prefix in ("MALICIOUS_", "BLACKLISTED_"):
            self.notifyListeners(SpiderFootEvent(prefix + found, text, self.__class__.__name__, event))

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one search for a fixed address."""
        return http_check(self, "https://threatfox-api.abuse.ch/api/v1/", method="POST",
                          data='{"query": "search_ioc", "search_term": "127.0.0.1"}',
                          headers={"Accept": "application/json", "Auth-Key": opt(self, "api_key")}, service="ThreatFox",
                          judge=error_field_judge("ThreatFox", "query_status", ("ok", "no_result", "no_results")))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
            *self.HOST_CHECKS,
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            *(prefix + found for _, found in self.HOST_CHECKS.values() for prefix in ("MALICIOUS_", "BLACKLISTED_")),
        ]

    def query(self, qry: str) -> dict | None:
        """Query IOCs.

        Args:
            qry (str): IP address

        Returns:
            str: API response data as JSON
        """
        params = {
            'query': 'search_ioc',
            'search_term': qry
        }

        headers = {
            "Accept": "application/json",
            "Auth-Key": str(self.opts.get('api_key') or "").strip(),
        }

        res = self.fetch_url(
            "https://threatfox-api.abuse.ch/api/v1/",
            useragent=self.opts['_useragent'],
            timeout=self.opts['_fetchtimeout'],
            headers=headers,
            postData=json.dumps(params)
        )

        time.sleep(1)

        if res['content'] is None:
            return None

        if res['code'] == "429":
            self.error("You are being rate-limited by ThreatFox.")
            self.errorState = True
            return None

        if res['code'] in ("401", "403"):
            self.error(f"ThreatFox refused the Auth-Key (HTTP {res['code']}); check the key in Settings. ThreatFox is skipped.")
            self.errorState = True
            return None

        if res['code'] != '200':
            self.error(f"Unexpected reply from ThreatFox: {res['code']}")
            self.errorState = True
            return None

        try:
            json_result = json_object(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response from ThreatFox: {e}")
            return None

        query_status = json_result.get('query_status')

        if query_status == 'no_result':
            self.debug(f"No results from ThreatFox for: {qry}")
            return None

        if query_status != 'ok':
            self.debug(f"ThreatFox query failed: {query_status}")
            return None

        data = json_result.get('data')

        if not data:
            self.debug(f"No results from ThreatFox for: {qry}")
            return None

        return data

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        eventData = event.data

        # A refused address look-up stops those only: the domain file is a separate download
        if self.errorState and eventName not in self.HOST_CHECKS:
            return

        self.debug(f"Received event, {eventName}, from {event.module}")

        if not str(self.opts.get('api_key') or "").strip():
            self.error("You enabled sfp_threatfox but did not set an abuse.ch Auth-Key (free from https://auth.abuse.ch/); "
                       "nothing was checked against ThreatFox.")
            self.errorState = True
            return

        if eventName in self.HOST_CHECKS:
            self.checkHost(event)
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName not in self.watchedEvents():
            return

        self.results[eventData] = True

        if eventName == 'IP_ADDRESS':
            malicious_type = 'MALICIOUS_IPADDR'
            blacklist_type = 'BLACKLISTED_IPADDR'
        elif eventName == 'AFFILIATE_IPADDR':
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = 'MALICIOUS_AFFILIATE_IPADDR'
            blacklist_type = 'BLACKLISTED_AFFILIATE_IPADDR'
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        data = self.query(eventData)

        if not data:
            return

        url = f"https://threatfox.abuse.ch/browse.php?search=ioc:{eventData}"
        text = f"ThreatFox [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_threatfox class
