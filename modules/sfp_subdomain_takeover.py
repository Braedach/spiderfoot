from __future__ import annotations

"""SpiderFoot plug-in module: subdomain_takeover."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_subdomain_takeover
# Purpose:     Check if affiliated subdomains are vulnerable to takeover
#              using the fingerprints.json list from subjack by haccer:
#              - https://github.com/haccer/subjack/master/fingerprints.json
#
# Author:      <bcoles@gmail.com>
#
# Created:     2020-06-21
# Copyright:   (c) bcoles 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_subdomain_takeover(SpiderFootAsyncPlugin):

    """Check if affiliated subdomains are vulnerable to takeover."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Subdomain Takeover Checker', 'https://github.com/EdOverflow/can-i-take-over-xyz', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Subdomain Takeover Checker",
        'summary': "Check if affiliated subdomains are vulnerable to takeover.",
        "dataSource": {
            "website": "https://github.com/EdOverflow/can-i-take-over-xyz",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": ["https://github.com/EdOverflow/can-i-take-over-xyz"],
            "description": "Detect potential subdomain takeover vulnerabilities via dangling CNAME records.",
        },
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    results = None
    errorState = False
    fingerprints = dict()

    # Initialize module and module options
    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        # subjack moved its list into subjack/ (the old path now answers "404: Not Found"), and that 404
        # page was cached for 48 hours as if it were the list: the module stopped on every rc.62 scan. Only a list that
        # parses is cached now, and the cache key changed so an old cached 404 page is never read.
        self.fingerprints = None
        self.loadFingerprints()

    def loadFingerprints(self) -> bool:
        """Read the list of fingerprints, once in a scan. False when it did not come."""
        url = "https://raw.githubusercontent.com/haccer/subjack/master/subjack/fingerprints.json"
        fingerprints = self._parse_fingerprints(self.cache_get("subjack-fingerprints-v2", 48))
        if fingerprints is None:
            res = self.fetch_url(url, useragent="SpiderFoot") or {}
            fingerprints = self._parse_fingerprints(res.get('content'))
            if fingerprints is None:
                self.error(f"The subdomain takeover fingerprint list could not be read from {url}"
                           f" (HTTP {res.get('code')}); no takeover checks were made.")
                if res.get('code'):
                    self.errorState = True
                return False
            self.cache_put("subjack-fingerprints-v2", res['content'])
        self.fingerprints = fingerprints
        return True

    @staticmethod
    def _parse_fingerprints(content) -> list | None:
        """The fingerprint list, or None when ``content`` is not one (a 404 page, an HTML error, nothing)."""
        try:
            data = json.loads(content) if isinstance(content, (str, bytes)) else content
        except (ValueError, TypeError):
            return None
        if not isinstance(data, list) or not data:
            return None
        if not all(isinstance(d, dict) and isinstance(d.get("cname"), list) for d in data):
            return None
        return data

    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["AFFILIATE_INTERNET_NAME", "AFFILIATE_INTERNET_NAME_UNRESOLVED"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["AFFILIATE_INTERNET_NAME_HIJACKABLE"]

    # Handle events sent to this module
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

        if self.fingerprints is None and not self.loadFingerprints():
            return                  # this name is taken up again later in the scan

        if eventName == "AFFILIATE_INTERNET_NAME":
            for data in self.fingerprints:
                if self.checkForStop():
                    return
                service = data.get("service")
                cnames = data.get("cname")
                fingerprints = data.get("fingerprint")
                nxdomain = data.get("nxdomain")

                if nxdomain:
                    continue

                for cname in cnames:
                    if cname.lower() not in eventData.lower():
                        continue

                    for proto in ["https", "http"]:
                        res = self.fetch_url(
                            f"{proto}://{eventData}/",
                            timeout=15,
                            visit=True,
                            useragent=self.opts['_useragent'],
                            verify=False
                        )
                        if not res:
                            continue
                        if not res['content']:
                            continue
                        for fingerprint in fingerprints:
                            if fingerprint in res['content']:
                                self.info(
                                    f"{eventData} appears to be vulnerable to takeover on {service}")
                                evt = SpiderFootEvent(
                                    "AFFILIATE_INTERNET_NAME_HIJACKABLE", eventData, self.__name__, event)
                                self.notifyListeners(evt)
                                break

        if eventName == "AFFILIATE_INTERNET_NAME_UNRESOLVED":
            for data in self.fingerprints:
                if self.checkForStop():
                    return
                service = data.get("service")
                cnames = data.get("cname")
                nxdomain = data.get("nxdomain")

                if not nxdomain:
                    continue

                for cname in cnames:
                    if cname.lower() not in eventData.lower():
                        continue
                    self.info(
                        f"{eventData} appears to be vulnerable to takeover on {service}")
                    evt = SpiderFootEvent(
                        "AFFILIATE_INTERNET_NAME_HIJACKABLE", eventData, self.__name__, event)
                    self.notifyListeners(evt)

# End of sfp_subdomain_takeover class
