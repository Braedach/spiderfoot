from __future__ import annotations

"""SpiderFoot plug-in module: botvrij."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_botvrij
# Purpose:      Check if a domain is malicious according to botvrij.eu.
#
# Author:       steve@binarypool.com
#
# Created:     16/05/2020
# Copyright:   (c) Steve Micallef, 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_botvrij(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to check if a domain is malicious according to botvrij.eu."""
    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('botvrij.eu', 'https://botvrij.eu/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "botvrij.eu",
        'summary': "Check if a domain is malicious according to botvrij.eu.",
        'dataSource': {
            'website': "https://botvrij.eu/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'description': "Botvrij.eu provides different sets "
                " of open source IOCs that you can use in your "
                " security devices to detect possible malicious activity.\n"
                "The information contains network info (IPs), file hashes,"
                " file paths, domain names, URLs.",
        }
    }

    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 18
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching."
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE",
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "BLACKLISTED_INTERNET_NAME",
            "BLACKLISTED_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_COHOST",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
        ]

    def queryBlacklist(self, target: str) -> bool:
        """Query Blacklist."""
        blacklist = self.retrieveBlacklist()

        if not blacklist:
            return False

        if target.lower() in blacklist:
            self.debug(f"Host name {target} found in botvrij.eu blacklist.")
            return True

        return False

    # botvrij.eu's current indicators. The blocklist folder it also serves stopped changing in October 2021.
    LIST_URLS = (
        "https://www.botvrij.eu/data/ioclist.domain",
        "https://www.botvrij.eu/data/ioclist.hostname",
    )

    def retrieveBlacklist(self) -> list | None:
        """The listed names, from the cache or downloaded."""
        blacklist = self.cache_get('botvrij_ioclist', 24)

        if blacklist is not None:
            return self.parseBlacklist(blacklist)

        contents = []
        for url in self.LIST_URLS:
            res = self.fetch_url(
                url,
                timeout=self.opts['_fetchtimeout'],
                useragent=self.opts['_useragent'],
            )

            if res['code'] != "200" or not res['content']:
                self.error(f"Could not read {url} (HTTP {res['code'] or 'no answer'}).")
                self.errorState = True
                return None

            contents.append(res['content'])

        content = "\n".join(contents)
        self.cache_put("botvrij_ioclist", content)

        return self.parseBlacklist(content)

    def parseBlacklist(self, blacklist: str) -> list:
        """Parse an ioclist: one name a line, followed by "# type - event".

        Args:
            blacklist (str): content of the ioclist files

        Returns:
            list: list of blacklisted host names
        """
        hosts = list()

        if not blacklist:
            return hosts

        for line in blacklist.split('\n'):
            # Note: Validation with sf.validHost() is too slow to use here
            host = line.split("#")[0].strip().lower()
            if host:
                hosts.append(host)

        return hosts

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if self.errorState:
            return

        self.results[eventData] = True

        if eventName == "INTERNET_NAME":
            malicious_type = "MALICIOUS_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            if not self.opts.get('checkcohosts', False):
                return
            malicious_type = "MALICIOUS_COHOST"
            blacklist_type = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        self.debug(
            f"Checking maliciousness of {eventData} ({eventName}) with botvrij.eu")

        if not self.queryBlacklist(eventData):
            return

        url = self.LIST_URLS[0]
        text = f"botvrij.eu Domain Blocklist [{eventData}]\n<SFURL>{url}</SFURL>"

        evt = SpiderFootEvent(malicious_type, text, self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(blacklist_type, text, self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_botvrij class
