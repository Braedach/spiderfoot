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
from spiderfoot.plugins import kept_list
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
        'cacheperiod': 24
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
        self._names: set | None = None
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
        if self._names is None:
            self._names = self.retrieveBlacklist()
            if self._names is None:
                # Unanswered: asked again later in the scan. Refused or unreadable: not again
                self.errorState = not self.answerMissing()
        blacklist = self._names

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

    def retrieveBlacklist(self) -> set | None:
        """The listed names, from the kept copy or downloaded. None if there is no list to compare with."""
        return kept_list.load(self, "botvrij_ioclist", "The botvrij.eu indicator list", list(self.LIST_URLS),
                              self.opts["cacheperiod"], 1, parse=self.parseBlacklist, combine=True, halving=False)

    def parseBlacklist(self, blacklist: str) -> set:
        """Parse the ioclist files: one name a line, followed by "# type - event".

        Args:
            blacklist (str): content of both files

        Returns:
            set: the listed host names, empty if either file is not an ioclist
        """
        if (blacklist or "").count("# IOClist") < len(self.LIST_URLS):
            return set()
        return kept_list.parse_names("\n".join(line.split("#")[0] for line in blacklist.splitlines()))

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
