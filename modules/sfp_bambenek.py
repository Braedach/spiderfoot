from __future__ import annotations

"""SpiderFoot plug-in module: bambenek."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:   sfp_bambanek
# Purpose:  Check if a host or domain is in Bambenek Consulting's DGA domain feed.
#
# Author:   Agostino Panico <van1sh@van1shland.io>
#
# Created:  01/02/2025
# Copyright:  (c) poppopjmp
# Licence:  MIT
# -------------------------------------------------------------------------------


from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_bambenek(SpiderFootAsyncPlugin):
    """Check if a host or domain is in Bambenek Consulting's DGA domain feed.

    The feed lists domains that malware generates to reach its operators. The command-and-control feeds that used to be
    checked too now need a login from Bambenek Consulting, so they are not asked for.
    """
    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Bambenek Consulting', 'https://www.bambenekconsulting.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        "name": "Bambenek Consulting",
        "summary": "Check if a host or domain is in Bambenek Consulting's DGA domain feed.",
        "dataSource": {
            "website": "https://www.bambenekconsulting.com/",
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": [
                "https://faf.bambenekconsulting.com/feeds/",
                "https://osint.bambenekconsulting.com/license.txt",
            ],
            "favIcon": "https://www.bambenekconsulting.com/wp-content/uploads/2019/12/cropped-bamblogo-32x32.png",
            "logo": "https://www.bambenekconsulting.com/wp-content/uploads/2019/07/bamblogo.png",
            "description": "Domains that malware generates to reach its operators (DGA), from Bambenek Consulting. "
            "The feed is licensed CC BY-NC-SA 4.0: free for non-commercial use with attribution; "
            "for-profit use needs a licence from Bambenek Consulting.",
        },
    }

    FEED_URL = "https://faf.bambenekconsulting.com/feeds/dga-feed.txt"

    # Default options
    opts = {
        "checkaffiliates": True,
        "checkcohosts": True,
        "cacheperiod": 18,
    }

    # Option descriptions
    optdescs = {
        "checkaffiliates": "Apply checks to affiliates?",
        "checkcohosts": "Apply checks to sites found to be co-hosted on the target's IP?",
        "cacheperiod": "Hours to cache list data before re-fetching.",
    }

    # Be sure to completely clear any class variables in setup()
    # or you risk data persisting between scan runs.
    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module. The feed is fetched when there is first a name to check."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._domains: set | None = None

    def parseFeed(self, data: str) -> set:
        """The domains of the feed: the first column of each line that is not a comment."""
        domains = set()
        for line in data.splitlines():
            item = line.split(",", 1)[0].strip().lower()
            if item and not item.startswith("#") and "." in item and " " not in item and "<" not in item:
                domains.add(item)
        return domains

    def retrieveDomains(self) -> set:
        """The feed's domains, from the cache or downloaded. Empty, with the gap named, if it could not be read."""
        cached = self.cache_get("bambenek_dga", self.opts["cacheperiod"])
        if cached:
            return self.parseFeed(cached)

        # About 100 MB of text, 7 MB as it is sent: the usual few seconds are too short for it.
        res = self.fetch_url(
            self.FEED_URL, timeout=max(120, self.opts["_fetchtimeout"]), useragent=self.opts["_useragent"]
        ) or {}
        code = res.get("code")
        domains = self.parseFeed(res.get("content") or "") if code == "200" else set()
        if not domains:
            gap = (f"Bambenek's DGA feed could not be read (HTTP {code or 'no answer'}), "
                   "so no name was compared with it.")
            self.error(gap)
            self.noteGap("feed", gap)
            self.errorState = True
            return domains

        # Only the domains are kept: a seventh of the feed's size
        self.cache_put("bambenek_dga", "\n".join(sorted(domains)))
        return domains

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "CO_HOSTED_SITE"]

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

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report a name that is in the DGA feed."""
        if self.errorState:
            return

        eventName = event.eventType
        eventData = event.data
        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventName == "INTERNET_NAME":
            found = "INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME" and self.opts.get("checkaffiliates", False):
            found = "AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE" and self.opts.get("checkcohosts", False):
            found = "COHOST"
        else:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True

        if self._domains is None:
            self._domains = self.retrieveDomains()

        if eventData.lower().rstrip(".") not in self._domains:
            return

        text = f"Bambenek Consulting [DGA Domain] [{eventData}]\n<SFURL>{self.FEED_URL}</SFURL>"
        for prefix in ("BLACKLISTED_", "MALICIOUS_"):
            self.notifyListeners(SpiderFootEvent(prefix + found, text, self.__class__.__name__, event))

# End of sfp_bambenek class
