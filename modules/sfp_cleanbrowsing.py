from __future__ import annotations

"""SpiderFoot plug-in module: cleanbrowsing."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_cleanbrowsing
# Purpose:     SpiderFoot plug-in for looking up whether hosts are blocked by
#              CleanBrowsing.org DNS content family filters
#              (185.228.168.168 and 185.228.169.168).
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     30/05/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import threading
from concurrent.futures import ThreadPoolExecutor

from spiderfoot import SpiderFootEvent
from spiderfoot.sflib.provider_dns import BLOCKED, UNKNOWN, provider_resolver, provider_verdict
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_cleanbrowsing(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to check if a host would be blocked by CleanBrowsing.org DNS content filters."""
    ask_dns_again = True     # its answer is a few DNS lookups: asking again costs nothing
    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('CleanBrowsing.org', 'https://cleanbrowsing.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "CleanBrowsing.org",
        'summary': "Check if a host would be blocked by CleanBrowsing.org DNS content filters.",
        'dataSource': {
            'website': "https://cleanbrowsing.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://cleanbrowsing.org/guides/",
                "https://cleanbrowsing.org/filters/",
                "https://cleanbrowsing.org/how-it-works",
                "https://cleanbrowsing.org/web-filtering-for-shools-and-cipa-compliance",
                "https://cleanbrowsing.org/getting-started"
            ],
            'favIcon': "https://cleanbrowsing.org/favicon-new.ico",
            'logo': "https://cleanbrowsing.org/images/logos/CleanBrowsing-logo-large-2019-Orange-II.png",
            'description': "You get to decide what type of content is allowed in your home or network via our "
            "DNS-based content filtering service. Parents can protect their kids from adult content, "
            "schools can be CIPA compliant and businesses can block malicious domains and "
            "gain visibility into their network.\n"
            "CleanBrowsing is a DNS-based content filtering service that offers a safe way to browse the web without surprises. "
            "It intercepts domain requests and filter sites that should be blocked, based on your requirements. "
            "Our free family filter, for example, blocks adult content, while still allowing Google, "
            "Youtube, Bing, DuckDuckGo and the rest of the web to load safely.\n"
            "A block is confirmed with AdGuard's unfiltered resolver, and Cloudflare's (1.1.1.1) when AdGuard's does not answer.",
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.unanswered: dict[str, list[str]] = {}
        self.reported: dict[str, int] = {}
        self._lock = threading.Lock()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "CO_HOSTED_SITE"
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

    def queryFamilyDNS(self, qaddr: str) -> str:
        """Query FamilyDNS."""
        res = provider_resolver([("185.228.168.168", "family-filter-dns.cleanbrowsing.org"), ("185.228.169.168", "family-filter-dns.cleanbrowsing.org")])

        verdict = provider_verdict(res, qaddr)
        self.debug(f"{qaddr}: {verdict}")
        self._noteUnanswered("Family", qaddr, verdict)
        return verdict

    def queryAdultDNS(self, qaddr: str) -> str:
        """Query AdultDNS."""
        res = provider_resolver([("185.228.168.10", "adult-filter-dns.cleanbrowsing.org"), ("185.228.169.11", "adult-filter-dns.cleanbrowsing.org")])

        verdict = provider_verdict(res, qaddr)
        self.debug(f"{qaddr}: {verdict}")
        self._noteUnanswered("Adult", qaddr, verdict)
        return verdict

    def querySecurityDNS(self, qaddr: str) -> str:
        """Query SecurityDNS."""
        res = provider_resolver([("185.228.168.9", "security-filter-dns.cleanbrowsing.org"), ("185.228.169.9", "security-filter-dns.cleanbrowsing.org")])

        verdict = provider_verdict(res, qaddr)
        self.debug(f"{qaddr}: {verdict}")
        self._noteUnanswered("Security", qaddr, verdict)
        return verdict

    def _noteUnanswered(self, which: str, name: str, verdict: str) -> None:
        """Remember a name that a filter gave no answer about; the scan log hears of a silent filter at once."""
        with self._lock:
            names = self.unanswered.setdefault(which, [])
            if name in names:
                names.remove(name)          # asked again: count it once, and only if there is still no answer
            if verdict != UNKNOWN:
                return
            names.append(name)
            first = len(names) == 1
        if first:
            self.error(f"CleanBrowsing's {which} filter does not answer, so {name} was not checked against it. Its servers "
                       "are asked again every few minutes; the total is logged when the scan ends.")

    def finish(self) -> None:
        """Say how many names could not be checked. Called more than once; a total is logged only when it is new."""
        with self._lock:
            total = {which: len(names) for which, names in self.unanswered.items() if names}
        if total and total != self.reported:
            self.reported = total
            self.info("Not checked because CleanBrowsing did not answer: "
                      + ", ".join(f"{count} name(s) by the {which} filter" for which, count in sorted(total.items())))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "INTERNET_NAME":
            malicious_type = "MALICIOUS_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            malicious_type = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            malicious_type = "MALICIOUS_COHOST"
            blacklist_type = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        # Check that it resolves first, as it becomes a valid
        # malicious host only if CleanBrowsing DNS blocks it.
        if not self.resolve_host(eventData) and not self.resolve_host6(eventData):
            return

        # At the same time, so that a slow filter does not add its wait to the others'
        asks = {"Family": self.queryFamilyDNS, "Adult": self.queryAdultDNS, "Security": self.querySecurityDNS}
        with ThreadPoolExecutor(len(asks)) as pool:
            verdicts = dict(zip(asks, pool.map(lambda ask: ask(eventData), asks.values())))
        for which in sorted(verdicts, key=lambda w: verdicts[w] == UNKNOWN):       # a silent one last: it decides
            self.noteSource(f"CleanBrowsing's {which} filter", verdicts[which] != UNKNOWN)
        family, adult, security = (verdicts[which] == BLOCKED for which in asks)

        if not (family or adult or security):
            return

        self.debug(f"{eventData} was blocked by CleanBrowsing DNS")

        if security:
            evt = SpiderFootEvent(
                blacklist_type,
                f"CleanBrowsing DNS - Security [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)

            evt = SpiderFootEvent(
                malicious_type,
                f"CleanBrowsing DNS - Security [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)
        elif adult:
            evt = SpiderFootEvent(
                blacklist_type,
                f"CleanBrowsing DNS - Adult [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)
        elif family:
            evt = SpiderFootEvent(
                blacklist_type,
                f"CleanBrowsing DNS - Family [{eventData}]",
                self.__name__,
                event
            )
            self.notifyListeners(evt)

# End of sfp_cleanbrowsing class
