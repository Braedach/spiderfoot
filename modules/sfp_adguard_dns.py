from __future__ import annotations

"""SpiderFoot plug-in module: adguard_dns."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_adguard_dns
# Purpose:     SpiderFoot plug-in for looking up whether hosts are blocked by
#              AdGuard DNS servers.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-10-11
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent
from spiderfoot.sflib.provider_dns import provider_resolver
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_adguard_dns(SpiderFootAsyncPlugin):
    """SpiderFoot plug-in for looking up whether hosts are blocked by AdGuard DNS servers."""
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
        service=Service('AdGuard DNS', 'https://adguard.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "AdGuard DNS",
        'summary': "Check if a host would be blocked by AdGuard DNS.",
        'dataSource': {
            'website': "https://adguard.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://adguard.com/en/adguard-dns/overview.html",
            ],
            'favIcon': "https://adguard.com/img/favicons/favicon.ico",
            'logo': "https://adguard.com/img/favicons/apple-touch-icon.png",
            'description': "AdGuard DNS is a foolproof way to block Internet ads that does not require installing any applications. "
            "It is easy to use, absolutely free, easily set up on any device, and provides you with minimal necessary functions "
            "to block ads, counters, malicious websites, and adult content."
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
        ]

    def queryDefaultDNS(self, qaddr: str):
        """Query DefaultDNS."""
        res = provider_resolver([("94.140.14.14", "dns.adguard-dns.com"), ("94.140.15.15", "dns.adguard-dns.com")])

        try:
            return res.resolve(qaddr)
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr}")

        return None

    def queryFamilyDNS(self, qaddr: str):
        """Query FamilyDNS."""
        res = provider_resolver([("94.140.14.15", "family.adguard-dns.com"), ("94.140.15.16", "family.adguard-dns.com")])

        try:
            return res.resolve(qaddr)
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr}")

        return None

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
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            blacklist_type = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        family = self.sf.normalizeDNS(self.queryFamilyDNS(eventData))
        default = self.sf.normalizeDNS(self.queryDefaultDNS(eventData))

        if not family or not default:
            return

        if '94.140.14.35' in family:
            self.debug(f"{eventData} blocked by AdGuard Family DNS")
            evt = SpiderFootEvent(
                blacklist_type, f"AdGuard - Family Filter [{eventData}]", self.__class__.__name__, event)
            self.notifyListeners(evt)

        if '94.140.14.35' in default:
            self.debug(f"{eventData} blocked by AdGuard Default DNS")
            evt = SpiderFootEvent(
                blacklist_type, f"AdGuard - Default Filter [{eventData}]", self.__class__.__name__, event)
            self.notifyListeners(evt)

# End of sfp_adguard_dns class
