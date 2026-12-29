from __future__ import annotations

"""SpiderFoot plug-in module: cloudflaredns."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_cloudflaredns
# Purpose:      SpiderFoot plug-in for looking up whether hosts are blocked by
#               CloudFlare family and malware filtering DNS servers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     11/05/2020
# Copyright:   (c) Steve Micallef 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver
import socket

from spiderfoot import SpiderFootEvent
from spiderfoot.sflib.provider_dns import provider_resolver
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_cloudflaredns(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to check if a host would be blocked by CloudFlare DNS content filters."""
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
        service=Service('CloudFlare DNS', 'https://www.cloudflare.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "CloudFlare DNS",
        'summary': "Check if a host would be blocked by CloudFlare DNS.",
        'dataSource': {
            'website': "https://www.cloudflare.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://developers.cloudflare.com/1.1.1.1/1.1.1.1-for-families/"
            ],
            'favIcon': "https://www.cloudflare.com/img/favicon/favicon-32x32.png",
            'logo': "https://www.cloudflare.com/img/logo-web-badges/cf-logo-on-white-bg.svg",
            'description': "1.1.1.1 for Families is the easiest way to add a layer of protection to "
            "your home network and protect it from malware and adult content. "
            "1.1.1.1 for Families leverages Cloudflare’s global network to ensure "
            "that it is fast and secure around the world.",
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
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
        ]

    def queryFamilyDNS(self, qaddr: str):
        """Query FamilyDNS."""
        res = provider_resolver([("1.1.1.3", "family.cloudflare-dns.com"), ("1.0.0.3", "family.cloudflare-dns.com")])

        try:
            return res.resolve(qaddr)
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr}")

        return None

    def queryMalwareDNS(self, qaddr: str):
        """Query MalwareDNS."""
        res = provider_resolver([("1.1.1.2", "security.cloudflare-dns.com"), ("1.0.0.2", "security.cloudflare-dns.com")])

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
            e = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            e = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            e = "BLACKLISTED_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        family = self.sf.normalizeDNS(self.queryFamilyDNS(eventData))
        malware = self.sf.normalizeDNS(self.queryMalwareDNS(eventData))

        if not family or not malware:
            return

        if '0.0.0.0' not in family and '0.0.0.0' not in malware:
            return

        # Host is blocked only by family filters
        if '0.0.0.0' not in malware:
            self.debug(f"{eventData} blocked by CloudFlare Family DNS")
            evt = SpiderFootEvent(
                e, f"CloudFlare - Family [{eventData}]", self.__name__, event)
            self.notifyListeners(evt)
            return

        # Host is blocked only by malware filters
        self.debug(f"{eventData} blocked by CloudFlare Malware DNS")
        evt = SpiderFootEvent(
            e, f"CloudFlare - Malware [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

        if eventName == "INTERNET_NAME":
            e = "MALICIOUS_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            e = "MALICIOUS_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            e = "MALICIOUS_COHOST"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")

        evt = SpiderFootEvent(
            e, f"CloudFlare - Malware [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_cloudflaredns class
