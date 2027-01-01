# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_comodo
# Purpose:     SpiderFoot plug-in for looking up whether hosts are blocked by
#              Comodo Secure DNS.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     30/05/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: comodo."""

import dns.resolver

from spiderfoot import SpiderFootEvent
from spiderfoot.sflib.provider_dns import BLOCKED, UNKNOWN, plain_dns_intercepted, provider_resolver, provider_verdict
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_comodo(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to check if a host would be blocked by Comodo Secure DNS."""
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
        service=Service('Comodo Secure DNS', 'https://www.comodo.com/secure-dns/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Comodo Secure DNS",
        'summary': "Check if a host would be blocked by Comodo Secure DNS.",
        'dataSource': {
            'website': "https://www.comodo.com/secure-dns/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://cdome.comodo.com/pdf/Datasheet-Dome-Shield.pdf",
                "http://securedns.dnsbycomodo.com/",
                "https://www.comodo.com/secure-dns/secure-dns-assets/dowloads/ccs-dome-shield-whitepaper-threat-intelligence.pdf",
                "https://www.comodo.com/secure-dns/secure-dns-assets/dowloads/domeshield-all-use-cases.pdf",
            ],
            'favIcon': "https://www.comodo.com/favicon.ico",
            'logo': "https://www.comodo.com/new-assets/images/logo.png",
            'description': "Comodo Secure DNS is a domain name resolution service "
            "that resolves your DNS requests through our worldwide network of redundant DNS servers, "
            "bringing you the most reliable fully redundant DNS service anywhere, for a safer, "
            "smarter and faster Internet experience.\n"
            "A block is confirmed with AdGuard's unfiltered resolver, and Cloudflare's (1.1.1.1) when AdGuard's does not answer."
        }
    }

    opts = {
    }

    optdescs = {
    }

    results = None

    def __init__(self) -> None:
        """Initialize the sfp comodo."""
        super().__init__()
        self.__name__ = "sfp_comodo"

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

    def query(self, qaddr: str) -> str:
        """Ask Comodo about a name: blocked, allowed or unknown."""
        res = provider_resolver([("8.26.56.26", None), ("8.20.247.20", None)])

        verdict = provider_verdict(res, qaddr)
        self.debug(f"{qaddr}: {verdict}")
        self.noteSource("Comodo Secure DNS", verdict != UNKNOWN)
        return verdict

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        # Comodo Secure DNS has no DNS over TLS, so it can only be asked over plain DNS, which this network may answer itself.
        if plain_dns_intercepted():
            self.info("Comodo Secure DNS was not checked: this network redirects plain DNS to its own server, so the answers"
                      " would be that server's, not Comodo Secure DNS's.")
            self.errorState = True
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
        # malicious host only if Comodo Secure DNS blocks it.
        if not self.resolve_host(eventData) and not self.resolve_host6(eventData):
            return

        if self.query(eventData) != BLOCKED:
            return

        evt = SpiderFootEvent(
            blacklist_type, f"Comodo Secure DNS [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

        evt = SpiderFootEvent(
            malicious_type, f"Comodo Secure DNS [{eventData}]", self.__name__, event)
        self.notifyListeners(evt)

# End of sfp_comodo class
