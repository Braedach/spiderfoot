from __future__ import annotations

"""SpiderFoot plug-in module: opennic."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_opnenic
# Purpose:     SpiderFoot plug-in for resolving host names on the OpenNIC
#              alternative DNS system.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-10-16
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.resolver

from spiderfoot import SpiderFootEvent
from spiderfoot.sflib.provider_dns import plain_dns_intercepted, provider_resolver
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_opennic(SpiderFootAsyncPlugin):

    """Resolves host names in the OpenNIC alternative DNS system."""

    ask_dns_again = True     # its answer is a few DNS lookups: asking again costs nothing
    module_type = ModuleType(
        category=Category.DNS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('OpenNIC DNS', 'https://www.opennic.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "OpenNIC DNS",
        'summary': "Resolves host names in the OpenNIC alternative DNS system.",
        'dataSource': {
            'website': "https://www.opennic.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://wiki.opennic.org/",
                "https://servers.opennic.org",
            ],
            'description': "An organization of hobbyists who run an alternative DNS network, "
            "also provides access to domains not administered by ICANN."
        }
    }

    opts = {
        'checkaffiliates': True,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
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
            "INTERNET_NAME_UNRESOLVED",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME_UNRESOLVED",
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "AFFILIATE_IPADDR",
            "AFFILIATE_IPV6_ADDRESS",
        ]

    def queryOpenNIC(self, qaddr: str):
        """Query OpenNIC."""
        res = provider_resolver([("192.3.165.37", None), ("35.211.96.150", None), ("51.89.88.77", None), ("94.247.43.254", None), ("138.197.140.189", None)])

        try:
            return res.resolve(qaddr)
        except Exception as e:
            self.debug(f"Unable to resolve {qaddr}")

        return None

    def tlds(self) -> list:
        """Valid OpenNIC top-level domains.

        Returns:
            list: OpenNIC TLDs (and peer TLDs).
        """
        return [
            'bbs',
            'chan',
            'cyb',
            'dyn',
            'epic',
            'free',
            'geek',
            'glue',
            'gopher',
            'indy',
            'libre',
            'neo',
            'null',
            'o',
            'oss',
            'oz',
            'parody',
            'pirate',

            # Peers
            'bazar',
            'bit',
            'coin',
            'emc',
            'fur',
            'ku',
            'lib',
            'te',
            'ti',
            'uu',
        ]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        # OpenNIC has no DNS over TLS, so it can only be asked over plain DNS, which this network may answer itself.
        if plain_dns_intercepted():
            self.info("OpenNIC was not checked: this network redirects plain DNS to its own server, so the answers"
                      " would be that server's, not OpenNIC's.")
            self.errorState = True
            return
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventData.split('.')[-1] not in self.tlds():
            return

        affiliate = False

        if "AFFILIATE" in eventName:
            if not self.opts.get('checkaffiliates', False):
                return
            affiliate = True

        addrs = self.sf.normalizeDNS(self.queryOpenNIC(eventData))

        if not addrs:
            return

        self.debug(f"OpenNIC resolved {eventData} to addresses: {addrs}")

        for addr in set(addrs):
            # Classify by whether addr itself actually matches the target,
            # not by whether the input eventName was pre-flagged affiliate -
            # OpenNIC's alternate root can resolve an in-scope hostname to
            # an address that doesn't match (shared infrastructure), and
            # the previous `affiliate and not matches()` gate unconditionally
            # treated every resolved address as owned whenever eventName
            # wasn't already AFFILIATE_-prefixed, regardless of what it
            # actually resolved to (found 2026-11-13 by the static
            # regression test in test_affiliate_classification_static.py).
            if self.sf.validIP(addr):
                if self.getTarget().matches(addr, includeParents=True):
                    evt = SpiderFootEvent(
                        "IP_ADDRESS", addr, self.__name__, event)
                else:
                    evt = SpiderFootEvent(
                        "AFFILIATE_IPADDR", addr, self.__name__, event)

                self.notifyListeners(evt)
            elif self.sf.validIP6(addr):
                if self.getTarget().matches(addr, includeParents=True):
                    evt = SpiderFootEvent(
                        "IPV6_ADDRESS", addr, self.__name__, event)
                else:
                    evt = SpiderFootEvent(
                        "AFFILIATE_IPV6_ADDRESS", addr, self.__name__, event)

                self.notifyListeners(evt)
            else:
                continue

# End of sfp_opennic class
