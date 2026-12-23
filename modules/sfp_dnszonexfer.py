from __future__ import annotations

"""SpiderFoot plug-in module: dnszonexfer."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_dnszonexfer
# Purpose:      SpiderFoot plug-in for attempting a DNS zone transfer.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     22/08/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import dns.name
import dns.query
import dns.rdatatype
import dns.zone

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_dnszonexfer(SpiderFootAsyncPlugin):
    """SpiderFoot plugin for attempting a DNS zone transfer."""
    module_type = ModuleType(
        category=Category.DNS,
        contacts={Contact.DNS, Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.FAST,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "DNS Zone Transfer",
        'summary': "Attempts to perform a full DNS zone transfer.",
    }

    opts = {
        "timeout": 30
    }

    optdescs = {
        "timeout": "Timeout in seconds"
    }

    events = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.events = self.tempStorage()
        self.__dataSource__ = "DNS"
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['PROVIDER_DNS']

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["RAW_DNS_RECORDS", "INTERNET_NAME"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        eventDataHash = self.sf.hashstring(eventData)
        parentEvent = event

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if srcModuleName == "sfp_dnszonexfer":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventDataHash in self.events:
            self.debug("Skipping duplicate event for " + eventData)
            return

        self.events[eventDataHash] = True

        # Get the name server's IP. This is to avoid DNS leaks
        # when attempting to resolve the name server during
        # the zone transfer.
        if not self.sf.validIP(eventData) and not self.sf.validIP6(eventData):
            nsips = self.resolve_host(eventData)
            if not nsips:
                self.info(f"Couldn't resolve the name server {eventData}, so not attempting a zone transfer.")
                return
            nsip = nsips[0]
        else:
            nsip = eventData

        for name in self.getTarget().getNames():
            self.debug("Trying for name: " + name)
            try:
                ret = list()
                z = dns.zone.from_xfr(dns.query.xfr(
                    nsip, name, timeout=int(self.opts["timeout"])))
                names = list(z.nodes.keys())
                for n in names:
                    ret.append(z[n].to_text(n))

                evt = SpiderFootEvent("RAW_DNS_RECORDS", "\n".join(
                    ret), self.__name__, parentEvent)
                self.notifyListeners(evt)

                # The names in the zone that have an address or are an alias
                for n in names:
                    if n == dns.name.empty or not any(
                            rds.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.CNAME)
                            for rds in z[n].rdatasets):
                        continue
                    host = n.derelativize(z.origin).to_text(omit_final_dot=True)
                    self.notifyListeners(SpiderFootEvent("INTERNET_NAME", host, self.__name__, parentEvent))

            except Exception as e:
                self.info(
                    f"Unable to perform DNS zone transfer for {eventData} ({name}): {e}")

# End of sfp_dnszonexfer class
