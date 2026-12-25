from __future__ import annotations

"""SpiderFoot plug-in module: hosting."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_hosting
# Purpose:      SpiderFoot plug-in for looking up whether IPs/Netblocks/Domains
#               appear in an IP categorization table of hosting providers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     16/08/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import bisect
import csv
import io
import ipaddress

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

# The original list (client9/ipcat) is no longer kept up to date; this copy is
DATACENTERS_URL = "https://raw.githubusercontent.com/growlfm/ipcat/main/datacenters.csv"


class sfp_hosting(SpiderFootAsyncPlugin):

    """Find out if any IP addresses identified fall within known 3rd party hosting ranges, e.g. Amazon, Azure, etc."""

    module_type = ModuleType(
        category=Category.CONTENT_ANALYSIS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Hosting Provider Identifier', 'https://github.com/growlfm/ipcat', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Hosting Provider Identifier",
        'summary': "Find out if any IP addresses identified fall within known 3rd party hosting ranges, e.g. Amazon, Azure, etc.",
    }

    # Default options
    opts = {
    }

    # Option descriptions
    optdescs = {
    }

    # Target
    results = None
    _ranges = None
    _starts = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self._ranges = None
        self._starts = None
        self.__dataSource__ = "DNS"
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['IP_ADDRESS']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["PROVIDER_HOSTING"]

    def _loadRanges(self) -> bool:
        """Read the list of hosting ranges once per scan. False when it could not be fetched."""
        if self._ranges is not None:
            return True

        content = self.cache_get("sfipcat", 48)
        if content is None:
            res = self.fetch_url(DATACENTERS_URL, useragent=self.opts['_useragent'])
            content = res.get('content') if res else None
            if self.answerMissing():
                return False                    # no list, or a refusal in its place: it is asked for again later
            if not content or str(res.get('code')) != "200":
                self.error("Unable to fetch " + DATACENTERS_URL)
                self.errorState = True
                return False
            self.cache_put("sfipcat", content)

        ranges = []
        for row in csv.reader(io.StringIO(content)):
            if len(row) < 4:
                continue
            try:
                start, end = ipaddress.IPv4Address(row[0].strip()), ipaddress.IPv4Address(row[1].strip())
            except ValueError:
                continue
            ranges.append((int(start), int(end), row[2], row[3]))
        ranges.sort()
        self._ranges = ranges
        self._starts = [r[0] for r in ranges]
        return True

    def queryAddr(self, qaddr: str) -> list | None:
        """Return [provider, web address] of the hosting range that holds this address, or None."""
        try:
            addr = int(ipaddress.IPv4Address(qaddr))
        except ValueError:
            return None

        if not self._loadRanges():
            return None

        i = bisect.bisect_right(self._starts, addr) - 1
        if i >= 0 and addr <= self._ranges[i][1]:
            return [self._ranges[i][2], self._ranges[i][3]]
        return None

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        ret = self.queryAddr(eventData)
        if ret:
            evt = SpiderFootEvent("PROVIDER_HOSTING", ret[0] + ": " + ret[1],
                                  self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_hosting class
