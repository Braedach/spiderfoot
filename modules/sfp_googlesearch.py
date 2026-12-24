from __future__ import annotations

"""SpiderFoot plug-in module: googlesearch."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googlesearch
# Purpose:      Searches Google for content related to the domain in question.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     07/05/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.web_search import WebSearch
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_googlesearch(SpiderFootAsyncPlugin):

    """Search the web, through your own SearXNG server (Settings > Web Search), for pages of the target's sites."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Site Search (SearXNG)', 'https://docs.searxng.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Site Search (SearXNG)",
        'summary': "Search the web, through your own SearXNG server (Settings > Web Search), for pages of the target's sites.",
        'dataSource': {
            'website': "https://docs.searxng.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://docs.searxng.org/dev/search_api.html"],
            'description': "A metasearch engine you run yourself. SpiderFoot sends each search to your server, which "
                           "queries the search engines behind it.",
        },
    }

    # No module options: the server address, switch and limits are global settings (Settings > Web Search).
    opts = {}
    optdescs = {}

    # Target
    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._web = WebSearch(self)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["INTERNET_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["LINKED_URL_INTERNAL", "RAW_RIR_DATA"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug("Already did a search for " + eventData + ", skipping.")
            return

        self.results[eventData] = True

        # Pages on the host or its sub-domains
        results = self._web.search("site:" + eventData)
        if not results:
            return

        internal_links = []
        for item in results:
            link = str(item["url"])
            host = (self.sf.urlFQDN(link) or "").lower()
            if link in self.results or not (host == eventData.lower() or host.endswith("." + eventData.lower())):
                continue
            self.results[link] = True
            internal_links.append(link)

        for link in internal_links:
            self.debug("Found a link: " + link)

            evt = SpiderFootEvent("LINKED_URL_INTERNAL",
                                  link, self.__name__, event)
            self.notifyListeners(evt)

        if internal_links:
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", json.dumps(results), self.__name__, event
            )
            self.notifyListeners(evt)

# End of sfp_googlesearch class
