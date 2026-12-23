from __future__ import annotations

"""SpiderFoot plug-in module: pastebin."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_pastebin
# Purpose:      Searches Google for PasteBin content related to the domain in
#               question.
#
# Author:      Steve Micallef <steve@binarypool.com> and ShellCodeNoobx
#
# Created:     20/03/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent, SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.web_search import WebSearch
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_pastebin(SpiderFootAsyncPlugin):

    """Search PasteBin, through your own SearXNG server (Settings > Web Search), for pastes that contain the target."""

    module_type = ModuleType(
        category=Category.LEAKS_DUMPS_AND_BREACHES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('PasteBin', 'https://pastebin.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "PasteBin",
        'summary': "Search PasteBin, through your own SearXNG server (Settings > Web Search), for pastes that contain the target.",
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

    domains = {
        'pastebin': "pastebin.com"
    }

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
        return ["DOMAIN_NAME", "INTERNET_NAME", "EMAILADDR"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["LEAKSITE_CONTENT", "LEAKSITE_URL"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventData = event.data

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        for dom in list(self.domains.keys()):
            target = self.domains[dom]
            results = self._web.search(f'site:{target} "{eventData}"')
            if not results:
                return

            urls = [str(item["url"]) for item in results]
            new_links = list(set(urls) - set(self.results.keys()))

            # Add new links to results
            for link in new_links:
                self.results[link] = True

            # urlFQDN(), not urlBaseUrl(): the latter now keeps an explicit port (fixed
            # 2026-10-24 - it used to drop one, which happened to make .endswith(target)
            # work by accident but also silently corrupted every link resolved against
            # it elsewhere), and target is a bare domain with no port to match against.
            relevant_links = [
                link for link in new_links
                if (self.sf.urlFQDN(link) or "") in (target, f"www.{target}")
            ]

            for link in relevant_links:
                self.debug("Found a link: " + link)

                if self.checkForStop():
                    return

                res = self.fetch_url(link, timeout=self.opts['_fetchtimeout'],
                                       useragent=self.opts['_useragent'])

                if res['content'] is None:
                    self.debug(f"Ignoring {link} as no data returned")
                    continue

                if re.search(
                    r"[^a-zA-Z\-\_0-9]" +
                        re.escape(eventData) + r"[^a-zA-Z\-\_0-9]",
                    res['content'],
                    re.IGNORECASE
                ) is None:
                    continue

                evt1 = SpiderFootEvent(
                    "LEAKSITE_URL", link, self.__name__, event)
                self.notifyListeners(evt1)

                evt2 = SpiderFootEvent(
                    "LEAKSITE_CONTENT", res['content'], self.__name__, evt1)
                self.notifyListeners(evt2)

# End of sfp_pastebin class
