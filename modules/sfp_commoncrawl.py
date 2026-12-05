from __future__ import annotations

"""SpiderFoot plug-in module: commoncrawl."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_commoncrawl
# Purpose:      Searches the commoncrawl.org project's indexes for URLs related
#               to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     05/09/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_commoncrawl(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to search CommonCrawl.org for URLs related to the target."""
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
        service=Service('CommonCrawl', 'http://commoncrawl.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "CommonCrawl",
        'summary': "Searches for URLs found through CommonCrawl.org.",
        'useCases': ['Footprint'],
        'dataSource': {
            'website': "http://commoncrawl.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://commoncrawl.org/the-data/get-started/",
                "https://commoncrawl.org/the-data/examples/",
                "https://commoncrawl.org/the-data/tutorials/"
            ],
            'favIcon': "https://commoncrawl.org/wp-content/themes/commoncrawl/img/favicon.png",
            'logo': "https://commoncrawl.org/wp-content/themes/commoncrawl/img/favicon.png",
            'description': "We build and maintain an open repository of web crawl data that can be accessed and analyzed by anyone.\n"
            "Everyone should have the opportunity to indulge their curiosities, analyze the world and pursue brilliant ideas. "
            "Small startups or even individuals can now access high quality crawl data that was previously "
            "only available to large search engine corporations.",
        }
    }

    # Default options
    opts = {
        "indexes": 6
    }

    # Option descriptions
    optdescs = {
        "indexes": "Number of most recent indexes to attempt, because results tend to be occasionally patchy."
    }

    results = None
    indexBase = list()
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.indexBase = list()
        self.errorState = False
    def search(self, target: str) -> list | None:
        """Search each index; a 404 means the index holds no capture of the target (not an error)."""
        ret = list()
        unavailable = 0
        for index in self.indexBase:
            url = f"https://index.commoncrawl.org/{index}-index?url={target}/*&output=json"
            res = self.fetch_url(url, timeout=60, useragent="SpiderFoot")
            code = str(res.get('code') or '')
            if code == "404":
                continue
            if code != "200" or not res.get('content'):
                # the index server times out under load (504 seen 2026-12-03): say what was not checked
                unavailable += 1
                self.info(f"CommonCrawl index {index} did not answer for {target} (HTTP {code or 'none'}); "
                          "that index was not checked.")
                continue
            ret.append(res['content'])
        if unavailable == len(self.indexBase):
            self.error(f"CommonCrawl did not answer for {target}: no index was checked.")
            return None
        return ret

    def getLatestIndexes(self) -> list:
        """The newest index ids, from collinfo.json.

        The index home page now builds its list in the browser, so the old scrape of it found no ids and the module
        stopped with "Not able to find latest CommonCrawl indexes" (rc.62). collinfo.json is the published list.
        """
        res = self.fetch_url("https://index.commoncrawl.org/collinfo.json", timeout=60, useragent="SpiderFoot")
        try:
            ids = [c["id"] for c in json.loads(res.get('content') or "[]") if str(c.get("id", "")).startswith("CC-MAIN-")]
        except (ValueError, TypeError, KeyError):
            ids = []
        newest = sorted(set(ids), reverse=True)[0:self.opts['indexes']]
        if not newest:
            self.error("CommonCrawl's list of indexes (collinfo.json) could not be read; nothing was checked.")
            self.errorState = True
            return list()
        self.debug("CommonCrawl indexes: " + str(newest))
        return newest

    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["INTERNET_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["LINKED_URL_INTERNAL"]

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            return

        self.results[eventData] = True

        if len(self.indexBase) == 0:
            self.indexBase = self.getLatestIndexes()

        if not self.indexBase:
            return

        data = self.search(eventData)
        if not data:
            return

        sent = list()
        for content in data:
            try:
                for line in content.split("\n"):
                    if self.checkForStop():
                        return

                    if len(line) < 2:
                        continue
                    link = json.loads(line)
                    if 'url' not in link:
                        continue

                    # CommonCrawl sometimes returns hosts with a trailing . after the domain
                    link['url'] = link['url'].replace(
                        eventData + ".", eventData)

                    if link['url'] in sent:
                        continue
                    sent.append(link['url'])

                    evt = SpiderFootEvent("LINKED_URL_INTERNAL", link['url'],
                                          self.__name__, event)
                    self.notifyListeners(evt)
            except Exception as e:
                self.error("Malformed JSON from CommonCrawl.org: " + str(e))
                return

# End of sfp_commoncrawl class
