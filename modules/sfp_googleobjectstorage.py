from __future__ import annotations

"""SpiderFoot plug-in module: googleobjectstorage."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_googleobjectstorage
# Purpose:      SpiderFoot plug-in for identifying potential Google Object Storage
#               buckets related to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     24/01/2020
# Copyright:   (c) Steve Micallef 2020
# Licence:     MIT
# -------------------------------------------------------------------------------

import random
import threading
import time

from urllib.parse import urlparse
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_googleobjectstorage(SpiderFootAsyncPlugin):
    """Search for potential Google Object Storage buckets associated with the target and attempt to list their contents."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Google Object Storage Finder', 'https://cloud.google.com/storage', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        "name": "Google Object Storage Finder",
        "summary": "Search for potential Google Object Storage buckets associated with the target and attempt to list their contents.",
        "useCases": ["Footprint"],
        "dataSource": {
            "website": "https://cloud.google.com/storage",
            "model": "FREE_NOAUTH_UNLIMITED",
            "favIcon": "https://www.gstatic.com/devrel-devsite/prod/v4c1e9ea53f4457a5de1027b4eeb4608c1000a427e20261ba1771dd3fc26d5df8/cloud/images/favicons/onecloud/favicon.ico",
            "logo": "https://www.gstatic.com/devrel-devsite/prod/v4c1e9ea53f4457a5de1027b4eeb4608c1000a427e20261ba1771dd3fc26d5df8/cloud/images/cloud-logo.svg",
            "description": "Object storage for companies of all sizes."
            "Secure, durable, and with low latency. Store any amount of data."
            "Retrieve it as often as you'd like.",
        },
    }

    # Default options
    opts = {
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "batch_size": 20,
    }

    # Option descriptions
    optdescs = {
        "suffixes": "List of suffixes to append to domains tried as bucket names",
        "batch_size": "Maximum concurrent lookups per batch for this module's own enumeration (independent of the scan-wide _maxthreads).",
    }

    results = None
    gosresults = dict()
    lock = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.gosresults = dict()
        self.results = self.tempStorage()
        self.lock = threading.Lock()
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "LINKED_URL_EXTERNAL"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["CLOUD_STORAGE_BUCKET", "CLOUD_STORAGE_BUCKET_OPEN"]

    def checkSite(self, url: str) -> None:
        """Check Site."""
        res = self.fetch_url(
            url, timeout=10, useragent="SpiderFoot", noLog=True)

        if res is None or not res.get('content'):
            return

        if "NoSuchBucket" in res["content"]:
            self.debug(f"Not a valid bucket: {url}")
            return

        # Bucket found
        if res["code"] in ["301", "302", "200"]:
            # Bucket has files
            if "ListBucketResult" in res["content"]:
                with self.lock:
                    self.gosresults[url] = res["content"].count("<Key>")
            else:
                # Bucket has no files
                with self.lock:
                    self.gosresults[url] = 0

    def threadSites(self, siteList: list) -> None:
        """ThreadSites."""
        self.gosresults = dict()
        running = True
        i = 0
        t = []

        for site in siteList:
            if self.checkForStop():
                return None

            self.info("Spawning thread to check bucket: " + site)
            tname = str(random.SystemRandom().randint(0, 999999999))
            t.append(
                threading.Thread(
                    name="thread_sfp_googleobjectstorage_" + tname,
                    target=self.checkSite,
                    args=(site,),
                )
            )
            # daemon=True: an abandoned-on-timeout thread (see the deadline
            # below) must never block process shutdown.
            t[i].daemon = True
            t[i].start()
            i += 1

        # Block until all threads are finished, bounded by an overall
        # deadline - a single hung check must never be able to block this
        # forever, which stalls the WHOLE SCAN forever since handleEvent()
        # won't return until this does. Confirmed live 2026-11-13: this
        # pattern, shared by 6 other modules, silently stalled a scan
        # overnight with no error, no crash, no symptom beyond the scan
        # never finishing.
        deadline = time.monotonic() + max(30, self.opts.get('_fetchtimeout', 15) * 4)
        while running:
            found = False
            for rt in threading.enumerate():
                if rt.name.startswith("thread_sfp_googleobjectstorage_"):
                    found = True

            if not found:
                running = False
            elif time.monotonic() > deadline:
                self.error(
                    "Timed out waiting for bucket checks - abandoning this"
                    " batch (a host may be unresponsive).")
                running = False

            time.sleep(0.25)

        # Return once the scanning has completed
        return self.gosresults

    def batchSites(self, sites: list) -> None:
        """BatchSites."""
        i = 0
        res = list()
        siteList = list()

        for site in sites:
            if i >= self.opts["batch_size"]:
                data = self.threadSites(siteList)
                if data is None:
                    return res

                for ret in list(data.keys()):
                    if data[ret]:
                        # bucket:filecount
                        res.append(ret + ":" + str(data[ret]))
                i = 0
                siteList = list()

            siteList.append(site)
            i += 1

        return res

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName == "LINKED_URL_EXTERNAL":
            parsed_url = urlparse(eventData)
            if parsed_url.hostname and parsed_url.hostname.endswith(".storage.googleapis.com"):
                b = self.sf.urlFQDN(eventData)
                evt = SpiderFootEvent(
                    "CLOUD_STORAGE_BUCKET", b, self.__name__, event)
                self.notifyListeners(evt)
            return

        targets = [eventData.replace(".", "")]
        kw = self.sf.domainKeyword(eventData, self.opts["_internettlds"])
        if kw:
            targets.append(kw)

        urls = list()
        for t in targets:
            suffixes = [""] + self.opts["suffixes"].split(",")
            for s in suffixes:
                if self.checkForStop():
                    return

                b = t + s + ".storage.googleapis.com"
                url = "https://" + b
                urls.append(url)

        # Batch the scans
        ret = self.batchSites(urls)
        for b in ret:
            bucket = b.split(":")
            evt = SpiderFootEvent(
                "CLOUD_STORAGE_BUCKET",
                bucket[0] + ":" + bucket[1],
                self.__name__,
                event,
            )
            self.notifyListeners(evt)
            if bucket[2] != "0":
                bucketname = bucket[1].replace("//", "")
                evt = SpiderFootEvent(
                    "CLOUD_STORAGE_BUCKET_OPEN",
                    bucketname + ": " + bucket[2] + " files found.",
                    self.__name__,
                    evt,
                )
                self.notifyListeners(evt)


# End of sfp_googleobjectstorage class
