# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_azureblobstorage
# Purpose:      SpiderFoot plug-in for identifying potential Azure blobs related
#               to the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     14/07/2019
# Copyright:   (c) Steve Micallef 2019
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: azureblobstorage."""

import random
import threading
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_azureblobstorage(SpiderFootAsyncPlugin):
    """Search for potential Azure blobs associated with the target and attempt to list their contents."""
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
        service=Service('Azure Blob Finder', 'https://azure.microsoft.com/en-in/services/storage/blobs/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        "name": "Azure Blob Finder",
        "summary": "Search for potential Azure blobs associated with the target and attempt to list their contents.",
        "dataSource": {
            "website": "https://azure.microsoft.com/en-in/services/storage/blobs/",
            "model": "FREE_NOAUTH_UNLIMITED",
            "favIcon": "https://azurecomcdn.azureedge.net/cvt-4fd6fa9ffb60246fd6387e4b34f89dc454cdf3df85d2b5d3215846066fceb0b6/images/icon/favicon.ico",
            "logo": "https://azurecomcdn.azureedge.net/cvt-4fd6fa9ffb60246fd6387e4b34f89dc454cdf3df85d2b5d3215846066fceb0b6/images/icon/favicon.ico",
            "description": "Massively scalable and secure object storage for cloud-native workloads,"
            "archives, data lakes, high-performance computing and machine learning.",
        },
    }

    # Default options
    opts = {
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "batch_size": 20,
    }

    # Option descriptions
    optdescs = {
        "suffixes": "List of suffixes to append to domains tried as blob storage names",
        "batch_size": "Maximum concurrent lookups per batch for this module's own enumeration (independent of the scan-wide _maxthreads).",
    }

    # Every name is a host of its own, and most do not exist: no answer is an answer here, asked for twice
    rate_limit_wait = False

    results = None
    s3results = None

    def __init__(self) -> None:
        """Initialize the sfp azureblobstorage."""
        super().__init__()
        self.lock = threading.Lock()

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()

    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "LINKED_URL_EXTERNAL"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["CLOUD_STORAGE_BUCKET"]

    def checkSite(self, url: str) -> None:
        """Check Site."""
        res = self.fetch_url(
            url, timeout=10, useragent="SpiderFoot", noLog=True)

        if res is None:
            return

        if res["code"]:
            with self.lock:
                self.s3results[url] = True

    def threadSites(self, siteList: list) -> None:
        """ThreadSites."""
        self.s3results = dict()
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
                    name="thread_sfp_azureblobstorages_" + tname,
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
        deadline = time.monotonic() + max(60, self.opts.get('_fetchtimeout', 15) * 4)
        while running:
            found = False
            for rt in threading.enumerate():
                if rt.name.startswith("thread_sfp_azureblobstorages_"):
                    found = True

            if not found:
                running = False
            elif time.monotonic() > deadline:
                self.error(
                    "Timed out waiting for blob checks - abandoning this"
                    " batch (a host may be unresponsive).")
                running = False

            time.sleep(0.25)

        # Return once the scanning has completed
        return self.s3results

    def batchSites(self, sites: list) -> list:
        """Check the addresses in groups of batch_size and return those that exist."""
        res = list()
        size = max(1, int(self.opts["batch_size"]))
        for start in range(0, len(sites), size):
            data = self.threadSites(sites[start:start + size])
            if data is None:
                return res

            for ret in list(data.keys()):
                if data[ret]:
                    res.append(ret)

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
            from urllib.parse import urlparse
            parsed_url = urlparse(eventData)
            if parsed_url.hostname and parsed_url.hostname.endswith(".blob.core.windows.net"):
                b = self.sf.urlFQDN(eventData)
                evt = SpiderFootEvent(
                    "CLOUD_STORAGE_BUCKET", b, self.__class__.__name__, event)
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

                b = t + s + ".blob.core.windows.net"
                url = "https://" + b
                urls.append(url)

        # Batch the scans
        ret = self.batchSites(urls)
        for b in ret:
            # Extract bucket name from URL
            if b.startswith("https://"):
                bucket = b[len("https://"):]
            else:
                bucket = b
            evt = SpiderFootEvent("CLOUD_STORAGE_BUCKET",
                                  bucket, self.__class__.__name__, event)
            self.notifyListeners(evt)


# End of sfp_azureblobstorage class
