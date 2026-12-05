from __future__ import annotations

"""SpiderFoot plug-in module: s3bucket."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_s3bucket
# Purpose:      SpiderFoot plug-in for identifying potential S3 buckets related to
#               the target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     24/07/2016
# Copyright:   (c) Steve Micallef 2016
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


class sfp_s3bucket(SpiderFootAsyncPlugin):
    """Search for potential Amazon S3 buckets associated with the target and attempt to list their contents."""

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
        service=Service('Amazon S3 Bucket Finder', 'https://aws.amazon.com/s3/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        "name": "Amazon S3 Bucket Finder",
        "summary": "Search for potential Amazon S3 buckets associated with the target and attempt to list their contents.",
        "useCases": ["Footprint"],
        "dataSource": {
            "website": "https://aws.amazon.com/s3/",
            "model": "FREE_NOAUTH_UNLIMITED",
            "favIcon": "https://a0.awsstatic.com/libra-css/images/site/fav/favicon.ico",
            "logo": "https://a0.awsstatic.com/libra-css/images/site/touch-icon-ipad-144-smile.png",
            "description": "Amazon S3 is cloud object storage with industry-leading scalability, data availability, security, and performance. "
            "S3 is ideal for data lakes, mobile applications, backup and restore, archival, IoT devices, ML, AI, and analytics.",
        },
    }

    # Default options
    opts = {
        "endpoints": "s3.amazonaws.com,s3-external-1.amazonaws.com,s3-us-west-1.amazonaws.com,s3-us-west-2.amazonaws.com,s3.ap-south-1.amazonaws.com,s3-ap-south-1.amazonaws.com,s3.ap-northeast-2.amazonaws.com,s3-ap-northeast-2.amazonaws.com,s3-ap-southeast-1.amazonaws.com,s3-ap-southeast-2.amazonaws.com,s3-ap-northeast-1.amazonaws.com,s3.eu-central-1.amazonaws.com,s3-eu-central-1.amazonaws.com,s3-eu-west-1.amazonaws.com,s3-sa-east-1.amazonaws.com",
        "suffixes": "test,dev,web,beta,bucket,space,files,content,data,prod,staging,production,stage,app,media,development,-test,-dev,-web,-beta,-bucket,-space,-files,-content,-data,-prod,-staging,-production,-stage,-app,-media,-development",
        "batch_size": 20,
    }

    # Option descriptions
    optdescs = {
        "endpoints": "Different S3 endpoints to check where buckets may exist, as per http://docs.aws.amazon.com/general/latest/gr/rande.html#s3_region",
        "suffixes": "List of suffixes to append to domains tried as bucket names",
        "batch_size": "Maximum concurrent lookups per batch for this module's own enumeration (independent of the scan-wide _maxthreads).",
    }

    results = None
    s3results = dict()
    lock = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.s3results = dict()
        self.results = self.tempStorage()
        self.lock = threading.Lock()
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "LINKED_URL_EXTERNAL"]

    # What events this module produces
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
                    self.s3results[url] = res["content"].count("<Key>")
            else:
                # Bucket has no files
                with self.lock:
                    self.s3results[url] = 0

    def threadSites(self, siteList: list) -> None:
        """ThreadSites."""
        self.s3results = dict()
        running = True
        t = []

        for i, site in enumerate(siteList):
            if self.checkForStop():
                return False

            self.info("Spawning thread to check bucket: " + site)
            tname = str(random.SystemRandom().randint(0, 999999999))
            t.append(
                threading.Thread(
                    name="thread_sfp_s3buckets_" + tname,
                    target=self.checkSite,
                    args=(site,),
                )
            )
            # daemon=True: an abandoned-on-timeout thread (see the deadline
            # below) must never block process shutdown.
            t[i].daemon = True
            t[i].start()

        # Block until all threads are finished, bounded by an overall
        # deadline - a single hung bucket check (no response, dropped by a
        # firewall, a slow-loris-style stall) must never be able to block
        # this forever, since handleEvent() won't return until this does,
        # which stalls the WHOLE SCAN forever (confirmed live 2026-11-13:
        # exactly this pattern, shared by 6 other modules, silently
        # stalled a scan overnight with no error, no crash, no symptom
        # beyond the scan never finishing). Abandoned daemon threads exit
        # on their own eventually and are not reused.
        deadline = time.monotonic() + max(30, self.opts.get('_fetchtimeout', 15) * 4)
        while running:
            found = False
            for rt in threading.enumerate():
                if rt.name.startswith("thread_sfp_s3buckets_"):
                    found = True

            if not found:
                running = False
            elif time.monotonic() > deadline:
                self.error(
                    "Timed out waiting for S3 bucket checks - abandoning"
                    " this batch (a bucket host may be unresponsive).")
                running = False

            time.sleep(0.25)

        # Return once the scanning has completed
        return self.s3results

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
                        res.append(f"{ret}:{data[ret]}")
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
            if parsed_url.hostname and parsed_url.hostname.endswith(".amazonaws.com"):
                b = self.sf.urlFQDN(eventData)
                if b in self.opts["endpoints"]:
                    try:
                        b += "/" + eventData.split(b + "/")[1].split("/")[0]
                    except Exception as e:
                        # Not a proper bucket path
                        return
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
            for e in self.opts["endpoints"].split(","):
                suffixes = [""] + self.opts["suffixes"].split(",")
                for s in suffixes:
                    if self.checkForStop():
                        return

                    b = t + s + "." + e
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


# End of sfp_s3bucket class
