from __future__ import annotations

"""SpiderFoot plug-in module: ripe."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ripe
# Purpose:      Queries Internet registryes like RIPE (incl. ARIN) to get
#               netblocks and other bits of info.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     8/12/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_ripe(SpiderFootAsyncPlugin):

    """Queries the RIPE registry (includes ARIN data) to identify netblocks and other info."""

    module_type = ModuleType(
        category=Category.PUBLIC_REGISTRIES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('RIPE', 'https://www.ripe.net/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "RIPE",
        'summary': "Queries the RIPE registry (includes ARIN data) to identify netblocks and other info.",
        'dataSource': {
            'website': "https://www.ripe.net/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.ripe.net/publications/ipv6-info-centre/training-and-materials",
                "https://www.ripe.net/publications/ipv6-info-centre/ipv6-documents",
                "https://www.ripe.net/manage-ips-and-asns/db/support/documentation/ripe-database-documentation",
                "https://www.ripe.net/manage-ips-and-asns/db/support/documentation/ripe-database-documentation/updating-objects-in-the-ripe-database/6-1-restful-api"
            ],
            'favIcon': "https://www.ripe.net/favicon.ico",
            'logo': "https://www.ripe.net/++resource++ripe.plonetheme.images/RIPE_NCC_logo.png",
            'description': "We're an independent, not-for-profit membership organisation that supports the "
                           "infrastructure of the Internet through technical coordination in our service region. "
                           "Our most prominent activity is to act as the Regional Internet Registry (RIR) providing "
                           "global Internet resources and related services (IPv4, IPv6 and AS Number resources) "
                           "to members in our service region.",
        }
    }

    # Default options
    opts = {
        "expandasnetblocks": True,
        "retries": 2,
        "retrywait": 3,
        "min_timeout": 20,
    }
    optdescs = {
        "expandasnetblocks": "When the AS that owns an address belongs to the same organisation, follow every netblock that "
                             "AS announces. Turn off to keep the scan to the target itself: an address scan that followed "
                             "them walked hundreds of netblocks owned by others.",
        "retries": "How many times to retry a RIPEstat request that gets no answer. One timeout used to lose the netblock, the AS, the company and the abuse contacts of the whole scan.",
        "retrywait": "Seconds to wait before the first retry (it grows with each further retry).",
        "min_timeout": "Minimum seconds to wait for a RIPEstat answer (its whois answer for a large netblock is about 50 KB).",
    }

    RETRY_PAUSE = 0         # it makes a failed request again itself

    results = None
    currentEventSrc = None
    memCache = None
    nbreported = None
    keywords = None
    lastContent = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.memCache = self.tempStorage()
        self.currentEventSrc = None
        self.nbreported = self.tempStorage()
        self.lastContent = None
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            'IP_ADDRESS',
            'IPV6_ADDRESS',
            'NETBLOCK_MEMBER',
            'NETBLOCK_OWNER',
            'NETBLOCKV6_MEMBER',
            'NETBLOCKV6_OWNER',
            'BGP_AS_OWNER',
            'BGP_AS_MEMBER',
        ]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            'NETBLOCK_MEMBER',
            'NETBLOCK_OWNER',
            'NETBLOCKV6_MEMBER',
            'NETBLOCKV6_OWNER',
            'BGP_AS_MEMBER',
            'BGP_AS_OWNER',
            'RAW_RIR_DATA',
        ]

    # Fetch content and notify of the raw data
    def fetchRir(self, url: str):
        """Fetch Rir."""
        if url in self.memCache:
            return self.memCache[url]

        # RIPEstat is sometimes slow and its whois answer is large (about 50 KB for a /11). One timeout used to lose the
        # netblock, the AS, the company and the abuse contacts for the whole scan, so a missing answer is retried.
        timeout = max(int(self.opts['_fetchtimeout']), int(self.opts.get('min_timeout', 20)))
        attempts = 1 + max(0, int(self.opts.get('retries', 2)))
        res = {'content': None, 'code': None}
        for attempt in range(attempts):
            res = self.fetch_url(url, timeout=timeout, useragent=self.opts['_useragent'])
            if res['content'] is not None:
                if self.answerMissing():        # a refusal: not to be kept as the answer, it is asked again later
                    return {**res, 'content': None}
                break
            if self.leftAlone("stat.ripe.net"):
                break
            if attempt + 1 < attempts:
                self.debug(f"No answer from RIPEstat for {url} (attempt {attempt + 1} of {attempts}); retrying.")
                time.sleep(float(self.opts.get('retrywait', 3)) * (attempt + 1))

        if res['content'] is not None:
            self.memCache[url] = res
            self.lastContent = res['content']

        return res

    # Get the netblock the IP resides in
    def ipNetblock(self, ipaddr: str) -> str | None:
        """IpNetblock."""
        prefix = None

        res = self.fetchRir(
            f"https://stat.ripe.net/data/network-info/data.json?resource={ipaddr}")
        if res['content'] is None:
            self.debug(
                f"No netblock info found/available for {ipaddr} at RIPE.")
            return None

        try:
            j = json_object(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        prefix = (j.get("data") or {}).get("prefix")
        if prefix is None:
            self.debug("Could not identify network prefix.")
            return None

        return prefix

    # Query WHOIS data
    def queryWhois(self, qry: str):
        """Query Whois."""
        res = self.fetchRir(
            f"https://stat.ripe.net/data/whois/data.json?resource={qry}")
        if res['content'] is None:
            self.debug(f"No results for {qry} at RIPE.")
            return None

        try:
            data = json_object(res['content'])
            return data.get("data")
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    # Get the AS owning the netblock
    def netblockAs(self, prefix: str) -> str | None:
        """NetblockAs."""
        whois = self.queryWhois(prefix)

        if not whois:
            return None

        try:
            if len(whois["irr_records"]) > 0:
                data = whois["irr_records"][0]
            else:
                data = whois["records"][0]
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        asn = None
        for rec in data:
            if rec["key"] == "origin":
                asn = rec["value"]
                break

        if not asn:
            return None

        return str(asn)

    # Owner information about an AS or netblock
    def entityOwnerInfo(self, entity: str) -> dict | None:
        """EntityOwnerInfo."""
        whois = self.queryWhois(entity)

        if not whois:
            return None

        try:
            data = whois["records"]
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        ownerinfo = dict()
        # Which keys to look for ownership information in (prefix)
        ownerkeys = ["as", "value", "auth",
                     "desc", "org", "mnt", "admin", "tech"]

        for rec in data:
            for d in rec:
                for k in ownerkeys:
                    key = d['key']
                    value = d['value']
                    if not key.lower().startswith(k):
                        continue

                    if value.lower() in ["null", "none", "none specified"]:
                        continue

                    if key in ownerinfo:
                        ownerinfo[key].append(value)
                    else:
                        ownerinfo[key] = [value]

        self.debug(f"Found owner info: {ownerinfo}")
        return ownerinfo

    # Netblocks owned by an AS
    def asNetblocks(self, asn: str) -> list | None:
        """AsNetblocks."""
        res = self.fetchRir(
            f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}")
        if res['content'] is None:
            self.debug(
                f"No netblocks info found/available for AS{asn} at RIPE.")
            return None

        try:
            j = json_object(res['content'])
            data = j["data"]["prefixes"]
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        netblocks = list()
        for rec in data:
            prefix = rec["prefix"]
            netblocks.append(rec["prefix"])
            self.info(f"Additional netblock found from same AS: {prefix}")

        return netblocks

    # Neighbours to an AS
    def asNeighbours(self, asn: str) -> list | None:
        """AsNeighbours."""
        res = self.fetchRir(
            f"https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{asn}")
        if res['content'] is None:
            self.debug(
                f"No neighbour info found/available for AS{asn} at RIPE.")
            return None

        try:
            j = json_object(res['content'])
            data = j["data"]["neighbours"]
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")
            return None

        neighbours = list()
        for rec in data:
            neighbours.append(str(rec['asn']))

        return neighbours

    # Determine whether there is a textual link between the target
    # and the string supplied.
    def findName(self, string: str) -> bool:
        # Simplest check to perform..
        """FindName."""
        for n in self.getTarget().getNames():
            if n in string:
                return True

        if self.keywords is None:
            self.keywords = self.sf.domainKeywords(
                self.getTarget().getNames(),
                self.opts['_internettlds']
            )

        # Slightly more complex..
        rx = [
            r'^{0}[-_/\'\"\\\.,\?\!\s\d].*',
            r'.*[-_/\'\"\\\.,\?\!\s]{0}$',
            r'.*[-_/\'\"\\\.,\?\!\s]{0}[-_/\'\"\\\.,\?\!\s\d].*'
        ]

        # Mess with the keyword as a last resort..
        keywordList = set()
        for kw in self.keywords:
            # Create versions of the keyword, esp. if hyphens are involved.
            keywordList.add(kw)
            keywordList.add(kw.replace('-', ' '))
            keywordList.add(kw.replace('-', '_'))
            keywordList.add(kw.replace('-', ''))

        for kw in keywordList:
            for r in rx:
                if re.match(r.format(kw), string, re.IGNORECASE) is not None:
                    return True

        return False

    # Owns the AS or not?
    def ownsAs(self, asn: str) -> bool:
        # Determine whether the AS is owned by our target
        """OwnsAs."""
        ownerinfo = self.entityOwnerInfo(asn)

        if not ownerinfo:
            return False

        for k in list(ownerinfo.keys()):
            items = ownerinfo[k]
            for item in items:
                if self.findName(item.lower()):
                    return True

        return False

    # Owns the netblock or not?
    def ownsNetblock(self, netblock: str) -> bool:
        # Determine whether the netblock is owned by our target
        """OwnsNetblock."""
        ownerinfo = self.entityOwnerInfo(netblock)

        if not ownerinfo:
            return False

        for k in list(ownerinfo.keys()):
            items = ownerinfo[k]
            for item in items:
                if self.findName(item.lower()):
                    return True

        return False

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.currentEventSrc = event

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        # BGP AS Owner -> Other Netblocks
        if eventName == "BGP_AS_OWNER":
            # Don't report additional netblocks from this AS if we've
            # already found this AS before.
            if eventData in self.nbreported:
                return

            if not self.opts.get("expandasnetblocks", True):
                self.debug(f"Not following the netblocks of {eventData}: expansion is switched off for this scan.")
                return

            # Find all the netblocks owned by this AS
            self.nbreported[eventData] = True
            netblocks = self.asNetblocks(eventData)
            if not netblocks:
                return

            for netblock in netblocks:
                if netblock in self.results:
                    continue

                # Technically this netblock was identified via the AS, not
                # the original IP event, so link it to asevt, not event.
                if ":" in netblock:
                    evt = SpiderFootEvent(
                        "NETBLOCKV6_OWNER", netblock, self.__name__, event)
                    self.notifyListeners(evt)
                else:
                    evt = SpiderFootEvent(
                        "NETBLOCK_OWNER", netblock, self.__name__, event)
                    self.notifyListeners(evt)

            evt = SpiderFootEvent(
                "RAW_RIR_DATA", self.lastContent, self.__name__, event)
            self.notifyListeners(evt)

            return

        # NETBLOCK -> AS and other owned netblocks
        if eventName.startswith("NETBLOCK"):
            # Get the BGP AS the netblock is a part of
            asn = self.netblockAs(eventData)
            if asn is None:
                self.debug(f"Could not identify BGP AS for {eventData}")
                return

            if eventName in ["NETBLOCK_OWNER", "NETBLOCKV6_OWNER"] and self.ownsAs(asn):
                asevt = SpiderFootEvent(
                    "BGP_AS_OWNER", asn, self.__name__, event)
                self.notifyListeners(asevt)
                evt = SpiderFootEvent(
                    "RAW_RIR_DATA", self.lastContent, self.__name__, event)
                self.notifyListeners(evt)
            else:
                asevt = SpiderFootEvent(
                    "BGP_AS_MEMBER", asn, self.__name__, event)
                self.notifyListeners(asevt)

            return

        # IP ADDRESS -> NETBLOCK
        if eventName in ["IP_ADDRESS", "IPV6_ADDRESS"]:
            # Get the Netblock the IP is a part of
            prefix = self.ipNetblock(eventData)
            if prefix is None:
                self.debug(
                    f"Could not identify network prefix for {eventData}")
                return

            # Get the BGP AS the netblock is a part of
            asn = self.netblockAs(prefix)
            if asn is None:
                self.debug(f"Could not identify BGP AS for {prefix}")
                return

            if not self.sf.validIpNetwork(prefix):
                return

            self.info(f"Netblock found: {prefix} ({asn})")
            if self.ownsNetblock(prefix):
                relationship = "OWNER"
            else:
                relationship = "MEMBER"

            if ":" in prefix:
                evt = SpiderFootEvent(
                    "NETBLOCKV6_" + relationship, prefix, self.__name__, event)
            else:
                evt = SpiderFootEvent(
                    "NETBLOCK_" + relationship, prefix, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_ripe class
