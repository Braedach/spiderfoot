from __future__ import annotations

"""SpiderFoot plug-in module: tldsearch."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tldsearch
# Purpose:      SpiderFoot plug-in for identifying the existence of this target
#               on other TLDs.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     31/08/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.sflib.name_lookup import addresses, check_names, wildcard_addresses
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tldsearch(SpiderFootAsyncPlugin):

    """Search all Internet TLDs for domains with the same name as the target (this can be very slow.)"""

    module_type = ModuleType(
        category=Category.DNS,
        contacts={Contact.DNS},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "TLD Searcher",
        'summary': "Search all Internet TLDs for domains with the same name as the target (this can be very slow.)",
    }

    # Default options
    opts = {
        # Only report domains that have content (try to fetch the page)
        'activeonly': False,
        'skipwildcards': True,
        # Renamed from '_maxthreads' 2026-11-13: that name collided with
        # the scan-wide global _maxthreads config key. SpiderFootScanner
        # merges every global config key into each module's own opts dict
        # AFTER copying the module's own defaults (see waitForThreads()'s
        # module-load loop), so the global value always won - this
        # module's intended batch size of 50 was silently being replaced
        # by the global dispatch-pool size (3, then 12) on every scan,
        # ~4-6x more sequential batches than intended for a full ~9,000-
        # entry TLD sweep. Found live investigating a 28+ minute scan
        # stall (rc.25 scope re-test) that turned out to be this, not
        # pool contention. 6 other modules had the same collision -
        # see sfp_accounts/sfp_s3bucket/sfp_dnsbrute/sfp_googleobjectstorage/
        # sfp_digitaloceanspace/sfp_azureblobstorage.
        'batch_size': 50
    }

    # Option descriptions
    optdescs = {
        'activeonly': "Only report domains that have content (try to fetch the page)?",
        "skipwildcards": "List names under a TLD or sub-TLD that answers to any name (wildcard DNS) in one 'unconfirmed' result, instead of reporting each as a similar domain.",
        "batch_size": "Maximum lookups at once. TLD Searcher and DNSTwist together never make more than 32, so that the DNS server keeps up."
    }

    # Internal results tracking
    results = None

    _names_tried = _names_failed = 0    # for the module's outcome (reset in setup)
    TOTAL_SECONDS = 900.0       # all lookups for one name

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.__dataSource__ = "DNS"
        self._names_tried = self._names_failed = 0
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["INTERNET_NAME"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["SIMILARDOMAIN", "SIMILARDOMAIN_UNCONFIRMED"]

    def _search(self, names: dict[str, str], event: SpiderFootEvent) -> None:
        """Look up every name and report the ones that exist.

        Args:
            names: each name to try, with the TLD it is under
            event: the result the search started from
        """
        started = time.monotonic()
        keyword = next(iter(names)).split(".")[0]
        self.info(f"Looking for {keyword} under {len(names)} TLDs, which can take several minutes")
        answers = check_names(names, addresses, seconds=self.TOTAL_SECONDS, stop=self.checkForStop,
                              slowed=lambda n: self.info(f"Many DNS lookups failed, so only {n} are open at a time for now."),
                              threads=int(self.opts['batch_size']),
                              progress=lambda done, total: self.info(f"Looked for {keyword} under {done} of {total} TLDs"))
        if self.checkForStop():
            return

        existing = [name for name, found in answers.items() if found]
        failed = sorted(name for name, found in answers.items() if found is None)
        doubtful = []
        if self.opts['skipwildcards']:
            tlds = {names[name] for name in existing}
            wildcards = {tld: wildcard_addresses(tld) for tld in tlds}
            for name in list(existing):
                usual = wildcards[names[name]]
                if usual:
                    existing.remove(name)
                    differs = not answers[name] <= usual
                    doubtful.append(name + (" (its address differs from a made-up name's)" if differs else ""))

        self.info(f"{keyword} under other TLDs: {len(existing)} exist, {len(doubtful)} are doubtful (the TLD answers to "
                  f"any name), {len(failed)} could not be checked ({time.monotonic() - started:.0f} seconds)")
        for name in existing:
            if name not in self.results:
                self._emitEvent(event, name)
        if doubtful:
            self._list_unconfirmed(event, doubtful, f"{len(doubtful)} names for {keyword} under TLDs that answer to any "
                                   "name. They resolve, but that does not show that anyone registered them")
        self._names_tried += len(names)
        if failed:
            self._names_failed += len(failed)
            self.noteGap("names", f"{self._names_failed} of {self._names_tried} names under other TLDs got no answer from the DNS, also not when "
                         "asked again, so they may or may not exist. The results list them as unconfirmed.")
            self._list_unconfirmed(event, failed, f"{len(failed)} names for {keyword} under other TLDs whose DNS lookups "
                                   "failed. They may or may not exist")

    def _list_unconfirmed(self, event: SpiderFootEvent, names: list[str], text: str) -> None:
        """One result for all of the names, of a type that no other module follows up."""
        self.notifyListeners(SpiderFootEvent(
            "SIMILARDOMAIN_UNCONFIRMED", f"{text}, and no other module has looked into them:\n" + "\n".join(sorted(names)),
            self.__name__, event))

    # Store the result internally and notify listening modules
    def _emitEvent(self, source: str, result: str) -> None:
        """SendEvent."""
        self.info("Found a TLD with the target's name: " + result)
        self.results[result] = True

        # Inform listening modules
        if self.opts['activeonly']:
            if self.checkForStop():
                return

            pageContent = self.fetch_url('http://' + result,
                                           timeout=self.opts['_fetchtimeout'],
                                           useragent=self.opts['_useragent'],
                                           noLog=True,
                                           verify=False)
            if pageContent is not None and pageContent.get('content') is not None:
                evt = SpiderFootEvent(
                    "SIMILARDOMAIN", result, self.__name__, source)
                self.notifyListeners(evt)
        else:
            evt = SpiderFootEvent("SIMILARDOMAIN", result,
                                  self.__name__, source)
            self.notifyListeners(evt)

    @staticmethod
    def _made_from_address(host: str) -> bool:
        """Whether a name holds an IPv4 address: a provider's name for it (4.3.2.1.bc.example.net), not the user's own."""
        return bool(re.search(r"(?<![0-9])([0-9]{1,3}[.-]){3}[0-9]{1,3}(?![0-9])", host))

    # Search for similar sounding domains
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventData = event.data

        if eventData in self.results:
            return

        self.results[eventData] = True

        if not self.isTargetsName(eventData) or self._made_from_address(eventData):
            self.debug(f"{eventData} is not one of the target's own names, so no look-alikes are searched for")
            return

        keyword = self.sf.domainKeyword(eventData, self.opts['_internettlds'])

        if not keyword:
            self.error(f"Failed to extract keyword from {eventData}")
            return

        self.debug(f"Keyword extracted from {eventData}: {keyword}")

        if keyword in self.results:
            return

        self.results[keyword] = True

        # Look through all TLDs for the existence of this target keyword
        names = {}
        for tld in self.opts['_internettlds']:
            if not isinstance(tld, str):
                tld = str(tld.strip(), errors='ignore')
            else:
                tld = tld.strip()

            if tld.startswith("//") or len(tld) == 0:
                continue

            if tld.startswith("!") or tld.startswith("*") or tld.startswith(".."):
                continue

            if tld.endswith(".arpa"):
                continue

            tryDomain = keyword + "." + tld

            if not self.getTarget().matches(tryDomain, includeParents=True, includeChildren=True):
                names[tryDomain] = tld

        if names:
            self._search(names, event)

# End of sfp_tldsearch class
