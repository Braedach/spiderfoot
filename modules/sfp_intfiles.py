from __future__ import annotations

"""SpiderFoot plug-in module: intfiles."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_intfiles
# Purpose:      From Spidered pages found, identifies files of potential interest.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     06/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.second_chance import PASSING_CODES
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_intfiles(SpiderFootAsyncPlugin):
    """Identifies potential files of interest, e.g. office documents, zip files."""

    __name__ = "sfp_intfiles"

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "Interesting File Finder",
        'summary': "Identifies files of interest linked from the target's website, e.g. office documents and zip files, and checks that the server really serves each one before reporting it.",
    }

    # Default options
    opts = {
        'fileexts': ["doc", "docx", "ppt", "pptx", "pdf", 'xls', 'xlsx', 'zip'],
        'verify': True,
        'verifytimeout': 15,
    }

    # Option descriptions
    optdescs = {
        'fileexts': "File extensions of files you consider interesting.",
        'verify': "Request each file (only its first few kilobytes) and report it only if the server really serves "
                  "it: HTTP 200, not an empty answer and not a web page. A link to a file that redirects to a login "
                  "page, or answers 404, is not an exposed file. Turn off to report every link with such an extension "
                  "without checking.",
        'verifytimeout': "Seconds to wait for each file when verifying.",
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self._no_answer = {}        # file whose check got no answer -> its event, until finish() asks once more
        self._unknown = []          # files that were never checked
        self.__dataSource__ = "Target Website"
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["LINKED_URL_INTERNAL"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["INTERESTING_FILE"]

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

        if not self._interesting(eventData):
            return

        if self.opts.get('verify', True):
            why = self._not_served(eventData)
            if why:
                if why == self.NO_ANSWER:
                    self._no_answer[eventData] = event
                    self.info(f"{eventData} could not be checked, because the server did not answer. It is asked again at the end "
                              "of the scan.")
                else:
                    self.debug(f"Not reporting {eventData}: {why}")
                return

        self._report(eventData, event)

    def _report(self, url: str, event: SpiderFootEvent) -> None:
        self.notifyListeners(SpiderFootEvent("INTERESTING_FILE", url, self.__name__, event))

    NO_ANSWER = "no answer"
    GIVE_UP_AFTER = 3               # files in a row without an answer, after which the rest of that site is left

    def finish(self) -> None:
        """The scan is quiet now: ask once more for the files whose server did not answer, with twice the time, and name
        those that were never checked. Such a file may well be there."""
        waiting, self._no_answer = self._no_answer, {}
        silent: dict[str, int] = {}
        for url, event in waiting.items():
            host = self.sf.urlFQDN(url)
            why = self.NO_ANSWER
            if not self.checkForStop() and silent.get(host, 0) < self.GIVE_UP_AFTER:
                why = self._not_served(url, 2)
            if why == self.NO_ANSWER:
                silent[host] = silent.get(host, 0) + 1
                self._unknown.append(url)
                continue
            silent[host] = 0
            if why:
                self.debug(f"Not reporting {url}: {why}")
            else:
                self._report(url, event)
        if waiting and self._unknown:
            gap = (f"{len(self._unknown)} linked file(s) could not be checked, because the server gave no answer, also not at the end of "
                   f"the scan. They may be there: {self.someOf(self._unknown, 20)}.")
            self.error(gap)
            self.noteGap("files", gap)
        super().finish()

    def _interesting(self, url: str) -> bool:
        """True when the URL names a file with one of the configured extensions (in its path, or as a query value)."""
        exts = [e.strip().lower().lstrip(".") for e in self.opts['fileexts'] if e and e.strip()]
        if not exts:
            return False
        pattern = r"\.(?:" + "|".join(re.escape(e) for e in exts) + r")(?:$|[?&#])"
        return re.search(pattern, url.lower()) is not None

    def _not_served(self, url: str, patience: int = 1) -> str | None:
        """None when the server really serves the file; otherwise the reason it is not reported. NO_ANSWER says nothing about
        the file: a timeout, "too many requests", or a server that is out of order for a moment."""
        try:
            res = self.fetch_url(url, timeout=int(self.opts.get('verifytimeout', 15)) * patience,
                                 useragent=self.opts.get('_useragent', 'SpiderFoot'), sizeLimit=2048)
        except Exception as e:
            self.debug(f"{url} could not be checked ({type(e).__name__})")
            return self.NO_ANSWER
        if not res or not res.get('code') or str(res['code']) in PASSING_CODES:
            return self.NO_ANSWER
        if str(res.get('code')) != "200":
            return f"HTTP {res.get('code')} (a redirect or an error, not the file)"
        if not res.get('content'):
            return "an empty answer"
        ctype = ""
        for k, v in (res.get('headers') or {}).items():
            if str(k).lower() == "content-type":
                ctype = str(v).lower()
        if ctype.startswith("text/html") or ctype.startswith("application/xhtml"):
            return "the server answered with a web page, not the file"
        return None

# End of sfp_intfiles class
