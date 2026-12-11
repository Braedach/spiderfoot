from __future__ import annotations

"""SpiderFoot plug-in module: myspace."""

# -------------------------------------------------------------------------------
# Name:         sfp_myspace
# Purpose:      Query MySpace for username and location information.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2018-10-07
# Copyright:   (c) bcoles 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
from urllib.parse import quote

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_myspace(SpiderFootAsyncPlugin):

    """Gather username and location from MySpace.com profiles."""

    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.IDENTIFIER_CHECK,
        service=Service('MySpace', 'https://myspace.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "MySpace",
        'summary': "Gather username and location from MySpace.com profiles.",
        'dataSource': {
            'website': "https://myspace.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.programmableweb.com/api/myspace"
            ],
            'favIcon': "https://x.myspacecdn.com/new/common/images/favicons/favicon.ico",
            'logo': "https://x.myspacecdn.com/new/common/images/favicons/114-Retina-iPhone.png",
            'description': "Myspace is a place where people come to connect, discover, and share.\n"
            "Through an open design, compelling editorial features, "
            "and analytics-based recommendations, Myspace creates a creative community "
            "of people who connect around mutual affinity and inspiration for the purpose "
            "of shaping, sharing, and discovering what's next.",
        }
    }

    # MySpace is often very slow to answer, so it gets longer than the global fetch timeout
    opts = {
        'timeout': 20,
    }

    optdescs = {
        'timeout': "Seconds to wait for MySpace to answer. It is often slow, and often unavailable.",
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.__dataSource__ = "MySpace.com"
        self.results = self.tempStorage()
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["EMAILADDR", "SOCIAL_MEDIA"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["SOCIAL_MEDIA", "GEOINFO"]

    def _fetch(self, url: str) -> str | None:
        """Fetch a MySpace page; None, with a warning saying why, if MySpace did not answer it."""
        res = self.fetch_url(url, timeout=int(self.opts['timeout']), useragent=self.opts['_useragent']) or {}
        code = str(res.get('code') or '')

        if code.startswith('5'):
            self.warning(f"MySpace is not answering (HTTP {code}), so this check was skipped")
            return None

        if res.get('content') is None:
            self.warning(f"MySpace did not answer ({res.get('status') or 'no response'}), so this check was skipped")
            return None

        return str(res['content'])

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

        # Search by email address
        if eventName == "EMAILADDR":
            email = eventData
            content = self._fetch("https://myspace.com/search/people?q=" + quote(email, safe='@'))
            if content is None:
                return

            # Extract HTML containing potential profile matches
            profiles = re.findall(
                r'<a href="/[a-zA-Z0-9_]+">[^<]+</a></h6>', content)

            if not profiles:
                self.debug(f"No profiles found for e-mail: {email}")
                return

            # The first result is the closest match, but whether it's an exact match is unknown.
            profile = profiles[0]

            # Check for email address as name, at the risk of missed results.
            try:
                matches = re.findall(r'<a href=\"\/([a-zA-Z0-9_]+)\".*[\&; :\"\#\*\(\"\'\;\,\>\.\?\!]+' +
                                     re.escape(email) + r'[\&; :\"\#\*\)\"\'\;\,\<\.\?\!]+', profile, re.IGNORECASE)
            except Exception as e:
                self.debug("Malformed e-mail address, skipping.")
                return

            if not matches:
                self.debug("No concrete match for that e-mail.")
                return

            name = matches[0]
            e = SpiderFootEvent(
                "SOCIAL_MEDIA",
                f"MySpace: <SFURL>https://myspace.com/{name}</SFURL>",
                self.__name__,
                event
            )
            self.notifyListeners(e)

        # Retrieve location from MySpace profile
        if eventName == "SOCIAL_MEDIA":
            try:
                network = eventData.split(": ")[0]
                url = eventData.split(": ")[1].replace(
                    "<SFURL>", "").replace("</SFURL>", "")
            except Exception as e:
                self.debug(f"Unable to parse SOCIAL_MEDIA: {eventData} ({e})")
                return

            if network != "MySpace":
                self.debug(
                    f"Skipping social network profile, {url}, as not a MySpace profile")
                return

            content = self._fetch(url)
            if content is None:
                return

            data = re.findall(
                r'<div class="location_[^"]+" data-display-text="(.+?)"', content)

            if not data:
                return

            location = data[0]

            if len(location) < 5 or len(location) > 100:
                self.debug("Skipping likely invalid location.")
                return

            e = SpiderFootEvent("GEOINFO", location, self.__name__, event)
            self.notifyListeners(e)

# End of sfp_myspace class
