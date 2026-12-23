from __future__ import annotations

"""SpiderFoot plug-in module: searxng."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_searxng
# Purpose:      Search the web for a person's name, email address, phone number or username through the
#               administrator's OWN SearXNG server, and report the pages that come back.
#               SearXNG: https://docs.searxng.org/ (AGPL; run by the owner, not bundled)
#
# Created:      16/11/2026
# Licence:      MIT
# -------------------------------------------------------------------------------

import re

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.web_search import WebSearch
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

try:                                        # phone formats (international, national): optional
    import phonenumbers
except ImportError:                         # pragma: no cover
    phonenumbers = None

_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{3,63}$")


class sfp_searxng(SpiderFootAsyncPlugin):

    """Search the web for a person, email address, phone number or username through your own SearXNG server."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Web Search (SearXNG)', 'https://docs.searxng.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Web Search (SearXNG)",
        'summary': "Search the web, in quotes, for a person's name, email address, phone number or username through "
                   "your own SearXNG server (Settings > Web Search), and report the pages that come back, each marked "
                   "with whether the searched term really appears in it.",
        'dataSource': {
            'website': "https://docs.searxng.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://docs.searxng.org/dev/search_api.html"],
            'description': "A metasearch engine you run yourself. SpiderFoot sends each search to your server, which "
                           "queries the search engines behind it.",
        },
    }

    # Module options. The server address, switch and limits are global settings (Settings > Web Search).
    opts = {
        'person_targets_only': True,
    }

    optdescs = {
        'person_targets_only': "Only act when the scan is about a person (a name, email address, username or phone number). "
                               "Off = also search for every email address and name found during other scans, such as staff "
                               "listed on a company's website, which sends those people's details to the search engines.",
    }

    # Target types that mean the user asked about a person
    PERSON_TARGETS = ("HUMAN_NAME", "EMAILADDR", "USERNAME", "PHONE_NUMBER")

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "Web search through SearXNG"
        self._web = WebSearch(self)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["HUMAN_NAME", "EMAILADDR", "PHONE_NUMBER", "USERNAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["SEARCH_ENGINE_WEB_CONTENT"]

    def _person_scan(self) -> bool:
        """True when this module may act: the scan is about a person, or the user turned the restriction off."""
        if not self.opts.get('person_targets_only', True):
            return True
        try:
            return self.getTarget().targetType in self.PERSON_TARGETS
        except Exception:
            return False

    # ----------------------------------------------------------------------------------------- queries

    @staticmethod
    def _phone_forms(number: str) -> list[str]:
        """The ways a phone number is written on web pages: international, national and bare digits."""
        forms = [number.strip()]
        if phonenumbers is not None:
            try:
                parsed = phonenumbers.parse(number)
                forms += [phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                          phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
                          phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)]
            except Exception:
                pass
        seen: list[str] = []
        for f in forms:
            if f and f not in seen:
                seen.append(f)
        return seen[:4]

    def _queries(self, event_type: str, data: str) -> list[str]:
        """The searches for an event: each term quoted, so only pages with the exact term match."""
        data = data.replace('"', "").strip()
        if not data:
            return []
        if event_type == "PHONE_NUMBER":
            return [f'"{form}"' for form in self._phone_forms(data)]
        if event_type == "USERNAME" and not _USERNAME.match(data):
            return []
        return [f'"{data}"']

    @staticmethod
    def _digits(text: str) -> str:
        return re.sub(r"\D", "", text)

    def _term_in(self, term: str, event_type: str, *texts: str) -> bool:
        """Whether the searched term appears in a result (phone numbers are compared digit by digit)."""
        haystack = " ".join(t for t in texts if t).lower()
        if event_type == "PHONE_NUMBER":
            digits = self._digits(term)
            national = digits[len(digits) - 9:] if len(digits) > 9 else digits
            return bool(national) and national in self._digits(haystack)
        return term.lower() in haystack

    # ----------------------------------------------------------------------------------------- handling

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Search for the event's term and report what comes back."""
        if self.errorState:
            return
        if not self._person_scan():
            self.debug("Not searching: this scan is not about a person (option person_targets_only).")
            return

        term = str(event.data).strip().strip('"').strip()
        key = f"{event.eventType}|{term.lower()}"
        if not term or key in self.results:
            return
        self.results[key] = True

        for query in self._queries(event.eventType, term):
            results = self._web.search(query)
            if results is not None:
                self._report(event, term, query, results)

    def _report(self, event: SpiderFootEvent, term: str, query: str, results: list[dict]) -> None:
        """Report the results of one search."""
        found = 0
        skipped = 0
        for item in results:
            title = " ".join(str(item.get('title') or "").split())
            snippet = " ".join(str(item.get('content') or "").split())
            link = str(item['url'])
            dedupe = f"{link}|{query}"
            if dedupe in self.results:
                continue
            self.results[dedupe] = True
            engines = item.get('engines') or ([item['engine']] if item.get('engine') else [])
            present = self._term_in(term, event.eventType, title, snippet, link)
            if event.eventType == "PHONE_NUMBER" and not present:
                # Search engines match digit fragments loosely even in quotes (a Japanese landline directory came back for
                # an Australian mobile number); a page that does not contain the whole number is not a result
                skipped += 1
                continue
            body = (f"{title}\n<SFURL>{link}</SFURL>\n{snippet}\n"
                    f"[search: {query}; engines: {', '.join(map(str, engines)) or 'unknown'}; "
                    f"the searched term {'appears' if present else 'does NOT appear'} in this result's title, link or snippet]")
            self.notifyListeners(SpiderFootEvent("SEARCH_ENGINE_WEB_CONTENT", body, self.__name__, event))
            found += 1
        note = f" ({skipped} left out: the number is not in the result)" if skipped else ""
        self.info(f"Web Search: {found} result(s) for {query}{note}")

# End of sfp_searxng class
