# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_spider
# Purpose:      SpiderFoot plug-in for spidering sites and returning meta data
#               for other plug-ins to consume.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     25/03/2012
# Copyright:   (c) Steve Micallef 2012
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: spider."""

import hashlib
import json
import re
import time
from collections import Counter
from typing import Any

from spiderfoot import SpiderFootEvent, SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins import quota_guard
from spiderfoot.scan_pace import answering
from spiderfoot.url_targets import TLS_PORTS
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


_URL_PARTS = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$", re.S)


def canonical_url(url):
    """Write an http(s) URL one way only: lower-case scheme and host, default port dropped.

    ``http://site:80/a`` and ``http://site/a`` are the same resource. Treating them as different URLs made the
    spider fetch, report and store every page of a site twice (343 of 2,505 URLs in one scan, 14%), once for each
    way a port-open event and a name event spelled the same address. Only the scheme, host and a default port
    change; the path, query and fragment are left exactly as found.
    """
    if not isinstance(url, str):
        return url
    m = _URL_PARTS.match(url)
    if not m:
        return url
    scheme, netloc, rest = m.group(1).lower(), m.group(2), m.group(3)
    if scheme not in ("http", "https") or not netloc:
        return url
    if "@" not in netloc:
        netloc = netloc.lower()
    if netloc.endswith(":443"):
        scheme = "https"            # "http://site:443" only ever gets the server's complaint about plain HTTP
    default = ":80" if scheme == "http" else ":443"
    if netloc.endswith(default):
        netloc = netloc[:-len(default)]
    return f"{scheme}://{netloc}{rest}"


class sfp_spider(SpiderFootAsyncPlugin):

    """Spidering of web-pages to extract content for searching."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "Web Spider",
        'summary': "Spidering of web-pages to extract content for searching.",
    }

    # Default options
    opts = {
        'robotsonly': False,  # only follow links specified by robots.txt
        'pausesec': 0,  # number of seconds to pause between fetches
        'maxpages': 100,  # max number of pages to fetch
        'maxlevels': 3,  # max number of levels to traverse within a site
        'usecookies': True,  # Use cookies?
        'start': ['http://', 'https://'],
        'filterfiles': ['png', 'gif', 'jpg', 'jpeg', 'tiff', 'tif', 'tar',
                        'pdf', 'ico', 'flv', 'mp4', 'mp3', 'avi', 'mpg', 'gz',
                        'mpeg', 'iso', 'dat', 'mov', 'swf', 'rar', 'exe', 'zip',
                        'bin', 'bz2', 'xsl', 'doc', 'docx', 'ppt', 'pptx', 'xls',
                        'xlsx', 'csv'],
        'filtermime': ['image/'],
        'filterusers': True,  # Don't follow /~user directories
        'nosubs': False,  # Should links to subdomains be ignored?
        'reportduplicates': False,
        'skipduplicatepages': True,
        'domainscansonly': False,
    }

    # Option descriptions
    optdescs = {
        'robotsonly': "Only follow links specified by robots.txt?",
        'usecookies': "Accept and use cookies?",
        'pausesec': "Number of seconds to pause between page fetches.",
        'start': "Prepend targets with these until you get a hit, to start spidering.",
        'maxpages': "Maximum number of pages to fetch per starting point identified.",
        'maxlevels': "Maximum levels to traverse per starting point (e.g. hostname or link identified by another module) identified.",
        'filterfiles': "File extensions to ignore (don't fetch them.)",
        'filtermime': "MIME types to ignore.",
        'filterusers': "Skip spidering of /~user directories?",
        'nosubs': "Skip spidering of subdomains of the target?",
        'reportduplicates': "Report links every time one is found, even if found before?",
        'skipduplicatepages': "When a fetched page has the same content as one already seen (the same site reached by "
                              "http and https, by name and by IP address, or a server that answers every path alike), "
                              "record its status and headers but do not store its content again. Its links are followed "
                              "once for each host name, because another host can have other pages behind the same one. "
                              "One scan of a small test site fetched the same 108 pages from 6 origins and produced "
                              "7,050 events.",
        'domainscansonly': "Crawl only in scans of a domain or host name, not of a person, phone number, email address or IP address?",
    }

    # If using robots.txt, this will get populated with filter rules
    robotsRules = dict()

    # Pages already fetched
    fetchedPages = None
    pageHashes = None       # content fingerprints of pages already processed, across every origin
    hostPages = None        # (host name, content fingerprint) of the pages whose links were followed

    # Events for links identified
    urlEvents = None

    # An open port without a page is asked again only when web servers are common there: 22 or 25 never gives one
    WEB_PORTS = TLS_PORTS | {80, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090}
    LAST_LOOK_TIMEOUT = 20      # seconds a page gets when its site is asked again at the end of the scan
    REFUSED_IN_A_ROW = 5        # refused pages after which the rest of a site is left for the end of the scan
    REFUSED_REST = 30           # seconds before the refused pages are asked for, when the site names no time
    REFUSED_PATIENCE = 900      # most seconds spent on refused pages at the end of the scan
    _refused: dict = {}         # page -> the last answer to it, for pages a site refused ("too many requests")
    _postponed: Any = ()        # (refused pages, their level, page count of their starting point), one for each interrupted level
    _late_pages = False         # reading the refused pages at the end of the scan
    _refused_until = 0.0        # when the site said it would answer again (time.monotonic)
    _no_reply: dict = {}        # hosts and ports without an answer, and the event each came from (its own dict from setup)

    # Tracked cookies per site
    siteCookies = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.fetchedPages = self.tempStorage()
        self.pageHashes = self.tempStorage()
        self.hostPages = self.tempStorage()
        self.urlEvents = self.tempStorage()
        self.siteCookies = self.tempStorage()
        self._refused = {}
        self._postponed = []
        self._refused_until = 0.0
        self._no_reply = {}
        self.__dataSource__ = "Target Website"
    # Search engines and DNS lookups provide INTERNET_NAME.
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        # TCP_PORT_OPEN (a port a scanner actually found open, e.g. naabu) is tried the
        # same way as INTERNET_NAME below - the event data is already "host:port", so
        # http(s)://<data> probes that exact port instead of the implicit 80/443 a bare
        # hostname gets. Without it a web app on any other port (found live: OWASP Juice
        # Shop on 3000) is never spidered at all ("No reply from <host>, aborting").
        return ["LINKED_URL_INTERNAL", "INTERNET_NAME", "TCP_PORT_OPEN"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "WEBSERVER_HTTPHEADERS",
            "HTTP_CODE",
            "LINKED_URL_INTERNAL",
            "LINKED_URL_EXTERNAL",
            "TARGET_WEB_CONTENT",
            "TARGET_WEB_CONTENT_TYPE"
        ]

    def _turned_away(self, fetched: dict | None) -> bool:
        """True for "too many requests", and for "not available" with a time to come back: the page was not read."""
        code = str((fetched or {}).get('code') or '')
        wait = quota_guard.retry_after_seconds(fetched)
        if code != '429' and not (code == '503' and wait is not None):
            return False
        self._refused_until = max(self._refused_until, time.monotonic() + (wait or 0))
        return True

    def processUrl(self, url: str) -> dict:
        """Fetch data from a URL and obtain all links that should be followed.

        Args:
            url (str): URL to fetch

        Returns:
            dict: links identified in URL content
        """
        site = self.sf.urlFQDN(url)
        cookies = None

        # Filter out certain file types (if user chooses to)
        if list(filter(lambda ext: url.lower().split('?')[0].endswith('.' + ext.lower()), self.opts['filterfiles'])):
            # self.debug(f"Ignoring URL with filtered file extension: {link}")
            return None

        if site in self.siteCookies:
            self.debug(
                f"Restoring cookies for {site}: {self.siteCookies[site]}")
            cookies = self.siteCookies[site]

        # Fetch the contents of the supplied URL
        fetched = self.fetch_url(
            url,
            cookies=cookies,
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            sizeLimit=10000000,
            verify=False
        )
        if self._turned_away(fetched):
            self._refused[url] = fetched
            return None
        self._refused.pop(url, None)
        self.fetchedPages[url] = True

        if not fetched:
            return None

        # Track cookies a site has sent, then send the back in subsquent requests
        if self.opts['usecookies'] and fetched['headers'] is not None:
            if fetched['headers'].get('Set-Cookie'):
                self.siteCookies[site] = fetched['headers'].get('Set-Cookie')
                self.debug(
                    f"Saving cookies for {site}: {self.siteCookies[site]}")

        if url not in self.urlEvents:
            self.error(
                f"Unexpected state: URL not found in urlEvents tracking dict: {url}")
            self.urlEvents[url] = None

        duplicate = self.opts.get('skipduplicatepages', True) and self._is_duplicate_page(fetched)

        # Notify modules about the content obtained. A duplicate page still reports its status and headers (they can
        # differ per origin, e.g. http versus https) but not its content again.
        self.contentNotify(url, dict(fetched, content=None) if duplicate else fetched, self.urlEvents[url])

        real_url = fetched['realurl']
        real_url = canonical_url(real_url)
        if real_url and real_url != url:
            # self.debug(f"Redirect of {url} to {real_url}")
            # Store the content for the redirect so that it isn't fetched again
            self.fetchedPages[real_url] = True
            # Notify modules about the new link
            self.urlEvents[real_url] = self.linkNotify(
                real_url, self.urlEvents[url])
            if not fetched.get('redirect_refused'):
                url = real_url  # override the URL if we had a redirect

        data = fetched['content']

        if not data:
            return None

        if self.opts.get('skipduplicatepages', True) and self._followed_on_this_host(fetched, url):
            self.debug(f"Not following links at {url}: same content as a page already processed on this host.")
            return None

        if isinstance(data, bytes):
            data = data.decode('utf-8', errors='replace')

        # Extract links from the content
        links = SpiderFootHelpers.extractLinksFromHtml(
            url,
            data,
            self.getTarget().getNames()
        )

        if not links:
            self.debug(f"No links found at {url}")
            return None

        # One spelling per URL (see canonical_url): keep the first value seen for each
        links = {canonical_url(k): v for k, v in reversed(list(links.items()))}

        # Notify modules about the links found
        # Aside from the first URL, this will be the first time a new
        # URL is spotted.
        for link in links:
            if not self.opts['reportduplicates']:
                if link in self.urlEvents:
                    continue
            # Supply the SpiderFootEvent of the parent URL as the parent
            self.urlEvents[link] = self.linkNotify(link, self.urlEvents[url])

        self.debug(f"Links found from parsing: {links.keys()}")
        return links

    @staticmethod
    def _page_fingerprint(content) -> str | None:
        """Fingerprint of a page's content that ignores which host it was fetched from, and whitespace."""
        from spiderfoot.sflib.catchall import content_fingerprint
        return content_fingerprint(content)

    def _is_duplicate_page(self, fetched: dict) -> bool:
        """True when this page's content was already processed (the first sighting is remembered)."""
        try:
            fp = self._page_fingerprint(fetched.get('content'))
            if fp is None:
                return False
            if fp in self.pageHashes:
                return True
            self.pageHashes[fp] = True
            return False
        except Exception:
            return False

    def _followed_on_this_host(self, fetched: dict, url: str) -> bool:
        """True when the links of this content were already followed on the host name of ``url``; the first time is
        remembered. The same page on another host name is followed: its relative links lead to that host's own pages."""
        fp = self._page_fingerprint(fetched.get('content'))
        if fp is None:
            return False
        key = (self.sf.urlFQDN(url), fp)
        if key in self.hostPages:
            return True
        self.hostPages[key] = True
        return False

    def cleanLinks(self, links: list) -> list:
        """Clear out links that we don't want to follow.

        Args:
            links (list): links

        Returns:
            list: links suitable for spidering
        """
        returnLinks = dict()

        for link in links:
            linkBase = SpiderFootHelpers.urlBaseUrl(link)
            linkFQDN = self.sf.urlFQDN(link)

            # Skip external sites (typical behaviour..)
            if not self.getTarget().matches(linkFQDN):
                # self.debug('Ignoring external site: ' + link)
                continue

            # Optionally skip sub-domain sites
            if self.opts['nosubs'] and not \
                    self.getTarget().matches(linkFQDN, includeChildren=False):
                # self.debug("Ignoring subdomain: " + link)
                continue

            # Skip parent domain sites
            if not self.getTarget().matches(linkFQDN, includeParents=False):
                # self.debug("Ignoring parent domain: " + link)
                continue

            # Optionally skip user directories
            if self.opts['filterusers'] and '/~' in link:
                # self.debug("Ignoring user folder: " + link)
                continue

            # If we are respecting robots.txt, filter those out too
            if linkBase in self.robotsRules and self.opts['robotsonly']:
                if list(filter(lambda blocked: type(blocked).lower(blocked) in link.lower() or blocked == '*', self.robotsRules[linkBase])):
                    # self.debug("Ignoring page found in robots.txt: " + link)
                    continue

            # All tests passed, add link to be spidered
            self.debug(f"Adding URL for spidering: {link}")
            returnLinks[link] = links[link]

        return list(returnLinks.keys())

    # Notify listening modules about links
    def linkNotify(self, url: str, parentEvent: SpiderFootEvent = None) -> SpiderFootEvent:
        """LinkNotify."""
        if not isinstance(url, str):
            url = str(url, "utf-8", errors='replace')
        if self.getTarget().matches(self.sf.urlFQDN(url)):
            utype = "LINKED_URL_INTERNAL"
        else:
            utype = "LINKED_URL_EXTERNAL"

        event = SpiderFootEvent(utype, url, self.__name__, parentEvent)
        self.notifyListeners(event)
        return event

    # Notify listening modules about raw data and others
    def contentNotify(self, url: str, httpresult: dict, parentEvent: SpiderFootEvent = None) -> None:
        """ContentNotify."""
        if not isinstance(httpresult, dict):
            return

        event = SpiderFootEvent(
            "HTTP_CODE",
            str(httpresult['code']),
            self.__name__,
            parentEvent
        )
        event.actualSource = url
        self.notifyListeners(event)

        store_content = True
        headers = httpresult.get('headers')

        if headers:
            event = SpiderFootEvent(
                "WEBSERVER_HTTPHEADERS",
                json.dumps(headers, ensure_ascii=False),
                self.__name__,
                parentEvent
            )
            event.actualSource = url
            self.notifyListeners(event)

            ctype = headers.get('content-type')
            if ctype:
                for mt in self.opts['filtermime']:
                    if ctype.startswith(mt):
                        store_content = False

                event = SpiderFootEvent(
                    "TARGET_WEB_CONTENT_TYPE",
                    ctype.replace(" ", "").lower(),
                    self.__name__,
                    parentEvent
                )
                event.actualSource = url
                self.notifyListeners(event)

        if store_content:
            content = httpresult.get('content')
            if content:
                event = SpiderFootEvent(
                    "TARGET_WEB_CONTENT",
                    str(content),
                    self.__name__,
                    parentEvent
                )
                event.actualSource = url
                self.notifyListeners(event)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        spiderTarget = None

        # A name, username or phone number has no site of its own, and every host found in such a scan counts as its
        if self.opts['domainscansonly'] and self.getTarget().targetType != "INTERNET_NAME":
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't spider links we find ourselves
        if srcModuleName == "sfp_spider":
            self.debug(f"Ignoring {eventName}, from self.")
            return None

        if eventName == "LINKED_URL_INTERNAL":
            eventData = canonical_url(eventData)

        if eventData in self.urlEvents:
            self.debug(
                f"Ignoring {eventData} as already spidered or is being spidered.")
            return None

        self.urlEvents[eventData] = event

        # Determine where to start spidering from if it's an INTERNET_NAME or
        # TCP_PORT_OPEN event. eventData is "host" for the former, "host:port" for the
        # latter - prefix + eventData gives http(s)://host or http(s)://host:port either
        # way, so the same probe loop handles both.
        if eventName in ("INTERNET_NAME", "TCP_PORT_OPEN"):
            prefix = self._find_site(eventData)
            if prefix is not None:
                spiderTarget = canonical_url(prefix + eventData)
                if spiderTarget in self.urlEvents or spiderTarget in self.fetchedPages:
                    # "host", "host:80" and "http://host" all name this site: spider it once
                    self.debug(f"Ignoring {spiderTarget} as already spidered or is being spidered.")
                    return None
                evt = SpiderFootEvent(
                    "LINKED_URL_INTERNAL",
                    spiderTarget,
                    self.__name__,
                    event
                )
                self.notifyListeners(evt)
        else:
            spiderTarget = eventData

        if not spiderTarget:
            self.info(f"No reply from {eventData}, aborting.")
            port = eventData.rsplit(":", 1)[-1]
            if eventName == "INTERNET_NAME" or port.isdigit() and int(port) in self.WEB_PORTS:
                self._no_reply[eventData] = event
            return None

        self.debug(f"Initiating spider of {spiderTarget} from {srcModuleName}")

        # Link the spidered URL to the event that triggered it
        self.urlEvents[spiderTarget] = event
        return self.spiderFrom(spiderTarget)

    def _find_site(self, address: str) -> str | None:
        """The way to reach a web server at a "host" or "host:port": one of the 'start' prefixes, or None.

        On a TLS port https comes first, and an HTTP 400 is used only when no other prefix gives something better: it is
        what a TLS port answers to plain HTTP. That page used to be taken for the site, so the site was never crawled.
        """
        prefixes = list(self.opts['start'])
        port = address.rsplit(":", 1)[-1]
        if port.isdigit() and int(port) in TLS_PORTS:
            prefixes.sort(key=lambda prefix: not prefix.lower().startswith("https"))
        refused = None
        for prefix in prefixes:
            res = self.fetch_url(
                prefix + address,
                timeout=self.opts['_fetchtimeout'],
                useragent=self.opts['_useragent'],
                verify=False
            )
            if not res or res['content'] is None:
                continue
            if str(res.get('code')) != '400':
                return prefix
            refused = refused or prefix
        return refused

    def finish(self) -> None:
        """The scan is quiet now: a second look at what gave no page before."""
        self._ask_silent_sites()
        if self._refused and not self.errorState:
            self._read_refused()

    def _ask_silent_sites(self) -> None:
        """Ask the sites that gave no answer once more, when something does listen there."""
        waiting, self._no_reply = self._no_reply, {}
        if self.errorState or not waiting or self.checkForStop():
            return
        places = {}
        for address in waiting:
            host, _, port = address.rpartition(":")
            places[address] = (host.strip("[]"), (int(port),)) if host and port.isdigit() else (address, (443, 80))
        there = answering(places)
        patient = self.opts['_fetchtimeout']
        self.opts['_fetchtimeout'] = max(int(patient), self.LAST_LOOK_TIMEOUT)
        try:
            for address in there:
                if self.checkForStop():
                    return
                self.info(f"{address} gave no page before. It accepts connections, so it is asked once more.")
                self.urlEvents.pop(address, None)
                self.handleEvent(waiting[address])
        finally:
            self.opts['_fetchtimeout'] = patient
            self._no_reply = {}

    def spiderFrom(self, startingPoint: str) -> None:
        """Crawl a site from one page on."""
        # Are we respecting robots.txt?
        if self.opts['robotsonly']:
            targetBase = SpiderFootHelpers.urlBaseUrl(startingPoint)
            if targetBase not in self.robotsRules:
                res = self.fetch_url(
                    targetBase + '/robots.txt',
                    timeout=self.opts['_fetchtimeout'],
                    useragent=self.opts['_useragent'],
                    verify=False
                )
                if res:
                    robots_txt = res['content']
                    if robots_txt:
                        self.debug(f"robots.txt contents: {robots_txt}")
                        self.robotsRules[targetBase] = SpiderFootHelpers.extractUrlsFromRobotsTxt(
                            robots_txt)

        # First iteration we are starting with the target link.
        self._crawl([canonical_url(startingPoint)], 0, {"pages": 0})

    def _crawl(self, nextLinks: list, levelsTraversed: int, fetched: dict) -> None:
        """Fetch ``nextLinks`` and what they link to, while the number of pages is below max pages and the depth is at most max
        levels (the first level is the starting point). Pages the site refuses are kept for the end of the scan, with the
        level they are on. ``fetched`` counts the pages of this starting point, without the refused ones."""
        while fetched["pages"] < self.opts['maxpages'] and levelsTraversed <= self.opts['maxlevels']:
            if not nextLinks:
                self.info("No more links to spider, finishing.")
                return

            # Fetch content from the new links
            links = dict()
            refused, in_a_row = [], 0
            for link in nextLinks:
                if self.checkForStop():
                    return

                if link in self.fetchedPages:
                    self.debug(f"Already fetched {link}, skipping.")
                    continue
                if in_a_row >= self.REFUSED_IN_A_ROW or link in self._refused and not self._late_pages:
                    refused.append(link)        # not asked for now: the site turns everything away
                    self._refused.setdefault(link, None)
                    continue

                self.debug(f"Fetching fresh content from: {link}")

                time.sleep(self.opts['pausesec'])

                freshLinks = self.processUrl(link)
                if link in self._refused:
                    refused.append(link)
                    in_a_row += 1
                    continue
                in_a_row = 0
                if freshLinks:
                    links.update(freshLinks)

                fetched["pages"] += 1
                if fetched["pages"] >= self.opts['maxpages']:
                    self.info(
                        f"Maximum number of pages ({self.opts['maxpages']}) reached.")
                    break
            if refused:
                self._postponed.append((refused, levelsTraversed, fetched))
            if fetched["pages"] >= self.opts['maxpages']:
                return

            nextLinks = self.cleanLinks(links)
            self.debug(f"Found links: {nextLinks}")

            # We've scanned through another layer of the site
            levelsTraversed += 1
            self.debug(f"At level: {levelsTraversed}, Pages: {fetched['pages']}")
            if levelsTraversed > self.opts['maxlevels']:
                self.info(
                    f"Maximum number of levels ({self.opts['maxlevels']}) reached.")

    def _read_refused(self) -> None:
        """At the end of the scan: ask for the refused pages again, slowly, and name those that stay unread."""
        self._late_pages = True
        until = time.monotonic() + self.REFUSED_PATIENCE
        rest = self.REFUSED_REST
        while self._postponed and not self.checkForStop():
            wait = max(rest, self._refused_until - time.monotonic())
            if time.monotonic() + wait > until or not self._pause(wait):
                break
            self.__dict__.get("_rate_gave_up", set()).clear()
            read = len(self.fetchedPages)
            todo, self._postponed = self._postponed, []
            self.info(f"Asking again for {len(self._refused)} page(s) that were refused before.")
            for number, (pages, level, fetched) in enumerate(todo):
                if self.checkForStop() or time.monotonic() > until:
                    self._postponed += todo[number:]
                    break
                self._crawl(pages, level, fetched)
            if len(self.fetchedPages) == read:
                if rest > self.REFUSED_REST:
                    break                       # twice without a single page
                rest *= 3
            else:
                rest = self.REFUSED_REST
        self._late_pages = False
        self._postponed = []
        unread, self._refused = {u: a for u, a in self._refused.items() if u not in self.fetchedPages}, {}
        if not unread or self.checkForStop():
            return
        for url, answer in unread.items():
            if answer:                          # the code belongs in the results; the error page is not the site's content
                self.contentNotify(url, dict(answer, content=None), self.urlEvents.get(url))
        self._unchecked["rate-limited"] += len(unread)
        sites = Counter(self.sf.urlFQDN(url) for url in unread)
        self.error(f"{len(unread)} page(s) were not read, because the site refused them with \"too many requests\", also at the "
                   "end of the scan: " + ", ".join(f"{site} {n}" for site, n in sites.most_common(20)))
        self.info("Pages not read: " + ", ".join(list(unread)[:200]) + (" ..." if len(unread) > 200 else ""))

# End of sfp_spider class
