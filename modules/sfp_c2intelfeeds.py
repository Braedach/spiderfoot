from __future__ import annotations

"""SpiderFoot plug-in module: C2IntelFeeds."""

# -------------------------------------------------------------------------------
# Name:        sfp_c2intelfeeds
# Purpose:     Check if an IP address or host name is a command and control server
#              in the feeds at https://github.com/drb-ra/C2IntelFeeds
#
# Licence:     MIT (the module); the feeds are CC BY-NC-SA 4.0
# -------------------------------------------------------------------------------

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

_FEEDS = "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/"


class sfp_c2intelfeeds(SpiderFootAsyncPlugin):
    """Check if an IP address or host name is in C2IntelFeeds' command and control feeds."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('C2IntelFeeds', 'https://github.com/drb-ra/C2IntelFeeds', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "C2IntelFeeds",
        'summary': "Check if an IP address or host name was seen as a command and control server in the last 30 days.",
        'dataSource': {
            'website': "https://github.com/drb-ra/C2IntelFeeds",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://github.com/drb-ra/C2IntelFeeds#readme"],
            'favIcon': "https://github.com/favicon.ico",
            'logo': "https://github.com/favicon.ico",
            'description': "Command and control servers, such as Cobalt Strike, found by internet scanning and "
            "listed for 30 days after they were last seen. Licensed CC BY-NC-SA 4.0 (non-commercial).",
        }
    }

    # What each feed holds, and where it is
    FEEDS = {
        'ip': _FEEDS + "IPC2s-30day.csv",
        'name': _FEEDS + "domainC2s-30day-filter-abused.csv",
    }

    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'checknetblocks': True,
        'checksubnets': True,
        'cacheperiod': 18,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'checknetblocks': "Report if any servers in the feed are found within owned netblocks?",
        'checksubnets': "Check if any servers in the feed are found within the same subnet of the target?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
    }

    # Which feed an event is looked up in, the option that switches it on, and what a find is reported as
    CHECKS = {
        'IP_ADDRESS': ('ip', None, "IPADDR"),
        'AFFILIATE_IPADDR': ('ip', 'checkaffiliates', "AFFILIATE_IPADDR"),
        'NETBLOCK_OWNER': ('ip', 'checknetblocks', "NETBLOCK"),
        'NETBLOCK_MEMBER': ('ip', 'checksubnets', "SUBNET"),
        'INTERNET_NAME': ('name', None, "INTERNET_NAME"),
        'AFFILIATE_INTERNET_NAME': ('name', 'checkaffiliates', "AFFILIATE_INTERNET_NAME"),
        'CO_HOSTED_SITE': ('name', 'checkcohosts', "COHOST"),
    }

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module. A feed is fetched when there is first something to look up in it."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._feeds: dict = {}

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(self.CHECKS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [prefix + found for _, _, found in self.CHECKS.values() for prefix in ("MALICIOUS_", "BLACKLISTED_")]

    def parseFeed(self, kind: str, content: str) -> set:
        """The first column of a feed: addresses, or host names."""
        values = (line.split(",")[0].strip().lower() for line in content.split("\n") if not line.startswith("#"))
        if kind == 'ip':
            return {v for v in values if self.sf.validIP(v)}
        return {v for v in values if "." in v and " " not in v and "<" not in v}

    def retrieveFeed(self, kind: str) -> set:
        """A feed's entries, from the cache or downloaded. Empty, with the gap named, if it could not be read."""
        label = f"c2intelfeeds_{kind}"
        cached = self.cache_get(label, self.opts["cacheperiod"])
        if cached:
            return set(cached.split("\n"))

        res = self.fetch_url(
            self.FEEDS[kind], timeout=max(30, self.opts['_fetchtimeout']), useragent=self.opts['_useragent']
        ) or {}
        code = res.get("code")
        entries = self.parseFeed(kind, res.get("content") or "") if code == "200" else set()
        if not entries:
            gap = (f"The C2IntelFeeds {kind} feed could not be read (HTTP {code or 'no answer'}), "
                   "so nothing was compared with it.")
            self.error(gap)
            self.noteGap(label, gap)
            return entries

        self.cache_put(label, "\n".join(sorted(entries)))
        return entries

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report an address, netblock or host name that is in a feed."""
        if event.eventType not in self.CHECKS:
            return

        kind, option, found = self.CHECKS[event.eventType]
        if option and not self.opts.get(option, False):
            return

        eventData = event.data
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True

        # One attempt at each feed a scan: an unreadable one is not asked again, and the other carries on
        if kind not in self._feeds:
            self._feeds[kind] = self.retrieveFeed(kind)
        entries = self._feeds[kind]

        if found in ("NETBLOCK", "SUBNET"):
            netblock = IPNetwork(eventData)
            hits = sorted(ip for ip in entries if IPAddress(ip) in netblock)
        else:
            value = eventData.lower()
            hits = [eventData] if value in entries else []
        if not hits:
            return

        shown = eventData if hits == [eventData] else f"{eventData}: {', '.join(hits)}"
        text = f"C2IntelFeeds [{shown}]\n<SFURL>{self.FEEDS[kind]}</SFURL>"
        for prefix in ("MALICIOUS_", "BLACKLISTED_"):
            self.notifyListeners(SpiderFootEvent(prefix + found, text, self.__class__.__name__, event))

# End of sfp_c2intelfeeds class
