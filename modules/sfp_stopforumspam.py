from __future__ import annotations

"""SpiderFoot plug-in module: StopForumSpam list."""

# -------------------------------------------------------------------------------
# Name:        sfp_stopforumspam
# Purpose:     Check if an IP address is one StopForumSpam has seen spamming in
#              the last seven days, from FireHOL's copy of that list.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import time
from email.utils import parsedate_to_datetime

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

STALE_DAYS = 30             # a copy that has not changed for this long is named


class sfp_stopforumspam(SpiderFootAsyncPlugin):
    """Check if an IP address is on StopForumSpam's list of recent spammers."""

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
        service=Service('StopForumSpam', 'https://www.stopforumspam.com', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "StopForumSpam",
        'summary': "Check if an IP address has been reported to StopForumSpam as a spammer in the last seven days.",
        'dataSource': {
            'website': "https://www.stopforumspam.com",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.stopforumspam.com/legal",
                "https://iplists.firehol.org/?ipset=stopforumspam_7d",
            ],
            'favIcon': "https://www.stopforumspam.com/favicon.ico",
            'logo': "https://www.stopforumspam.com/favicon.ico",
            'description': "StopForumSpam collects reports of addresses that spam forums, blogs and sign-up forms. "
            "Its data is free for non-commercial use. This module reads FireHOL's daily copy of the addresses "
            "seen in the last seven days and compares them on this server.",
        }
    }

    LIST_URL = "https://iplists.firehol.org/files/stopforumspam_7d.ipset"

    opts = {
        'checkaffiliates': True,
        'checknetblocks': True,
        'checksubnets': True,
        'cacheperiod': 18,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliate IP addresses?",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
        'checksubnets': "Check if any malicious IPs are found within the same subnet of the target?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
    }

    # Which option switches an event type on, and what a find is reported as
    CHECKS = {
        'IP_ADDRESS': (None, "IPADDR"),
        'AFFILIATE_IPADDR': ('checkaffiliates', "AFFILIATE_IPADDR"),
        'NETBLOCK_OWNER': ('checknetblocks', "NETBLOCK"),
        'NETBLOCK_MEMBER': ('checksubnets', "SUBNET"),
    }

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module. The list is fetched when there is first an address to check."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._spammers: set | None = None

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(self.CHECKS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [prefix + found for _, found in self.CHECKS.values() for prefix in ("MALICIOUS_", "BLACKLISTED_")]

    def parseList(self, content: str) -> set:
        """The addresses of the list, one a line."""
        return {line.strip() for line in content.split("\n") if self.sf.validIP(line.strip())}

    def retrieveList(self) -> set:
        """The list's addresses, from the cache or downloaded. Empty, with the gap named, if it could not be read."""
        cached = self.cache_get("stopforumspam_7d", self.opts["cacheperiod"])
        if cached:
            return set(cached.split("\n"))

        res = self.fetch_url(
            self.LIST_URL, timeout=max(30, self.opts['_fetchtimeout']), useragent=self.opts['_useragent']
        ) or {}
        code = res.get("code")
        spammers = self.parseList(res.get("content") or "") if code == "200" else set()
        if not spammers:
            gap = (f"The StopForumSpam list could not be read (HTTP {code or 'no answer'}), "
                   "so no address was compared with it.")
            self.error(gap)
            self.noteGap("list", gap)
            self.errorState = True
            return spammers

        days = self.daysUnchanged(res.get("headers"))
        if days > STALE_DAYS:
            self.noteGap("list", f"The StopForumSpam list has not changed for {days} days, "
                                 "so newer entries may be missing.")

        self.cache_put("stopforumspam_7d", "\n".join(sorted(spammers)))
        return spammers

    @staticmethod
    def daysUnchanged(headers: dict | None) -> int:
        """Days since the server says the list changed, or 0 if it does not say."""
        said = {str(k).lower(): v for k, v in (headers or {}).items()}.get("last-modified")
        try:
            return int((time.time() - parsedate_to_datetime(said).timestamp()) // 86400)
        except (TypeError, ValueError):
            return 0

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report an address, or a netblock holding one, that is on the list."""
        if self.errorState or event.eventType not in self.CHECKS:
            return

        option, found = self.CHECKS[event.eventType]
        if option and not self.opts.get(option, False):
            return

        eventData = event.data
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return
        self.results[eventData] = True

        if self._spammers is None:
            self._spammers = self.retrieveList()

        if found in ("NETBLOCK", "SUBNET"):
            netblock = IPNetwork(eventData)
            hits = sorted(ip for ip in self._spammers if IPAddress(ip) in netblock)
        else:
            hits = [eventData] if eventData in self._spammers else []
        if not hits:
            return

        shown = eventData if hits == [eventData] else f"{eventData}: {', '.join(hits)}"
        text = f"StopForumSpam [{shown}]\n<SFURL>{self.LIST_URL}</SFURL>"
        for prefix in ("MALICIOUS_", "BLACKLISTED_"):
            self.notifyListeners(SpiderFootEvent(prefix + found, text, self.__class__.__name__, event))

# End of sfp_stopforumspam class
