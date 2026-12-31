from __future__ import annotations

"""SpiderFoot plug-in module: StopForumSpam list."""

# -------------------------------------------------------------------------------
# Name:        sfp_stopforumspam
# Purpose:     Check if an IP address is one StopForumSpam has seen spamming in
#              the last seven days, from FireHOL's copy of that list.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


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
        'cacheperiod': 24,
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

    def retrieveList(self) -> set | None:
        """The list's addresses, from the kept copy or downloaded. None if there is no list to compare with."""
        return kept_list.load(self, "stopforumspam_7d", "The StopForumSpam list", [self.LIST_URL],
                              self.opts["cacheperiod"], 1000, parse=kept_list.parse_ips)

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
            if self._spammers is None:
                self.errorState = not self.answerMissing()
                return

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
