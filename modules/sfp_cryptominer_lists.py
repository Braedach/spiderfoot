from __future__ import annotations

"""SpiderFoot plug-in module: cryptomining domain lists."""

# -------------------------------------------------------------------------------
# Name:        sfp_cryptominer_lists
# Purpose:     Check if a hostname is on a cryptomining or cryptojacking list:
#              the University of Toulouse Capitole (UT1) blacklist, CC BY-SA 4.0,
#              and the NoCoin filter list, MIT.
#
# Licence:     MIT
# -------------------------------------------------------------------------------

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_cryptominer_lists(SpiderFootAsyncPlugin):
    """Check if a hostname is on a cryptomining domain list."""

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
        service=Service('Cryptomining domain lists', 'https://dsi.ut-capitole.fr/blacklists/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Cryptomining domain lists",
        'summary': "Check if a hostname is on the University of Toulouse or NoCoin cryptomining lists.",
        'dataSource': {
            'website': "https://dsi.ut-capitole.fr/blacklists/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://dsi.ut-capitole.fr/blacklists/download/",
                "https://github.com/hoshsadiq/adblock-nocoin-list",
            ],
            'favIcon': "https://dsi.ut-capitole.fr/favicon.ico",
            'logo': "https://dsi.ut-capitole.fr/favicon.ico",
            'description': "Domains used to mine cryptocurrency in other people's browsers and machines, and mining "
            "pools. From the Université Toulouse Capitole blacklists (CC BY-SA 4.0, read from their Firebog copy) "
            "and the NoCoin filter list (MIT). The lists are downloaded and compared here, so no hostname is sent "
            "to anyone.",
        }
    }

    # key, name as said to the user, where to download it (in order), fewest names that can be the list
    LISTS = (
        ("ut1", "The University of Toulouse cryptomining list", (
            "https://v.firebog.net/hosts/Prigent-Crypto.txt",
            "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/cryptojacking/domains",
        ), 5000),
        ("nocoin", "The NoCoin list", (
            "https://adguardteam.github.io/HostlistsRegistry/assets/filter_8.txt",
            "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
        ), 100),
    )

    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 24,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to keep the downloaded lists before fetching them again.",
    }

    # Which option switches an event type on, and what a find is reported as
    CHECKS = {
        'INTERNET_NAME': (None, "INTERNET_NAME"),
        'AFFILIATE_INTERNET_NAME': ('checkaffiliates', "AFFILIATE_INTERNET_NAME"),
        'CO_HOSTED_SITE': ('checkcohosts', "COHOST"),
    }

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module. The lists are fetched when there is first a name to check."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._lists: list | None = None

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(self.CHECKS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [prefix + found for _, found in self.CHECKS.values() for prefix in ("MALICIOUS_", "BLACKLISTED_")]

    def retrieveLists(self) -> list:
        """The lists that could be read, as (name, download address, names)."""
        lists = []
        for key, what, urls, minimum in self.LISTS:
            names = kept_list.load(self, f"cryptomining_{key}", what, list(urls), self.opts["cacheperiod"], minimum)
            if names:
                lists.append((what, urls[0], names))
        return lists

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report a hostname that is on one of the lists."""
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

        if self._lists is None:
            self._lists = self.retrieveLists()
            if not self._lists:
                self.errorState = True
                return

        for what, url, names in self._lists:
            entry = kept_list.listed(eventData, names)
            if not entry:
                continue
            under = "" if entry == eventData.lower() else f" (listed as {entry})"
            text = f"{what} [{eventData}]{under}\n<SFURL>{url}</SFURL>"
            for prefix in ("MALICIOUS_", "BLACKLISTED_"):
                self.notifyListeners(SpiderFootEvent(prefix + found, text, self.__class__.__name__, event))
            return

# End of sfp_cryptominer_lists class
