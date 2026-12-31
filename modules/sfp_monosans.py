from __future__ import annotations

"""SpiderFoot plug-in module: monosans open proxy list."""

# -------------------------------------------------------------------------------
# Name:        sfp_monosans
# Purpose:     Check if an IP address is in the open proxy list published at
#              https://github.com/monosans/proxy-list
#
# Licence:     MIT
# -------------------------------------------------------------------------------

import json

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_monosans(SpiderFootAsyncPlugin):
    """Check if an IP address is in monosans' open proxy list."""

    module_type = ModuleType(
        category=Category.SECONDARY_NETWORKS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('monosans Open Proxies', 'https://github.com/monosans/proxy-list', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "monosans Open Proxies",
        'summary': "Check if an IP address is in the open proxy list published by monosans on GitHub.",
        'dataSource': {
            'website': "https://github.com/monosans/proxy-list",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://github.com/monosans/proxy-list#readme"],
            'favIcon': "https://github.com/favicon.ico",
            'logo': "https://raw.githubusercontent.com/monosans/proxy-list/main/assets/logo.svg",
            'description': "HTTP and SOCKS proxies that are open to anyone, collected from public sources and "
            "checked again every hour. Published under the MIT licence. An address in the list was working as a "
            "proxy when it was last checked.",
        }
    }

    LIST_URL = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json"

    opts = {
        'checkaffiliates': True,
        'checknetblocks': True,
        'checksubnets': True,
        'cacheperiod': 1,
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checknetblocks': "Report if any open proxies are found within owned netblocks?",
        'checksubnets': "Check if any open proxies are found within the same subnet of the target?",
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
        self._proxies: set | None = None

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(self.CHECKS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [prefix + found for _, found in self.CHECKS.values() for prefix in ("MALICIOUS_", "BLACKLISTED_")]

    def parseList(self, content: str) -> set:
        """The addresses of the list: each proxy's own, and the one its traffic leaves from."""
        try:
            entries = json.loads(content)
        except ValueError:
            return set()
        if not isinstance(entries, list):
            return set()
        return {ip for entry in entries if isinstance(entry, dict)
                for ip in (entry.get("host"), entry.get("exit_ip"))
                if isinstance(ip, str) and (self.sf.validIP(ip) or self.sf.validIP6(ip))}

    def retrieveProxies(self) -> set:
        """The list's addresses, from the cache or downloaded. Empty, with the gap named, if it could not be read."""
        cached = self.cache_get("monosans_proxies", self.opts["cacheperiod"])
        if cached:
            return set(cached.split("\n"))

        res = self.fetch_url(
            self.LIST_URL, timeout=max(30, self.opts['_fetchtimeout']), useragent=self.opts['_useragent']
        ) or {}
        code = res.get("code")
        proxies = self.parseList(res.get("content") or "") if code == "200" else set()
        if not proxies:
            gap = (f"monosans' proxy list could not be read (HTTP {code or 'no answer'}), "
                   "so no address was compared with it.")
            self.error(gap)
            self.noteGap("list", gap)
            self.errorState = True
            return proxies

        # Only the addresses are kept
        self.cache_put("monosans_proxies", "\n".join(sorted(proxies)))
        return proxies

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report an address, or a netblock holding one, that is in the list."""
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

        if self._proxies is None:
            self._proxies = self.retrieveProxies()

        if found in ("NETBLOCK", "SUBNET"):
            netblock = IPNetwork(eventData)
            hits = sorted(ip for ip in self._proxies if IPAddress(ip) in netblock)
        else:
            hits = [eventData] if eventData in self._proxies else []
        if not hits:
            return

        shown = eventData if hits == [eventData] else f"{eventData}: {', '.join(hits)}"
        text = f"monosans Open Proxies [{shown}]\n<SFURL>{self.LIST_URL}</SFURL>"
        for prefix in ("MALICIOUS_", "BLACKLISTED_"):
            self.notifyListeners(SpiderFootEvent(prefix + found, text, self.__class__.__name__, event))

# End of sfp_monosans class
