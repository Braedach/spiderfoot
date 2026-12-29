from __future__ import annotations

"""SpiderFoot plug-in module: spamhaus."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_spamhaus
# Purpose:      SpiderFoot plug-in for looking up whether IPs/Netblocks/Domains
#               appear in the Spamhaus block lists, indicating potential open-relays,
#               open proxies, malicious servers, vulnerable servers, etc.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     07/01/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, LIMITED, OK, REFUSED, UNREACHABLE
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.sflib import dns_retry
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_spamhaus(SpiderFootAsyncPlugin):

    """Check if a netblock or IP address is in the Spamhaus Zen database."""

    ask_dns_again = True     # its answer is a few DNS lookups: asking again costs nothing
    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('dqs_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Spamhaus Zen', 'https://www.spamhaus.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Spamhaus Zen",
        'summary': "Check if a netblock or IP address is in the Spamhaus Zen database.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "Whether an address is on the lists most mail servers block by. Needs the key when the "
                          "scan uses a public DNS server, as recommended.",
                'plan': "Free for low volumes, not for commercial use.",
            },
            'website': "https://www.spamhaus.org/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://www.spamhaus.org/zen/",
                "https://www.spamhaus.org/organization/dnsblusage/",
                "https://www.spamhaus.org/datafeed/",
                "https://www.spamhaus.org/whitepapers/dnsbl_function/",
                "https://www.spamhaus.org/faq/section/DNSBL%20Usage"
            ],
            'favIcon': "https://www.spamhaus.org/favicon.ico",
            'logo': "https://www.spamhaus.org/images/sh_logo1.jpg",
            'description': "The Spamhaus Project is an international nonprofit organization that "
            "tracks spam and related cyber threats such as phishing, malware and botnets, "
            "provides realtime actionable and highly accurate threat intelligence to "
            "the Internet's major networks, corporations and security vendors, "
            "and works with law enforcement agencies to identify and pursue spam and malware sources worldwide. "
            "ZEN is the combination of all Spamhaus IP-based DNSBLs into one single powerful and comprehensive "
            "blocklist to make querying faster and simpler. It contains the SBL, SBLCSS, XBL and PBL blocklists.",
        }
    }

    opts = {
        'dqs_key': "",
        'netblocklookup': True,
        'maxnetblock': 24,
        'subnetlookup': True,
        'maxsubnet': 24
    }

    optdescs = {
        'dqs_key': "Spamhaus DQS key (free for non-commercial use, from https://www.spamhaus.com/data-access/free-data-query-service/). "
                   "Spamhaus refuses the free public zone (zen.spamhaus.org) when the lookup reaches it through a public or shared "
                   "resolver, which is what a home gateway forwarding to Cloudflare or Google is. A DQS key uses your own zone name "
                   "and works through any resolver. Blank = the public zone.",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of for blacklisting?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False

    checks = {
        '127.0.0.2': "Spamhaus (Zen) - Spammer",
        '127.0.0.3': "Spamhaus (Zen) - Spammer",
        '127.0.0.4': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.5': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.6': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.7': "Spamhaus (Zen) - Proxies, Trojans, etc.",
        '127.0.0.10': "Spamhaus (Zen) - Potential Spammer",
        '127.0.0.11': "Spamhaus (Zen) - Potential Spammer",
    }

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self._zoneChecked = False
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            'IP_ADDRESS',
            'AFFILIATE_IPADDR',
            'NETBLOCK_OWNER',
            'NETBLOCK_MEMBER'
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "BLACKLISTED_SUBNET",
            "BLACKLISTED_NETBLOCK",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
        ]

    # Swap 1.2.3.4 to 4.3.2.1
    def reverseAddr(self, ipaddr: str) -> str | None:
        """ReverseAddr."""
        if not self.sf.validIP(ipaddr):
            self.debug(f"Invalid IPv4 address {ipaddr}")
            return None
        return '.'.join(reversed(ipaddr.split('.')))

    def _zone(self) -> str:
        """The zone to ask: the keyed DQS zone when a key is set, else the public one."""
        key = str(self.opts.get('dqs_key') or "").strip()
        return f"{key}.zen.dq.spamhaus.net" if key else "zen.spamhaus.org"

    def testApiKey(self) -> KeyCheck:
        """Ask for Spamhaus's permanent test entry (127.0.0.2), the way a scan asks: a working zone always lists it."""
        keyed = bool(str(self.opts.get('dqs_key') or "").strip())
        answers = [str(r) for r in (self.resolve_host("2.0.0.127." + self._zone()) or [])]
        if any(a in self.checks for a in answers):
            return KeyCheck(OK, "Spamhaus answered its test entry: the DQS key works." if keyed else
                            "Spamhaus answered its test entry through the public zone (no DQS key is set).")
        if '127.255.255.255' in answers:
            return KeyCheck(LIMITED, "Spamhaus refused the lookup for excessive queries (127.255.255.255).")
        if '127.255.255.254' in answers:
            return KeyCheck(REFUSED, "Spamhaus refused the DQS key (127.255.255.254)." if keyed else
                            "Spamhaus refused the lookup because it came through a public or shared resolver "
                            "(127.255.255.254). Enter a free DQS key.")
        if keyed:
            return KeyCheck(REFUSED, "Spamhaus did not answer for its own test entry with this key: Spamhaus does not "
                            "recognise it (a key that was just created can take a while to start working, and the "
                            "key must be the DQS key from the portal), or Spamhaus could not be reached.")
        return KeyCheck(UNREACHABLE, "Spamhaus did not answer for its own test entry: it could not be reached.")

    def queryAddr(self, qaddr: str) -> list | None:
        """Query Spamhaus Zen DNS for an IPv4 address.

        Args:
            qaddr (str): IPv4 address.

        Returns:
            list: Spamhaus Zen DNS entries
        """
        if not self.sf.validIP(qaddr):
            self.debug(f"Invalid IPv4 address {qaddr}")
            return None

        try:
            lookup = self.reverseAddr(qaddr) + '.' + self._zone()
            self.debug(f"Checking Spamhaus Zen blacklist: {lookup}")
            return self.resolve_host(lookup)
        except Exception as e:
            self.debug(f"Spamhaus Zen did not resolve {qaddr} / {lookup}: {e}")

        return None

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return

        if not self._zoneChecked:
            # without this an unrecognised key makes every lookup fail quietly, and every address looks clean
            self._zoneChecked = True
            seen = dns_retry.watch() if self._dns_seen is None else self._dns_seen
            check = self.testApiKey()
            if check.status != OK and seen[0]:
                # DNS gave no answer: nothing is known about the key, so ask again later rather than stop for good
                self._zoneChecked = False
                self.handleLater()
                return
            if check.status != OK:
                self.error(f"{check.message} Nothing was checked against Spamhaus in this scan.")
                self.errorState = True
                return

        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "AFFILIATE_IPADDR":
            malicious_type = "MALICIOUS_AFFILIATE_IPADDR"
            blacklist_type = "BLACKLISTED_AFFILIATE_IPADDR"
        elif eventName == "IP_ADDRESS":
            malicious_type = "MALICIOUS_IPADDR"
            blacklist_type = "BLACKLISTED_IPADDR"
        elif eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            max_subnet = self.opts['maxsubnet']
            if IPNetwork(eventData).prefixlen < max_subnet:
                self.debug(
                    f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_subnet}")
                return

            malicious_type = "MALICIOUS_SUBNET"
            blacklist_type = "BLACKLISTED_SUBNET"
        elif eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            max_netblock = self.opts['maxnetblock']
            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(
                    f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return

            malicious_type = "MALICIOUS_NETBLOCK"
            blacklist_type = "BLACKLISTED_NETBLOCK"
        else:
            self.debug(f"Unexpected event type {eventName}, skipping")
            return

        addrs = list()
        if eventName.startswith("NETBLOCK_"):
            for addr in IPNetwork(eventData):
                addrs.append(str(addr))
        else:
            addrs.append(eventData)

        for addr in addrs:
            if self.checkForStop():
                return

            res = self.queryAddr(addr)

            self.results[addr] = True

            if not res:
                continue

            self.debug(f"{addr} found in Spamhaus Zen DNS")

            for result in res:
                k = str(result)

                if k == '127.255.255.252':
                    self.error('Spamhaus rejected malformed request')
                    continue

                if k == '127.255.255.254':
                    if str(self.opts.get('dqs_key') or "").strip():
                        self.error("Spamhaus refused the DQS lookup (127.255.255.254): check the DQS key in this module's "
                                   "settings. Nothing was checked against Spamhaus.")
                    else:
                        self.error("Spamhaus refused the lookup (127.255.255.254) because it came through a public or shared "
                                   "resolver (a gateway forwarding to Cloudflare or Google counts). Nothing was checked "
                                   "against Spamhaus. Fix: enter a free Spamhaus DQS key in this module's settings.")
                    self.errorState = True
                    continue

                if k == '127.255.255.255':
                    self.error(
                        'Spamhaus rejected query due to excessive number of queries')
                    self.errorState = True
                    continue

                if k not in self.checks:
                    if not (k.endswith('.zen.spamhaus.org') or k.endswith('.zen.dq.spamhaus.net')):
                        # This is an error. The "checks" dict may need to be updated.
                        self.error(
                            f"Spamhaus Zen resolved address {addr} to unknown IP address {result} not found in Spamhaus Zen list.")
                    continue

                evt = SpiderFootEvent(
                    blacklist_type, f"{self.checks[k]} [{addr}]", self.__name__, event)
                self.notifyListeners(evt)

                evt = SpiderFootEvent(
                    malicious_type, f"{self.checks[k]} [{addr}]", self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_spamhaus class
