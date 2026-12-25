from __future__ import annotations

"""SpiderFoot plug-in module: surbl."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_surbl
# Purpose:     SpiderFoot plug-in to check whether IP addresses, netblocks, and
#              domains appear in the SURBL blacklist.
#
# Author:      <bcoles@gmail.com>
#
# Created:     2021-10-17
# Copyright:   (c) bcoles 2021
# Licence:     MIT
# -------------------------------------------------------------------------------

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.scan.scope_policy import private_data
from spiderfoot.sflib.direct_dns import DirectZone, NotAnswered
from spiderfoot.sflib.provider_dns import plain_dns_intercepted
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_surbl(SpiderFootAsyncPlugin):

    """Check if a netblock, IP address or domain is in the SURBL blacklist."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('SURBL', 'http://www.surbl.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "SURBL",
        'summary': "Check if a netblock, IP address or domain is in the SURBL blacklist.",
        'dataSource': {
            'website': "http://www.surbl.org/",
            'model': "FREE_NOAUTH_UNLIMITED",  # 250,000 messages per day
            'references': [
                "http://www.surbl.org/lists",
                "http://www.surbl.org/guidelines",
            ],
            'logo': "http://www.surbl.org/images/logo.png",
            'description': "SURBLs are lists of web sites that have appeared in unsolicited messages. "
            "Unlike most lists, SURBLs are not lists of message senders."
        }
    }

    opts = {
        'checkaffiliates': True,
        'checkcohosts': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'subnetlookup': True,
        'maxsubnet': 24
    }

    optdescs = {
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of for blacklisting?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)"
    }

    results = None
    errorState = False

    ZONE = "multi.surbl.org"
    TEST_NAME = "test.surbl.org"            # SURBL always lists it: no answer means that no lookup gets one
    GIVE_UP_AFTER = 3                       # lookups in a row without an answer at the end of the scan
    not_checked = ""                        # for the module's outcome (scan/module_outcomes.py)
    not_checked_reason = "unreachable"

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self.not_checked = ""
        self._zone = DirectZone(self.ZONE, "surbl.org")
        self._answers = None                # whether SURBL answers: not known until the first lookup
        self._why = ""
        self._waiting = []                  # (address or name, event, blacklist type, malicious type) without an answer
        self._checked = 0

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            'IP_ADDRESS',
            'AFFILIATE_IPADDR',
            'NETBLOCK_OWNER',
            'NETBLOCK_MEMBER',
            'INTERNET_NAME',
            'AFFILIATE_INTERNET_NAME',
            'CO_HOSTED_SITE',
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "BLACKLISTED_IPADDR",
            "BLACKLISTED_AFFILIATE_IPADDR",
            "BLACKLISTED_SUBNET",
            "BLACKLISTED_NETBLOCK",
            "BLACKLISTED_INTERNET_NAME",
            "BLACKLISTED_AFFILIATE_INTERNET_NAME",
            "BLACKLISTED_COHOST",
            "MALICIOUS_IPADDR",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_COHOST",
        ]

    # Swap 1.2.3.4 to 4.3.2.1
    def reverseAddr(self, ipaddr: str) -> str | None:
        """ReverseAddr."""
        if not self.sf.validIP(ipaddr):
            self.debug(f"Invalid IPv4 address {ipaddr}")
            return None
        return '.'.join(reversed(ipaddr.split('.')))

    def query(self, qaddr: str) -> list:
        """Query SURBL DNS.

        Its own name servers are asked, because it does not answer public DNS services such as the scan's.

        Args:
            qaddr (str): Host name or IPv4 address.

        Returns:
            list: SURBL DNS entries, empty when it does not list the name

        Raises:
            NotAnswered: SURBL gave no answer, which says nothing about the name
        """
        lookup = f"{self.reverseAddr(qaddr) if self.sf.validIP(qaddr) else qaddr}.{self.ZONE}"
        self.debug(f"Checking SURBL blacklist: {lookup}")
        try:
            return self._zone.lookup(lookup)
        except NotAnswered:
            raise
        except Exception as e:              # a name that can not be asked about, such as one that is too long
            self.debug(f"SURBL can not be asked about {qaddr}: {type(e).__name__}: {e}")
            return []

    def _not_reached(self, why: str) -> None:
        """Stop, and say so in the scan log, on the scan page and in the AI report."""
        self.error(f"SURBL was not checked, because its name servers are unreachable from here: {why}")
        self._waiting = []
        self.errorState = True

    def _test(self) -> bool:
        """Ask for SURBL's own test name. False when it gives no answer, or when it refuses this server."""
        try:
            found = self.query(self.TEST_NAME)
        except NotAnswered as e:
            self._why = str(e)
            return False
        if "127.0.0.1" in found:
            self._refused()
        elif not found:
            self._why = "its test name gives no result, so its answers can not be trusted"
        return bool(found)

    def _refused(self) -> None:
        self.error("SURBL rejected lookup request. It blocks the address of this server.")
        self._waiting = []
        self.errorState = True

    def _ready(self) -> bool:
        """At the first lookup: can SURBL be asked at all? One test, instead of a wait for each name."""
        if self._answers is None:
            if getattr(self.sf, "socksProxy", None):
                self._not_reached("this scan uses a proxy, and a direct lookup would go round it.")
            elif plain_dns_intercepted():
                self._not_reached("this network redirects plain DNS to its own server.")
            else:
                self._answers = self._test()
                if not self._answers and not self.errorState:
                    self.info(f"SURBL does not answer ({self._why}). It is asked once more at the end of the scan.")
        return bool(self._answers) and not self.errorState

    def _check(self, addr: str, event: SpiderFootEvent, blacklist_type: str, malicious_type: str) -> bool:
        """Ask about one name or address and report a listing. False when there was no answer."""
        # The scanner withholds these before they get here. A lookup that leaves this network by a way of its own checks again
        reason = private_data("IP_ADDRESS" if self.sf.validIP(addr) else "INTERNET_NAME", addr)
        if reason:
            self.debug(f"Not asking SURBL about {addr}: {reason}")
            return True
        try:
            found = self.query(addr)
        except NotAnswered as e:
            self._why = str(e)
            return False
        self._checked += 1
        for result in found:
            if result == '127.0.0.1':
                self._refused()
                return True
            if not result.startswith('127.0.0.'):
                continue
            for etype in (blacklist_type, malicious_type):
                self.notifyListeners(SpiderFootEvent(etype, f"SURBL [{addr}]", self.__name__, event))
        return True

    def finish(self) -> None:
        """Ask once more about what got no answer. What still gets none is counted and named as not checked."""
        waiting, self._waiting = self._waiting, []
        if waiting and not self.errorState and not self.checkForStop():
            if not self._answers:
                self._answers = self._test()
            lost, in_a_row = [], 0
            for item in waiting:
                if self.errorState:
                    break
                if not self._answers or in_a_row >= self.GIVE_UP_AFTER or self.checkForStop():
                    lost.append(item[0])
                elif self._check(*item):
                    in_a_row = 0
                else:
                    in_a_row += 1
                    lost.append(item[0])
            if lost and not self.errorState:
                if not self._checked:
                    self._not_reached(f"they did not answer, also not at the end of the scan ({self._why}).")
                else:
                    self.not_checked = (f"SURBL gave no answer about {len(lost)} of {len(lost) + self._checked} names and "
                                        "addresses, also not when it was asked again.")
                    self.error(self.not_checked)
        super().finish()

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {event.module}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        if eventName == "AFFILIATE_IPADDR":
            if not self.opts.get('checkaffiliates', False):
                return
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
        elif eventName == "INTERNET_NAME":
            malicious_type = "MALICIOUS_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_INTERNET_NAME"
        elif eventName == "AFFILIATE_INTERNET_NAME":
            if not self.opts.get('checkaffiliates', False):
                return
            malicious_type = "MALICIOUS_AFFILIATE_INTERNET_NAME"
            blacklist_type = "BLACKLISTED_AFFILIATE_INTERNET_NAME"
        elif eventName == "CO_HOSTED_SITE":
            if not self.opts.get('checkcohosts', False):
                return
            malicious_type = "MALICIOUS_COHOST"
            blacklist_type = "BLACKLISTED_COHOST"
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

            ready = self._ready()
            if self.errorState:
                return

            self.results[addr] = True
            item = (addr, event, blacklist_type, malicious_type)
            if ready and self._check(*item):
                continue
            if self.errorState:
                return
            self._waiting.append(item)
            if ready:
                self._answers = self._test()    # is it this name, or does SURBL not answer any more?

# End of sfp_surbl class
