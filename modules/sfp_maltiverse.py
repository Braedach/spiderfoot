from __future__ import annotations

"""SpiderFoot plug-in module: maltiverse."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_maltiverse
# Purpose:      Spiderfoot plugin to search Maltiverse API
#               for any malicious activity by the target
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     20/05/2020
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

from datetime import datetime

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_maltiverse(SpiderFootAsyncPlugin):

    """Obtain information about any malicious activities involving IP addresses"""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Maltiverse', 'https://maltiverse.com', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Maltiverse",
        'summary': "Obtain information about any malicious activities involving IP addresses",
        'dataSource': {
            'website': "https://maltiverse.com",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://maltiverse.com/faq",
                "https://app.swaggerhub.com/apis-docs/maltiverse/api/1.0.0-oas3"
            ],
            'apiKeyInstructions': [
                "Create a free account at https://maltiverse.com and activate it from the email",
                "Sign in and copy the API key from your account",
                "Paste it into this module's API key setting (optional: the module also works without one)",
            ],
            'favIcon': "https://maltiverse.com/favicon.ico",
            'logo': "https://maltiverse.com/assets/images/logo/logo.png",
            'description': "The Open IOC Search Engine.\n"
                           "Enhance your SIEM or Firewall and crosscheck your event data with "
                           "top quality Threat Intelligence information to highlight what requires action.",
        }
    }

    opts = {
        'api_key': '',
        'checkaffiliates': True,
        'subnetlookup': False,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxsubnet': 24,
        "age_limit_days": 30
    }

    # Option descriptions. Delete any options not applicable to this module.
    optdescs = {
        'api_key': "Maltiverse API key (optional). The free plan allows 25 requests a day; without a key it is about 20.",
        'checkaffiliates': "Check affiliates?",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
    }

    results = None
    errorState = False
    _refused = False

    # Maltiverse allows a small number of lookups a day, with or without a key, then answers HTTP 429 "API quota limit
    # exceeded" until its ratelimit-reset. The guard is on with or without a key: the first such answer is logged with
    # the reset time and nothing more is sent.
    quota_guard = True
    quota_reset = "daily-utc"

    def _headers(self) -> dict:
        headers = {'Accept': "application/json"}
        key = opt(self, 'api_key')
        if key:
            headers['Authorization'] = f"Bearer {key}"
        return headers

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button. Maltiverse has no free test address, so this costs one lookup of the day's quota."""
        return http_check(self, 'https://api.maltiverse.com/ip/8.8.8.8', headers=self._headers(),
                          service="Maltiverse", spends_quota=True)

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    # What events is this module interested in for input
    # For a list of all events, check sfdb.py.
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["IP_ADDRESS", "NETBLOCK_OWNER", "NETBLOCK_MEMBER",
                "AFFILIATE_IPADDR"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["IP_ADDRESS", "MALICIOUS_IPADDR", "RAW_RIR_DATA",
                "MALICIOUS_AFFILIATE_IPADDR"]

    # Check whether the IP Address is malicious using Maltiverse API
    # https://app.swaggerhub.com/apis-docs/maltiverse/api/1.0.0-oas3#/IPv4/getIP
    def queryIPAddress(self, qry: str) -> dict | None:

        """Query IPAddress."""
        res = self.fetch_url(
            'https://api.maltiverse.com/ip/' + str(qry),
            headers=self._headers(),
            timeout=15,
            useragent=self.opts['_useragent']
        )

        if res['code'] == "400":
            self.error("Bad request. " + qry + " is not a valid IP Address")
            return None

        if res['code'] == "404":
            self.debug(f"Maltiverse does not know {qry}")
            return None

        if res['code'] != "200" and self.errorState:
            return None          # the daily quota is used up: already said, with the time it resets

        if res['code'] != "200":
            # Said in the scan log: "no answer" used to look the same as "nothing known"
            code = str(res['code'] or '')
            self._refused = code in ("401", "403")
            say = self.info if self.answerMissing() else self.error         # asked again later: not lost yet
            say(f"Maltiverse gave no answer about {qry}: "
                + (f"HTTP {code}" if code else str(res.get('status') or 'no reply'))
                + ((". It refused the API key: check it in this module's settings." if opt(self, 'api_key') else
                    ". It refuses requests without an account from here.") if self._refused else ""))
            return None

        try:
            # Maltiverse returns \\n instead of \n in the response
            data = str(res['content']).replace("\\n", " ")
            return json_object(data)
        except Exception as e:
            self.error("Incorrectly formatted data received as JSON response")
            return None

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Don't look up stuff twice
        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            if IPNetwork(eventData).prefixlen < self.opts['maxnetblock']:
                self.debug("Network size bigger than permitted: " +
                           str(IPNetwork(eventData).prefixlen) + " > " +
                           str(self.opts['maxnetblock']))
                return

        if eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            if IPNetwork(eventData).prefixlen < self.opts['maxsubnet']:
                self.debug("Network size bigger than permitted: " +
                           str(IPNetwork(eventData).prefixlen) + " > " +
                           str(self.opts['maxsubnet']))
                return

        if eventName == "AFFILIATE_IPADDR" and not self.opts['checkaffiliates']:
            return

        # only now: one that a setting leaves out may come again as one that is wanted, e.g. your own address
        self.results[eventData] = True

        qrylist = list()
        if eventName.startswith("NETBLOCK_"):
            for ipaddr in IPNetwork(eventData):
                qrylist.append(str(ipaddr))
                self.results[str(ipaddr)] = True
        else:
            qrylist.append(eventData)

        for addr in qrylist:

            if self.checkForStop():
                return

            data = self.queryIPAddress(addr)

            if data is None:
                if self.errorState or self._refused or self.answerMissing():
                    break           # the other addresses of a netblock would go the same way
                continue

            maliciousIP = data.get('ip_addr')

            if maliciousIP is None:
                continue

            if addr != maliciousIP:
                self.error(
                    "Reported address doesn't match requested, skipping")
                continue

            blacklistedRecords = data.get('blacklist')

            if blacklistedRecords is None or len(blacklistedRecords) == 0:
                self.debug("No blacklist information found for IP")
                continue

            # Data is reported about the IP Address
            if eventName.startswith("NETBLOCK_"):
                ipEvt = SpiderFootEvent(
                    "IP_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(ipEvt)

            if eventName.startswith("NETBLOCK_"):
                evt = SpiderFootEvent(
                    "RAW_RIR_DATA", str(data), self.__name__, ipEvt)
                self.notifyListeners(evt)
            else:
                evt = SpiderFootEvent(
                    "RAW_RIR_DATA", str(data), self.__name__, event)
                self.notifyListeners(evt)

            maliciousIPDesc = f"Maltiverse [{maliciousIP}]\n"

            for blacklistedRecord in blacklistedRecords:
                lastSeen = blacklistedRecord.get('last_seen')
                if lastSeen is None:
                    continue

                try:
                    lastSeenDate = datetime.strptime(
                        str(lastSeen), "%Y-%m-%d %H:%M:%S")
                except Exception as e:
                    self.error("Invalid date in JSON response, skipping")
                    continue

                today = datetime.now()

                difference = (today - lastSeenDate).days

                if difference > int(self.opts["age_limit_days"]):
                    self.debug(
                        "Record found is older than age limit, skipping")
                    continue

                maliciousIPDesc += " - DESCRIPTION : " + \
                    str(blacklistedRecord.get("description")) + "\n"

            maliciousIPDescHash = self.sf.hashstring(maliciousIPDesc)

            if maliciousIPDescHash in self.results:
                continue

            self.results[maliciousIPDescHash] = True

            if eventName.startswith("NETBLOCK_"):
                evt = SpiderFootEvent("MALICIOUS_IPADDR",
                                      maliciousIPDesc, self.__name__, ipEvt)
            elif eventName.startswith("AFFILIATE_"):
                evt = SpiderFootEvent(
                    "MALICIOUS_AFFILIATE_IPADDR", maliciousIPDesc, self.__name__, event)
            else:
                evt = SpiderFootEvent("MALICIOUS_IPADDR",
                                      maliciousIPDesc, self.__name__, event)

            self.notifyListeners(evt)

# End of sfp_maltiverse class
