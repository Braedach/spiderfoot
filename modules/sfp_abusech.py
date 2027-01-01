from __future__ import annotations

"""SpiderFoot plug-in module: abusech."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_abusech
# Purpose:     Check if a host/domain, IP address or netblock is malicious according
#              to Abuse.ch.
#
# Author:       steve@binarypool.com
#
# Created:     14/12/2013
# Copyright:   (c) Steve Micallef, 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import kept_list
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, error_field_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_abusech(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to check if a host/domain, IP address or netblock is malicious according to Abuse.ch."""
    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('abuse.ch', 'https://www.abuse.ch', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "abuse.ch",
        'summary': "Check if a host/domain, IP address or netblock is malicious according to Abuse.ch.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "Whether a host spreads malware. Finding nothing is good "
                          "news.",
                'plan': "Free; the same key serves ThreatFox.",
            },
            'website': "https://www.abuse.ch",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://urlhaus.abuse.ch/",
            ],
            'apiKeyInstructions': [
                "Visit https://auth.abuse.ch/",
                "Sign in (an account is free)",
                "Create an Auth-Key; one key works for all abuse.ch platforms",
                "Paste it into this module's API key setting"
            ],
            'favIcon': "https://abuse.ch/favicon.ico",
            'logo': "https://abuse.ch/images/abusech.svg",
            'description': "abuse.ch is operated by a random swiss guy fighting malware for non-profit, "
            "running a couple of projects helping internet service providers and "
            "network operators protecting their infrastructure from malware.\n"
            "IT-Security researchers, vendors and law enforcement agencies rely on data from abuse.ch,"
            "trying to make the internet a safer place.",
        }
    }

    # Default options
    opts = {
        'api_key': "",
        'abuseurlhaus': True,
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 24,
        'holdperiod': kept_list.KEPT_HOURS,
        'checknetblocks': True,
        'checksubnets': True
    }

    # Option descriptions
    optdescs = {
        'api_key': "abuse.ch Auth-Key (free from https://auth.abuse.ch/). Required for the URLhaus check since 21 October 2026; "
                   "without it URLhaus is skipped and said so in the scan log.",
        'abuseurlhaus': "Enable abuse.ch URLhaus check?",
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
        'holdperiod': "Hours after its download that the last good URLhaus list may still be used when a new download "
                      "fails (168 is seven days). At or below cacheperiod, an old list is never used.",
        'checknetblocks': "Report if any malicious IPs are found within owned netblocks?",
        'checksubnets': "Check if any malicious IPs are found within the same subnet of the target?",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._urlhaus_no_key_noted = False
        self._urlhaus_hosts = None      # read once a scan: the export is tens of megabytes
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: a URLhaus host lookup with the Auth-Key."""
        return http_check(self, "https://urlhaus-api.abuse.ch/v1/host/", method="POST", data="host=example.com",
                          headers={"Auth-Key": opt(self, "api_key"), "Content-Type": "application/x-www-form-urlencoded"},
                          service="abuse.ch", judge=error_field_judge("abuse.ch", "query_status", ("ok", "no_results")))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "INTERNET_NAME",
            "IP_ADDRESS",
            "NETBLOCK_MEMBER",
            "AFFILIATE_INTERNET_NAME",
            "AFFILIATE_IPADDR",
            "CO_HOSTED_SITE",
            "NETBLOCK_OWNER"
        ]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_SUBNET",
            "MALICIOUS_COHOST",
            "MALICIOUS_NETBLOCK"
        ]

    # URLhaus's own export: the key is part of the address (abuse.ch's format) and is never put in a message or an event
    URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"

    def queryUrlHausBlacklist(self, target: str, targetType: str) -> bool:
        """Query UrlHausBlacklist."""
        if self._urlhaus_hosts is None:
            hosts = self.retrieveUrlHausBlacklist()
            if hosts is None:
                # Unanswered: asked again later in the scan. Refused or unreadable: not again
                if not self.answerMissing():
                    self._urlhaus_hosts = set()
                return False
            self._urlhaus_hosts = hosts
        blacklist = self._urlhaus_hosts

        if targetType == "netblock":
            netblock = IPNetwork(target)
            found = any(self.sf.validIP(host) and IPAddress(host) in netblock for host in blacklist)
        else:
            found = target.lower() in blacklist
        if found:
            self.debug(f"{target} found in Abuse.ch URL Haus Blacklist.")
        return found

    def retrieveUrlHausBlacklist(self) -> set | None:
        """URLhaus's hosts, from the kept copy or downloaded with the user's Auth-Key. None if nothing can be compared.

        Without a key it is skipped, and the scan log says so once.
        """
        key = str(self.opts.get('api_key') or "").strip()
        if not key:
            if not self._urlhaus_no_key_noted:
                self._urlhaus_no_key_noted = True
                self.info("URLhaus is skipped: abuse.ch now needs a free Auth-Key (https://auth.abuse.ch/), set in "
                          "Settings for this module. Nothing was checked against URLhaus.")
            return None

        return kept_list.load(self, "abusech_urlhaus_hosts", "The URLhaus list (it needs a valid abuse.ch Auth-Key)",
                              [self.URLHAUS_URL.format(key=key)], self.opts["cacheperiod"], 100,
                              parse=self.parseUrlHausBlacklist, line_filter=self.urlHausHost,
                              hold=self.opts["holdperiod"])

    @staticmethod
    def urlHausHost(line: str) -> str:
        """The host of one line of the export. A line that is already a host is itself; anything else is empty."""
        line = line.strip().lower()
        if not line or line.startswith('#'):
            return ""
        # Note: URL parsing and validation with sf.validHost() is too slow to use here
        parts = line.split("/")
        if len(parts) >= 3:
            host = parts[2].split(':')[0]
        else:
            host = "" if "," in line or " " in line else line
        return host if "." in host else ""

    def parseUrlHausBlacklist(self, blacklist: str) -> set:
        """The hosts of the URLs in an export.

        Args:
            blacklist (str): export from Abuse.ch URL Haus, or the hosts already taken from it

        Returns:
            set: host names and addresses
        """
        return {host for host in map(self.urlHausHost, (blacklist or "").split('\n')) if host}

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if self.errorState:
            return

        self.results[eventData] = True

        if eventName == 'IP_ADDRESS':
            targetType = 'ip'
            evtType = 'MALICIOUS_IPADDR'
        elif eventName == 'AFFILIATE_IPADDR':
            if not self.opts.get('checkaffiliates', False):
                return
            targetType = 'ip'
            evtType = 'MALICIOUS_AFFILIATE_IPADDR'
        elif eventName == 'NETBLOCK_OWNER':
            if not self.opts.get('checknetblocks', False):
                return
            targetType = 'netblock'
            evtType = 'MALICIOUS_NETBLOCK'
        elif eventName == 'NETBLOCK_MEMBER':
            if not self.opts.get('checksubnets', False):
                return
            targetType = 'netblock'
            evtType = 'MALICIOUS_SUBNET'
        elif eventName == "INTERNET_NAME":
            targetType = 'domain'
            evtType = "MALICIOUS_INTERNET_NAME"
        elif eventName == 'AFFILIATE_INTERNET_NAME':
            if not self.opts.get('checkaffiliates', False):
                return
            targetType = 'domain'
            evtType = 'MALICIOUS_AFFILIATE_INTERNET_NAME'
        elif eventName == 'CO_HOSTED_SITE':
            if not self.opts.get('checkcohosts', False):
                return
            targetType = 'domain'
            evtType = 'MALICIOUS_COHOST'
        else:
            return

        self.debug(
            f"Checking maliciousness of {eventData} ({eventName}) with Abuse.ch URL Haus")
        if self.queryUrlHausBlacklist(eventData, targetType):
            url = "https://urlhaus.abuse.ch/browse/"
            text = f"Abuse.ch URL Haus Blacklist [{eventData}]\n<SFURL>{url}</SFURL>"
            evt = SpiderFootEvent(evtType, text, self.__class__.__name__, event)
            self.notifyListeners(evt)

# End of sfp_abusech class
