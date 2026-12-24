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

import requests
from netaddr import IPAddress, IPNetwork

from spiderfoot import SpiderFootEvent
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
                'reason': "Whether a host spreads malware or controls infected machines. Finding nothing is good "
                          "news.",
                'plan': "Free; the same key serves ThreatFox.",
            },
            'website': "https://www.abuse.ch",
            'model': "FREE_AUTH_UNLIMITED",
            'references': [
                "https://feodotracker.abuse.ch/",
                "https://sslbl.abuse.ch/",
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
        'abusefeodoip': True,
        'abusesslblip': False,
        'abuseurlhaus': True,
        'checkaffiliates': True,
        'checkcohosts': True,
        'cacheperiod': 18,
        'checknetblocks': True,
        'checksubnets': True
    }

    # Option descriptions
    optdescs = {
        'api_key': "abuse.ch Auth-Key (free from https://auth.abuse.ch/). Required for the URLhaus check since 21 October 2026; "
                   "without it URLhaus is skipped and said so in the scan log.",
        'abusefeodoip': "Enable abuse.ch Feodo IP check?",
        'abusesslblip': "Enable abuse.ch SSL Blacklist IP check? OFF by default: abuse.ch retired this list on 2025-01-03 and "
                        "the file is now empty, so it can never match.",
        'abuseurlhaus': "Enable abuse.ch URLhaus check?",
        'checkaffiliates': "Apply checks to affiliates?",
        'checkcohosts': "Apply checks to sites found to be co-hosted on the target's IP?",
        'cacheperiod': "Hours to cache list data before re-fetching.",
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
        self._failed_feeds = set()      # a feed that was refused is not asked again this scan, and the others carry on
        self._urlhaus_no_key_noted = False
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

    def _feedFailed(self, feed: str) -> None:
        """Do not ask for a feed again in this scan, unless it only failed to answer: then it is asked again later."""
        if not self.answerMissing():
            self._failed_feeds.add(feed)

    def queryFeodoTrackerBlacklist(self, target: str, targetType: str) -> bool:
        """Query FeodoTrackerBlacklist."""
        blacklist = self.retrieveFeodoTrackerBlacklist()

        if not blacklist:
            return False

        if targetType == "ip":
            if target in blacklist:
                self.debug(
                    f"IP address {target} found in Abuse.ch Feodo Tracker.")
                return True
        elif targetType == "netblock":
            netblock = IPNetwork(target)
            for ip in blacklist:
                if IPAddress(ip) in netblock:
                    self.debug(
                        f"IP address {ip} found within netblock/subnet {target} in Abuse.ch Feodo Tracker.")
                    return True

        return False

    def retrieveFeodoTrackerBlacklist(self) -> list | None:
        """RetrieveFeodoTrackerBlacklist."""
        blacklist = self.cache_get('abusech_feodo', 24)

        if blacklist is not None:
            return self.parseFeodoTrackerBlacklist(blacklist)
        if 'feodo' in self._failed_feeds:
            return None

        res = self.fetch_url(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(
                f"Unexpected HTTP response code {res['code']} from Abuse.ch Feodo Tracker; this list is skipped.")
            self._feedFailed('feodo')
            return None

        if res['content'] is None:
            self.error("Received no content from Abuse.ch Feodo Tracker; this list is skipped.")
            self._feedFailed('feodo')
            return None

        self.cache_put("abusech_feodo", res['content'])

        return self.parseFeodoTrackerBlacklist(res['content'])

    def parseFeodoTrackerBlacklist(self, blacklist: str) -> list:
        """Parse plaintext blacklist.

        Args:
            blacklist (str): plaintext blacklist from Abuse.ch Feodo Tracker

        Returns:
            list: list of blacklisted IP addresses
        """
        ips = list()

        if not blacklist:
            return ips

        for ip in blacklist.split('\n'):
            ip = ip.strip()
            if not ip:
                continue
            if ip.startswith('#'):
                continue
            if not self.sf.validIP(ip):
                continue
            ips.append(ip)

        return ips

    def querySslBlacklist(self, target: str, targetType: str) -> bool:
        """Query SslBlacklist."""
        blacklist = self.retrieveSslBlacklist()

        if not blacklist:
            return False

        if targetType == "ip":
            if target in blacklist:
                self.debug(
                    f"IP address {target} found in Abuse.ch SSL Blacklist.")
                return True
        elif targetType == "netblock":
            netblock = IPNetwork(target)
            for ip in blacklist:
                if IPAddress(ip) in netblock:
                    self.debug(
                        f"IP address {ip} found within netblock/subnet {target} in Abuse.ch SSL Blacklist.")
                    return True

        return False

    def retrieveSslBlacklist(self) -> list | None:
        """RetrieveSslBlacklist."""
        blacklist = self.cache_get('abusech_ssl', 24)

        if blacklist is not None:
            return self.parseSslBlacklist(blacklist)
        if 'ssl' in self._failed_feeds:
            return None

        res = self.fetch_url(
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] != "200":
            self.error(
                f"Unexpected HTTP response code {res['code']} from the Abuse.ch SSL Blacklist; this list is skipped.")
            self._feedFailed('ssl')
            return None

        if res['content'] is None:
            self.error("Received no content from the Abuse.ch SSL Blacklist; this list is skipped.")
            self._feedFailed('ssl')
            return None

        self.cache_put("abusech_ssl", res['content'])

        return self.parseSslBlacklist(res['content'])

    def parseSslBlacklist(self, blacklist: str) -> list:
        """Parse plaintext blacklist.

        Args:
            blacklist (str): CSV blacklist from Abuse.ch SSL Blacklist

        Returns:
            list: list of blacklisted IP addresses
        """
        ips = list()

        if not blacklist:
            return ips

        for line in blacklist.split('\n'):
            line = line.strip()
            if not line:
                continue
            if line.startswith('#'):
                continue
            csv = line.split(',')
            if len(csv) < 2:
                continue
            ip = csv[1]
            if not self.sf.validIP(ip):
                continue
            ips.append(ip)

        return ips

    def queryUrlHausBlacklist(self, target: str, targetType: str) -> bool:
        """Query UrlHausBlacklist."""
        blacklist = self.retrieveUrlHausBlacklist()

        if not blacklist:
            return False

        if targetType == "ip":
            if target in blacklist:
                self.debug(
                    f"IP address {target} found in Abuse.ch URL Haus Blacklist.")
                return True
        elif targetType == "netblock":
            netblock = IPNetwork(target)
            for ip in blacklist:
                if IPAddress(ip) in netblock:
                    self.debug(
                        f"IP address {ip} found within netblock/subnet {target} in Abuse.ch URL Haus Blacklist.")
                    return True
        elif targetType == "domain":
            if target.lower() in blacklist:
                self.debug(
                    f"Host name {target} found in Abuse.ch URL Haus Blacklist.")
                return True

        return False

    def retrieveUrlHausBlacklist(self) -> list | None:
        """Fetch the URLhaus export with the user's Auth-Key. Without a key it is skipped, and the scan log says so once."""
        blacklist = self.cache_get('abusech_urlhaus', 24)

        if blacklist is not None:
            return self.parseUrlHausBlacklist(blacklist)
        if 'urlhaus' in self._failed_feeds:
            return None

        key = str(self.opts.get('api_key') or "").strip()
        if not key:
            if not self._urlhaus_no_key_noted:
                self._urlhaus_no_key_noted = True
                self.info("URLhaus is skipped: abuse.ch now needs a free Auth-Key (https://auth.abuse.ch/), set in "
                          "Settings for this module. Nothing was checked against URLhaus.")
            return None

        # The key is part of this address (abuse.ch's own format): it is never put in a message or an event
        res = self.fetch_url(
            f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            timeout=self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
        )

        if res['code'] in ("401", "403", "404"):
            self.error(f"Abuse.ch URLhaus refused the Auth-Key (HTTP {res['code']}); check the key in Settings. "
                       "URLhaus is skipped.")
            self._feedFailed('urlhaus')
            return None
        if res['code'] != "200":
            self.error(f"Unexpected HTTP response code {res['code']} from Abuse.ch URLhaus; URLhaus is skipped.")
            self._feedFailed('urlhaus')
            return None

        if res['content'] is None:
            self.error("Received no content from Abuse.ch URLhaus; URLhaus is skipped.")
            self._feedFailed('urlhaus')
            return None

        self.cache_put("abusech_urlhaus", res['content'])

        return self.parseUrlHausBlacklist(res['content'])

    def parseUrlHausBlacklist(self, blacklist: str) -> list:
        """Parse plaintext blacklist.

        Args:
            blacklist (str): plaintext blacklist from Abuse.ch URL Haus

        Returns:
            list: list of blacklisted hosts
        """
        hosts = list()

        if not blacklist:
            return hosts

        for line in blacklist.split('\n'):
            if not line:
                continue
            if line.startswith('#'):
                continue

            # Note: URL parsing and validation with sf.validHost() is too slow to use here
            url = line.strip().lower()
            if len(url.split("/")) < 3:
                continue
            host = url.split("/")[2].split(':')[0]
            if not host:
                continue
            if "." not in host:
                continue
            hosts.append(host)

        return hosts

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

        if targetType in ['ip', 'netblock']:
            self.debug(
                f"Checking maliciousness of {eventData} ({eventName}) with Abuse.ch Feodo Tracker")
            if self.queryFeodoTrackerBlacklist(eventData, targetType):
                url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
                text = f"Abuse.ch Feodo Tracker [{eventData}]\n<SFURL>{url}</SFURL>"
                evt = SpiderFootEvent(evtType, text, self.__class__.__name__, event)
                self.notifyListeners(evt)

            self.debug(
                f"Checking maliciousness of {eventData} ({eventName}) with Abuse.ch SSL Blacklist")
            if self.querySslBlacklist(eventData, targetType):
                url = "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"
                text = f"Abuse.ch SSL Blacklist [{eventData}]\n<SFURL>{url}</SFURL>"
                evt = SpiderFootEvent(evtType, text, self.__class__.__name__, event)
                self.notifyListeners(evt)

        if targetType in ['ip', 'domain']:
            self.debug(
                f"Checking maliciousness of {eventData} ({eventName}) with Abuse.ch URL Haus")
            if self.queryUrlHausBlacklist(eventData, targetType):
                url = "https://urlhaus.abuse.ch/browse/"
                text = f"Abuse.ch URL Haus Blacklist [{eventData}]\n<SFURL>{url}</SFURL>"
                evt = SpiderFootEvent(evtType, text, self.__class__.__name__, event)
                self.notifyListeners(evt)

# End of sfp_abusech class
