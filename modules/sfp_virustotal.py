# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_virustotal
# Purpose:      Query VirusTotal for identified IP addresses.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     21/03/2014
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: virustotal."""

import json
import time

from netaddr import IPNetwork

import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check
from spiderfoot.plugins import quota_guard
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_virustotal(SpiderFootAsyncPlugin):

    """Obtain information from VirusTotal about identified IP addresses."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.FAST,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('VirusTotal', 'https://www.virustotal.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "VirusTotal",
        'summary': "Obtain information from VirusTotal about identified IP addresses.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'scans',
                'reason': "Host names, and which hosts and co-hosted sites security vendors call malicious.",
                'plan': "Free: 500 requests a day, 4 a minute, not for commercial use.",
            },
            'website': "https://www.virustotal.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.virustotal.com/reference/overview"
            ],
            'apiKeyInstructions': [
                "Visit https://www.virustotal.com/",
                "Register a free account",
                "Click on your profile",
                "Click on API Key",
                "The API key is listed under 'API Key'"
            ],
            'favIcon': "https://www.virustotal.com/gui/images/favicon.png",
            'logo': "https://www.virustotal.com/gui/images/logo.svg",
            'description': "Analyze suspicious files and URLs to detect types of malware, "
            "automatically share them with the security community.",
        }
    }

    opts = {
        'api_key': '',
        'verify': True,
        'publicapi': True,
        'checkcohosts': True,
        'checkaffiliates': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'subnetlookup': True,
        'maxsubnet': 24,
        '_fetchtimeout': 5
    }

    optdescs = {
        'api_key': 'VirusTotal API Key.',
        'publicapi': 'Are you using a public key? If so SpiderFoot will pause for 15 seconds after each query to avoid VirusTotal dropping requests.',
        'checkcohosts': 'Check co-hosted sites?',
        'checkaffiliates': 'Check affiliates?',
        'netblocklookup': 'Look up all IPs on netblocks deemed to be owned by your target for possible hosts on the same target subdomain/domain?',
        'maxnetblock': 'If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)',
        'subnetlookup': 'Look up all IPs on subnets which your target is a part of?',
        'maxsubnet': 'If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)',
        'verify': 'Verify that any hostnames found on the target domain still resolve?',
        '_fetchtimeout': 'Number of seconds to wait for a response from VirusTotal.'
    }

    results = None
    errorState = False

    def __init__(self) -> None:
        """Initialize the sfp virustotal."""
        super().__init__()

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self.shared_gap = 15.0 if self.opts['publicapi'] else 0.0      # the public API allows 4 requests a minute

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the user endpoint, which takes the key as the user id."""
        return http_check(self, "https://www.virustotal.com/api/v3/users/" + urllib.parse.quote(str(self.opts["api_key"]), safe=""),
                          headers={"x-apikey": self.opts["api_key"]}, service="VirusTotal")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "AFFILIATE_IPADDR",
            "INTERNET_NAME",
            "CO_HOSTED_SITE",
            "NETBLOCK_OWNER",
            "NETBLOCK_MEMBER"
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "MALICIOUS_COHOST",
            "MALICIOUS_AFFILIATE_INTERNET_NAME",
            "MALICIOUS_AFFILIATE_IPADDR",
            "MALICIOUS_NETBLOCK",
            "MALICIOUS_SUBNET",
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "DOMAIN_NAME",
            "AFFILIATE_DOMAIN_NAME",
        ]

    def _vtHeaders(self) -> dict:
        """Return authentication headers for VirusTotal API v3."""
        return {
            'x-apikey': self.opts['api_key'],
            'accept': 'application/json'
        }

    # ------------------------------------------------------------------
    # Quota handling (docs/design/quota-guard.md)
    # ------------------------------------------------------------------

    # VirusTotal answers "429 QuotaExceededError" for the per-minute limit (4 a minute on a public key) and for the
    # hourly, daily and monthly allowances alike. Daily and monthly allowances reset at 00:00 UTC.
    quota_reset = "daily-utc"
    PERIODS = ("monthly", "daily", "hourly")      # checked in this order: the longest used-up allowance wins
    PER_MINUTE_WAIT = 60

    def _usedUpAllowance(self) -> str | None:
        """Which allowance is used up ("monthly", "daily" or "hourly"), "" when none is (so the 429 was the
        per-minute limit), or None when VirusTotal could not say. The quota summary does not count against them."""
        if getattr(self, '_vtCheckingQuota', False):
            return None
        self._vtCheckingQuota = True
        try:
            url = ("https://www.virustotal.com/api/v3/users/"
                   + urllib.parse.quote(str(self.opts['api_key']), safe="") + "/overall_quotas")
            res = self.fetch_url(url, timeout=self.opts['_fetchtimeout'], useragent="SpiderFoot",
                                 headers=self._vtHeaders(), use_cache=False)
            if not res or str(res.get('code')) != "200":
                return None
            data = (json.loads(res.get('content') or "{}") or {}).get('data') or {}
        except (TypeError, ValueError, AttributeError):
            return None
        finally:
            self._vtCheckingQuota = False
        for period in self.PERIODS:
            entry = data.get(f"api_requests_{period}") or {}
            for owner in ("user", "group"):
                q = entry.get(owner) or {}
                try:
                    allowed, used = int(q.get('allowed', 0)), int(q.get('used', 0))
                except (TypeError, ValueError):
                    continue
                if allowed > 0 and used >= allowed:
                    return period
        return ""

    def quotaExhausted(self, result: dict) -> bool | None:  # noqa: N802
        """A 429 is a used-up quota unless VirusTotal's quota summary shows every allowance still has room."""
        if str(result.get('code') or '') != "429":
            return None
        self._vtPeriod = self._usedUpAllowance()
        return self._vtPeriod != ""

    def quotaResetTime(self, result: dict):  # noqa: N802
        """Midnight UTC for the daily allowance, the 1st for the monthly one, the next hour for the hourly one."""
        period = getattr(self, '_vtPeriod', None) or "daily"
        return quota_guard.calendar_reset(f"{period}-utc")

    def _get(self, path: str) -> dict | None:
        """GET an API v3 path. Returns the parsed answer, or None when there is nothing (404, an error, or the
        quota is used up: the guard then logs it once and stops the module)."""
        res = None
        for attempt in range(2):
            res = self.fetch_url(f"https://www.virustotal.com/api/v3/{path}", timeout=self.opts['_fetchtimeout'],
                                 useragent="SpiderFoot", headers=self._vtHeaders())

            code = str((res or {}).get('code') or '')
            if code == "429" and not self.errorState and attempt == 0:
                # the per-minute limit, not a used-up allowance: wait it out once
                self.info(f"VirusTotal asked for a pause (per-minute limit); waiting {self.PER_MINUTE_WAIT}s.")
                time.sleep(self.PER_MINUTE_WAIT)
                continue
            break

        if res is None or self.errorState:
            return None
        code = str(res.get('code') or '')
        if code == "404" or res.get('content') is None:
            self.debug(f"No VirusTotal info for {path}")
            return None
        if code in ("401", "403"):
            self.error(f"VirusTotal refused the API key (HTTP {code}). No more VirusTotal requests in this scan.")
            self.errorState = True
            return None
        if code == "429":
            self.error("VirusTotal is still rate-limiting after a pause; skipping this lookup.")
            return None
        if code != "200":
            self.error(f"Unexpected HTTP {code} from VirusTotal for {path}.")
            return None
        try:
            return json.loads(res['content'])
        except (TypeError, ValueError) as e:
            self.error(f"Error processing JSON response from VirusTotal: {e}")
            self.errorState = True
            return None

    def queryIp(self, qry: str) -> dict | None:
        """Query IP address via VirusTotal API v3."""
        data = self._get(f"ip_addresses/{qry}")
        return data.get('data', {}) if isinstance(data, dict) else None

    def queryDomain(self, qry: str) -> dict | None:
        """Query Domain via VirusTotal API v3."""
        data = self._get(f"domains/{qry}")
        return data.get('data', {}) if isinstance(data, dict) else None

    def queryRelationship(self, domain: str, relationship: str) -> list:
        """Query domain relationship (siblings/subdomains) via v3 API."""
        if self.errorState:
            return []
        data = self._get(f"domains/{domain}/{relationship}?limit=40")
        if not isinstance(data, dict):
            return []
        return [item['id'] for item in data.get('data', []) if isinstance(item, dict) and item.get('id')]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName.startswith("AFFILIATE") and not self.opts['checkaffiliates']:
            return

        if eventName == 'CO_HOSTED_SITE' and not self.opts['checkcohosts']:
            return

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            net_size = IPNetwork(eventData).prefixlen
            max_netblock = self.opts['maxnetblock']
            if net_size < max_netblock:
                self.debug(
                    f"Network size {net_size} bigger than permitted: {max_netblock}")
                return

        if eventName == 'NETBLOCK_MEMBER':
            if not self.opts['subnetlookup']:
                return

            net_size = IPNetwork(eventData).prefixlen
            max_subnet = self.opts['maxsubnet']
            if net_size < max_subnet:
                self.debug(
                    f"Network size {net_size} bigger than permitted: {max_subnet}")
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

            if self.sf.validIP(addr):
                info = self.queryIp(addr)
            else:
                info = self.queryDomain(addr)

            if info is None:
                continue

            # v3: Check last_analysis_stats for malicious/suspicious detections
            attrs = info.get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})
            malicious_count = stats.get('malicious', 0)
            suspicious_count = stats.get('suspicious', 0)

            if malicious_count > 0 or suspicious_count > 0:
                self.info(f"Found VirusTotal detections for {addr}")

                if eventName in ["IP_ADDRESS"] or eventName.startswith("NETBLOCK_"):
                    evt = "MALICIOUS_IPADDR"
                    infotype = "ip-address"

                if eventName == "AFFILIATE_IPADDR":
                    evt = "MALICIOUS_AFFILIATE_IPADDR"
                    infotype = "ip-address"

                if eventName == "INTERNET_NAME":
                    evt = "MALICIOUS_INTERNET_NAME"
                    infotype = "domain"

                if eventName == "AFFILIATE_INTERNET_NAME":
                    evt = "MALICIOUS_AFFILIATE_INTERNET_NAME"
                    infotype = "domain"

                if eventName == "CO_HOSTED_SITE":
                    evt = "MALICIOUS_COHOST"
                    infotype = "domain"

                infourl = f"<SFURL>https://www.virustotal.com/gui/{infotype}/{addr}</SFURL>"

                e = SpiderFootEvent(
                    evt, f"VirusTotal [{addr}]\n{infourl}",
                    self.__class__.__name__,
                    event
                )
                self.notifyListeners(e)

            domains = list()

            # v3: Siblings and subdomains are fetched via relationships API
            if eventName in ["IP_ADDRESS", "INTERNET_NAME"] and not self.sf.validIP(addr):
                for domain in self.queryRelationship(addr, 'siblings'):
                    domains.append(domain)

            if eventName == "INTERNET_NAME" and not self.sf.validIP(addr):
                for domain in self.queryRelationship(addr, 'subdomains'):
                    domains.append(domain)

            for domain in set(domains):
                if domain in self.results:
                    continue

                if self.getTarget().matches(domain):
                    evt_type = 'INTERNET_NAME'
                else:
                    evt_type = 'AFFILIATE_INTERNET_NAME'

                if self.opts['verify'] and not self.resolve_host(domain) and not self.resolve_host6(domain):
                    self.debug(f"Host {domain} could not be resolved")
                    evt_type += '_UNRESOLVED'

                evt = SpiderFootEvent(evt_type, domain, self.__class__.__name__, event)
                self.notifyListeners(evt)

                if self.sf.isDomain(domain, self.opts['_internettlds']):
                    if evt_type.startswith('AFFILIATE'):
                        evt = SpiderFootEvent(
                            'AFFILIATE_DOMAIN_NAME', domain, self.__class__.__name__, event)
                        self.notifyListeners(evt)
                    else:
                        evt = SpiderFootEvent(
                            'DOMAIN_NAME', domain, self.__class__.__name__, event)
                        self.notifyListeners(evt)

# End of sfp_virustotal class
