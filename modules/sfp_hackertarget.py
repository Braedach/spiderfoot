from __future__ import annotations

"""SpiderFoot plug-in module: hackertarget."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_hackertarget
# Purpose:      SpiderFoot plug-in to search HackerTarget.com for hosts sharing
#               the same IP. Optionally, also perform a basic TCP/UDP port scan
#               for commonly open ports using HackerTarget.com port scan tools.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     12/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import urllib.parse

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.quota_guard import lower_headers
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_hackertarget(SpiderFootAsyncPlugin):

    """Search HackerTarget.com for hosts sharing the same IP."""

    module_type = ModuleType(
        category=Category.PASSIVE_DNS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('HackerTarget', 'https://hackertarget.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "HackerTarget",
        'summary': "Search HackerTarget.com for hosts sharing the same IP.",
        'dataSource': {
            'website': "https://hackertarget.com/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://hackertarget.com/research/",
                "https://hackertarget.com/category/tools/"
            ],
            'favIcon': "https://www.google.com/s2/favicons?domain=https://hackertarget.com/",
            'logo': "https://hackertarget.com/wp-content/uploads/2018/03/online-security.png",
            'description': "Simplify the security assessment process with hosted vulnerability scanners. "
            "From attack surface discovery to vulnerability identification, "
            "actionable network intelligence for IT & security operations. "
            "Proactively hunt for security weakness. "
            "Pivot from attack surface discovery to vulnerability identification.",
        }
    }

    opts = {
        'cohostsamedomain': False,
        'verify': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxcohost': 100,
        'http_headers': False,
    }

    optdescs = {
        'cohostsamedomain': "Treat co-hosted sites on the same target domain as co-hosting?",
        'verify': "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        'http_headers': "Retrieve IP HTTP headers using HackerTarget.com",
    }

    results = None
    errorState = False
    cohostcount = 0

    quota_guard = True          # no key, but a hard limit for each day
    shared_gap = 0.6            # it allows two requests a second

    _USED_UP = re.compile(r"api count exceeded|quota exceeded", re.IGNORECASE)

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "NETBLOCK_OWNER",
            'DOMAIN_NAME_PARENT'
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "CO_HOSTED_SITE",
            "IP_ADDRESS",
            'WEBSERVER_HTTPHEADERS',
            'RAW_DNS_RECORDS',
            'INTERNET_NAME',
            'INTERNET_NAME_UNRESOLVED',
            'DOMAIN_NAME',
            'AFFILIATE_DOMAIN_NAME',
            'AFFILIATE_INTERNET_NAME',
            'AFFILIATE_INTERNET_NAME_UNRESOLVED'
        ]

    def quotaExhausted(self, result: dict) -> bool | None:  # noqa: N802
        """HackerTarget answers 429 both for more than two requests a second and for a used-up day (50 requests for one
        internet address without a key). Its headers and its text tell the two apart. The text can come with HTTP 200."""
        if self._USED_UP.search(str(result.get('content') or '')[:300]):
            return True
        if str(result.get('code') or '') != '429':
            return False
        headers = lower_headers(result)
        try:
            return int(headers['x-api-count']) >= int(headers['x-api-quota'])
        except (KeyError, ValueError):
            return False

    def _ask(self, query: str, ip: str) -> str | None:
        """The answer to one query about an address, or None when HackerTarget did not give one (the scan log says so)."""
        params = urllib.parse.urlencode({'q': ip})
        res = self.fetch_url(f"https://api.hackertarget.com/{query}/?{params}", useragent=self.opts['_useragent'],
                             timeout=self.opts['_fetchtimeout'])
        if self.errorState:
            return None                             # the quota is used up: already in the scan log
        code, text = str(res['code'] or ''), res['content']
        if code != '200' or not isinstance(text, str):
            say = self.info if self.answerMissing() else self.error         # asked again later: not lost yet
            say(f"HackerTarget gave no answer about {ip} ({query}): "
                + (f"HTTP {code}" if code else str(res.get('status') or 'no reply')))
            return None
        if text.lstrip().lower().startswith('error'):
            # A sentence with HTTP 200, which used to count as "nothing found"
            self.info(f"HackerTarget gave no answer about {ip} ({query}): {' '.join(text.split())[:200]}")
            self.handleLater()
            return None
        return text

    def httpHeaders(self, ip: str) -> dict | None:
        """The HTTP headers HackerTarget gets from an IP address, or None."""
        text = self._ask('httpheaders', ip)
        if text is None:
            return None
        if not text.startswith('HTTP/'):
            self.debug(f"Found no HTTP headers for {ip}")
            return None

        headers = dict()
        for header in text.splitlines():
            if ': ' in header:
                k, v = header.split(': ', 1)
                headers[k.lower()] = v
        return headers

    def zoneTransfer(self, ip: str) -> list | None:
        """The records of a DNS zone transfer, or None."""
        text = self._ask('zonetransfer', ip)
        if text is None:
            return None
        return [r.strip() for r in text.splitlines() if r.strip() and not r.strip().startswith(';')]

    def reverseIpLookup(self, ip: str) -> list | None:
        """The host names HackerTarget knows on an IP address, or None."""
        text = self._ask('reverseiplookup', ip)
        if text is None:
            return None
        hosts = [h.strip() for h in text.splitlines() if h.strip() and ' ' not in h.strip()]
        if not hosts:
            self.info(f"HackerTarget knows no host on {ip}: {' '.join(text.split())[:200] or 'empty answer'}")
        return hosts

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        self.currentEventSrc = event

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if srcModuleName == "sfp_hackertarget" and eventName == "IP_ADDRESS":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName == 'NETBLOCK_OWNER':
            if not self.opts['netblocklookup']:
                return

            max_netblock = self.opts['maxnetblock']
            net_size = IPNetwork(eventData).prefixlen
            if net_size < max_netblock:
                self.debug(
                    f"Network size bigger than permitted: {net_size} > {max_netblock}")
                return

        if eventName == 'DOMAIN_NAME_PARENT':
            records = self.zoneTransfer(eventData)

            if not records:
                return

            evt = SpiderFootEvent('RAW_DNS_RECORDS', "\n".join(
                records), self.__name__, event)
            self.notifyListeners(evt)

            # Try and pull out individual records
            for row in records:
                if self.checkForStop():
                    return
                pat = re.compile(
                    r"^(\S+)\.?\s+\d+\s+IN\s+[AC].*", re.IGNORECASE | re.DOTALL)
                grps = re.findall(pat, row)

                if len(grps) == 0:
                    continue

                hosts = list()

                for strdata in grps:
                    self.debug("Matched: " + strdata)
                    if strdata.endswith("."):
                        hosts.append(strdata[:-1])
                    else:
                        hosts.append(strdata)

                for host in set(hosts):
                    if self.getTarget().matches(host, includeChildren=True, includeParents=True):
                        evt_type = 'INTERNET_NAME'
                    else:
                        evt_type = 'AFFILIATE_INTERNET_NAME'

                    if self.opts['verify'] and not self.resolve_host(host) and not self.resolve_host6(host):
                        self.debug(f"Host {host} could not be resolved")
                        evt_type += '_UNRESOLVED'

                    evt = SpiderFootEvent(evt_type, host, self.__name__, event)
                    self.notifyListeners(evt)

                    if self.sf.isDomain(host, self.opts['_internettlds']):
                        if evt_type.startswith('AFFILIATE'):
                            evt = SpiderFootEvent(
                                'AFFILIATE_DOMAIN_NAME', host, self.__name__, event)
                            self.notifyListeners(evt)
                        else:
                            evt = SpiderFootEvent(
                                'DOMAIN_NAME', host, self.__name__, event)
                            self.notifyListeners(evt)

            return

        qrylist = list()
        if eventName.startswith("NETBLOCK_"):
            for ipaddr in IPNetwork(eventData):
                ipstr = str(ipaddr)
                if ipstr in self.results:
                    continue
                # A netblock-ownership fact (e.g. "this /24 belongs to the same
                # organisation as the target") does not make every address in it
                # in scope. Only expand addresses that are actually within the
                # target's own scope (the target itself, or - if the target IS
                # a netblock/ASN - within that netblock); otherwise this fans
                # out into active lookups (reverse DNS, HTTP headers) against
                # unrelated third-party infrastructure.
                if not self.getTarget().matches(ipstr, includeChildren=True, includeParents=True):
                    continue
                qrylist.append(ipstr)
                self.results[ipstr] = True
        else:
            qrylist.append(eventData)
            self.results[eventData] = True

        myres = list()

        for ip in qrylist:
            if self.checkForStop():
                return

            hosts = self.reverseIpLookup(ip)
            if not hosts:
                continue

            moved = 0
            for h in hosts:
                self.info(f"Found something on same IP: {h}")

                if not self.opts['cohostsamedomain']:
                    if self.getTarget().matches(h, includeParents=True):
                        self.debug(
                            f"Skipping {h} because it is on the same domain.")
                        continue

                if h not in myres and h != ip:
                    if self.opts['verify'] and not self.sf.validateIP(h, ip):
                        self.debug(f"Host {h} no longer resolves to {ip}")
                        moved += 1
                        continue

                    if self.cohostcount < self.opts['maxcohost']:
                        # Create an IP Address event stemming from the netblock as the
                        # link to the co-host.
                        if eventName == "NETBLOCK_OWNER":
                            ipe = SpiderFootEvent(
                                "IP_ADDRESS", ip, self.__name__, event)
                            self.notifyListeners(ipe)
                            evt = SpiderFootEvent(
                                "CO_HOSTED_SITE", h.lower(), self.__name__, ipe)
                            self.notifyListeners(evt)
                        else:
                            evt = SpiderFootEvent(
                                "CO_HOSTED_SITE", h.lower(), self.__name__, event)
                            self.notifyListeners(evt)

                        myres.append(h.lower())
                        self.cohostcount += 1

            if moved:
                self.info(f"HackerTarget named {len(hosts)} host(s) on {ip}; {moved} no longer resolve to it and are not reported.")

            # For netblocks, we need to create the IP address event so that
            # the threat intel event is more meaningful.
            if eventName == 'NETBLOCK_OWNER':
                pevent = SpiderFootEvent(
                    "IP_ADDRESS", ip, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            if self.opts.get('http_headers', True):
                http_headers = self.httpHeaders(ip)
                if http_headers is not None:
                    e = SpiderFootEvent('WEBSERVER_HTTPHEADERS', json.dumps(
                        http_headers), self.__name__, pevent)
                    e.actualSource = ip
                    self.notifyListeners(e)

# End of sfp_hackertarget class
