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
import time
import urllib.parse

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, classify, error_field_judge, http_check, no_key, opt
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins import shared_answers
from spiderfoot.plugins.quota_guard import lower_headers
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_hackertarget(SpiderFootAsyncPlugin):

    """Search HackerTarget.com for hosts sharing the same IP."""

    module_type = ModuleType(
        category=Category.PASSIVE_DNS,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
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
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://hackertarget.com/research/",
                "https://hackertarget.com/category/tools/",
                "https://hackertarget.com/ip-tools/"
            ],
            'apiKeyInstructions': [
                "A key is optional: without one HackerTarget answers a small number of requests a day (21 were seen in December 2025) for your internet address.",
                "Visit https://hackertarget.com/scan-membership/ and choose a membership (paid; the smallest one allows 500 requests a day)",
                "Sign in to your HackerTarget account and open the API section",
                "Copy the API key"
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
        'api_key': '',
        'cohostsamedomain': False,
        'verify': True,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxcohost': 100,
        'http_headers': False,
        'reuse_hours': 24,
    }

    optdescs = {
        'api_key': "HackerTarget API key. Optional: a paid membership raises the number of requests a day.",
        'cohostsamedomain': "Treat co-hosted sites on the same target domain as co-hosting?",
        'verify': "Verify co-hosts are valid by checking if they still resolve to the shared IP.",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxcohost': "Stop reporting co-hosted sites after this many are found, as it would likely indicate web hosting.",
        'http_headers': "Retrieve IP HTTP headers using HackerTarget.com",
        'reuse_hours': "Use an answer of the last this many hours again, also from another scan, because the free number of requests a day is small. 0 = always ask.",
    }

    results = None
    errorState = False
    cohostcount = 0

    quota_guard = True          # a hard limit for each day, also without a key
    shared_gap = 0.6            # it allows two requests a second

    _USED_UP = re.compile(r"(count|quota|(?<!rate )(?<!rate-)limit)\b.{0,20}(exceeded|reached)|increase quota", re.IGNORECASE)
    _NOTHING = re.compile(r"^no (dns |ptr |a )*(records?|hosts?|domains?|results?)( were)?( found)?\b", re.IGNORECASE)
    REFUSALS_IN_A_ROW = 3
    not_checked = ""
    not_checked_reason = "unreachable"
    _last_code = _last_words = ""
    read_refusals = False       # _refused does it, with the headers

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.cohostcount = 0
        self.errorState = False
        self._unanswered = {}       # (query, asked) -> what HackerTarget said instead of an answer
        self.not_checked = ""
        self._answers = {}          # (query, asked) -> the answer, for a netblock that is gone through again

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

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup, whose headers show the allowance of the key."""
        key = opt(self, "api_key")
        if not key:
            return no_key("Without one HackerTarget answers a few requests a day.")

        def judge(body: dict | str) -> KeyCheck | None:
            if isinstance(body, str) and not self._hosts_in(body) and not self._NOTHING.search(body):
                return classify("HackerTarget", body[:200])         # a sentence in place of host names
            return error_field_judge("HackerTarget")(body)

        return http_check(self, "https://api.hackertarget.com/reverseiplookup/?q=1.1.1.1", headers={"X-API-Key": key},
                          service="HackerTarget", spends_quota=True, judge=judge)

    @staticmethod
    def _allowance(result: dict) -> tuple[int, int] | None:
        """Requests used and allowed today, from the headers HackerTarget sends with every answer."""
        headers = lower_headers(result)
        try:
            return int(headers['x-api-count']), int(headers['x-api-quota'])
        except (KeyError, ValueError):
            return None

    @staticmethod
    def _hosts_in(text: str) -> list[str]:
        """The lines that are host names. Any other line is a message from HackerTarget."""
        lines = [line.strip().rstrip('.') for line in text.splitlines()]
        return [line for line in lines if re.fullmatch(r"[a-z0-9_*]([a-z0-9_.-]*[a-z0-9])?\.[a-z0-9-]{2,}", line, re.IGNORECASE)
                and not re.fullmatch(r"[\d.]+", line)]

    def quotaExhausted(self, result: dict) -> bool | None:  # noqa: N802
        """Always False: _refused decides, with the answer's text and headers. A 429 also means more than two requests a
        second, and a used-up day was seen as a sentence with HTTP 200."""
        return False

    def _refused(self, query: str, asked: str, res: dict, said: str) -> None:
        """HackerTarget gave no answer: say so in the scan log and in the module's outcome, and ask once more later."""
        used, self._last_code, self._last_words = self._allowance(res), str(res.get('code') or ''), said
        if self._USED_UP.search(said) or (used and used[1] > 0 and used[0] >= used[1]):
            self._unanswered[(query, asked)] = said
            self.quotaExceeded(url="https://api.hackertarget.com/", detail=(f"{used[0]} of {used[1]} requests of the day are used."
                               if used else "") + f' It said: "{said}".')
            return
        self._unanswered[(query, asked)] = said
        self.info(f'HackerTarget gave no answer about {asked} ({query}): "{said}"')
        self._name_unanswered()
        if not self._late:
            self.handleLater("rate-limited" if str(res.get('code')) == '429' else "unreachable")

    def _name_unanswered(self) -> None:
        """For the module's outcome (scan/module_outcomes.py)."""
        left = self._unanswered
        self.not_checked_reason = "refused" if self._last_code == '200' else (
            "rate-limited" if self._last_code == '429' else "unreachable")
        self.not_checked = "" if not left else (
            f"{len(left)} request(s) got no usable answer, about {', '.join(dict.fromkeys(asked for _, asked in list(left)[:20]))}. "
            f'The last answer was: "{self._last_words}"')

    def _ask(self, query: str, asked: str) -> str | None:
        """The text HackerTarget has for one query, or None when it gave none (the scan log says so).

        The allowance is small (21 requests a day for one internet address were seen without a key), so an answer of the last
        hours is used again, also from another scan.
        """
        if (query, asked) in self._answers:
            return self._answers[(query, asked)]
        key = str(self.opts.get('api_key') or '').strip()
        hours = float(self.opts.get('reuse_hours') or 0)
        question = f"hackertarget {query} {asked}{' key' if key else ''}"       # a member gets longer lists
        kept = shared_answers.recall(self, question, hours)
        if kept:
            self.info(f"HackerTarget's answer about {asked} ({query}) is the one of {time.strftime('%Y-%m-%d %H:%M', time.gmtime(kept[1]))}"
                      " UTC, from an earlier request.")
            self._answers[(query, asked)] = kept[0]
            if self._unanswered.pop((query, asked), None) is not None:
                self._name_unanswered()
            return kept[0]
        res = self.fetch_url(f"https://api.hackertarget.com/{query}/?{urllib.parse.urlencode({'q': asked})}",
                             useragent=self.opts['_useragent'], timeout=self.opts['_fetchtimeout'],
                             headers={"X-API-Key": key} if key else None) or {}
        if self.errorState:
            return None                             # the scan log says why
        code, text = str(res.get('code') or ''), res.get('content')
        text = text.strip() if isinstance(text, str) else ""
        said = " ".join(text.split())[:200] if len(text) < 1000 and "<" not in text else ""
        if code != '200':
            said = (f"HTTP {code}" if code else str(res.get('status') or 'no reply')) + (f": {said}" if said else "")
            self._refused(query, asked, res, said)
            return None
        usable = {'reverseiplookup': bool(self._hosts_in(text)), 'httpheaders': text.startswith('HTTP/'),
                  'zonetransfer': bool(re.search(r"^;|\sIN\s", text, re.MULTILINE))}[query] or bool(self._NOTHING.search(text))
        if not usable:
            self._refused(query, asked, res, said or "an empty or unreadable answer")
            return None
        if self._unanswered.pop((query, asked), None) is not None:
            self._name_unanswered()
        self._answers[(query, asked)] = text
        shared_answers.keep(self, question, text, hours or 24)    # a forced lookup renews what the next scan reads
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
        hosts = self._hosts_in(text)
        other = [line.strip() for line in text.splitlines() if line.strip() and not self._hosts_in(line)]
        if other:
            self.info(f'HackerTarget said about {ip}: "{" ".join(" ".join(other[:3]).split())[:200]}"')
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
            self.results[eventData] = True              # the same domain comes from many names: one request is enough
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
        refused = 0

        for ip in qrylist:
            if self.checkForStop() or self.errorState:
                return

            if refused >= self.REFUSALS_IN_A_ROW:
                # Asking for the rest of a netblock would only spend the allowance. The event comes back later in the scan.
                self._unanswered[('reverseiplookup', ip)] = "not asked, because the requests before it got no usable answer"
                self._name_unanswered()
                continue

            hosts = self.reverseIpLookup(ip)
            refused = refused + 1 if hosts is None else 0
            if not hosts:
                continue

            moved = over = 0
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
                    else:
                        over += 1

            if moved:
                self.info(f"HackerTarget named {len(hosts)} host(s) on {ip}; {moved} no longer resolve to it and are not reported.")

            if over:
                self.info(f"{over} more host(s) on {ip} are not reported: the module stops at {self.opts['maxcohost']} "
                          "co-hosted sites (its maxcohost option).")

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
