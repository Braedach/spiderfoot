# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_crt
# Purpose:      SpiderFoot plug-in to identify historical certificates for a domain
#               from crt.sh, and from this identify hostnames.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     17/03/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: crt."""

import time
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_records
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_crt(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to gather information about SSL certificates from crt.sh."""
    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.DNS, Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.FAST,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Certificate Transparency', 'https://crt.sh/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Certificate Transparency",
        'summary': "Gather hostnames from historical certificates in crt.sh.",
        'dataSource': {
            'website': "https://crt.sh/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://sectigo.com/",
                "https://github.com/crtsh"
            ],
            'favIcon': "https://crt.sh/sectigo_s.png",
            'logo': "https://crt.sh/sectigo_s.png",
            'description': "Free CT Log Certificate Search Tool from Sectigo (formerly Comodo CA)."
        }
    }

    opts = {
        'verify': True,
        'fetchcerts': True,
        'retries': 2,
        'retrywait': 3,
    }

    optdescs = {
        'verify': 'Verify certificate subject alternative names resolve.',
        'fetchcerts': 'Fetch each certificate found, for processing by other modules.',
        'retries': "How many times to retry a crt.sh request that gets no answer, a rate-limit or a server error. crt.sh is "
                   "often slow or overloaded; without retries one scan lost 40 certificates and its certificate "
                   "history stopped a year short.",
        'retrywait': "Seconds to wait before the first retry (it grows with each further retry).",
    }

    RETRY_PAUSE = 0         # it makes a failed request again itself

    results = None
    cert_ids = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
        self.cert_ids = self.tempStorage()
        self._names_lost = {}       # names whose certificates crt.sh did not list, because it was out of order
        self._certs_lost = {}       # certificates that it listed and did not deliver
        self._listed = {}           # names it gave a list for in this scan

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['DOMAIN_NAME', 'INTERNET_NAME']

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "SSL_CERTIFICATE_RAW",
            "RAW_RIR_DATA",
            "INTERNET_NAME",
            "INTERNET_NAME_UNRESOLVED",
            "DOMAIN_NAME",
            "CO_HOSTED_SITE",
            "CO_HOSTED_SITE_DOMAIN"
        ]

    def queryDomain(self, qry: str) -> dict:
        """Query Domain."""
        params = {
            'q': '%.' + qry.encode('raw_unicode_escape').decode("ascii", errors='replace'),
            'output': 'json'
        }

        res = self._fetch_with_retry("https://crt.sh/?" + urllib.parse.urlencode(params))

        time.sleep(0.5)

        found = self.parseApiResponse(res)
        code = str((res or {}).get('code') or '')
        if found is not None:
            self._names_lost.pop(qry, None)
            if found:
                self._listed[qry] = True
        elif code != '404':
            self._names_lost[qry] = True
        elif qry in self._names_lost or qry in self._listed:
            # A busy crt.sh also says "not found". It was out of order for this name before, or listed certificates for it
            self.debug(f"crt.sh says that it does not know {qry}, which it did not say before: asking again later")
            self._names_lost[qry] = True
            self.handleLater()
        return found

    def _note_lost(self) -> None:
        """What crt.sh has not given so far, for the module's outcome."""
        listed = len(self.cert_ids) + len(self._certs_lost)
        said = []
        if self._certs_lost:
            said.append(f"crt.sh did not deliver {len(self._certs_lost)} of the {listed} certificates it listed.")
        if self._names_lost:
            said.append(f"It gave no usable answer about {len(self._names_lost)} name(s): {self.someOf(self._names_lost)}.")
        self.noteGap("crt.sh", " ".join(said))

    def _fetch_with_retry(self, url: str) -> dict | None:
        """Fetch from crt.sh, retrying a missing answer, a rate-limit or a server error with a growing pause."""
        attempts = 1 + max(0, int(self.opts.get('retries', 2)))
        res = None
        for attempt in range(attempts):
            res = self.fetch_url(url, timeout=30, useragent=self.opts['_useragent'])
            code = str((res or {}).get('code') or '')
            # no status at all is a timeout or a refused connection (fetch_url returns code None): retry it too. Until
            # rc.64 that counted as an answer, so the one crt.sh timeout of the rc.63 domain scan was never retried.
            if code and code not in ('429', '500', '502', '503', '504'):
                return res
            if self.leftAlone("crt.sh"):
                return res
            if attempt < attempts - 1:
                wait = float(self.opts.get('retrywait', 3)) * (attempt + 1)
                self.debug(f"crt.sh did not answer cleanly (HTTP {code or 'none'}); retrying in {wait:g}s "
                           f"({attempt + 1}/{attempts - 1})")
                if self.checkForStop():
                    return res
                time.sleep(wait)
        return res

    def parseApiResponse(self, res: dict) -> dict | None:
        """Parse ApiResponse."""
        if not res or not res.get('code'):
            # after the retries: this query is lost, the next domain is still asked (crt.sh is often just slow)
            self.error("No response from crt.sh after retries (timeout or connection refused); later queries "
                       "are still made")
            return None

        if res['code'] == '404':
            self.debug("No results for query")
            return None

        # Future proofing - crt.sh does not implement rate limiting
        if res['code'] == '429':
            self.error("You are being rate-limited by crt.sh")
            self.errorState = True
            return None

        if res['code'] in ('500', '502', '503', '504'):
            self.error(f"crt.sh answered HTTP {res['code']} after retries; later queries are still made")
            return None

        # Catch all other non-200 status codes, and presume something went wrong
        if res['code'] != '200':
            self.error(f"Failed to retrieve content from crt.sh (HTTP {res['code']})")
            self.errorState = True  # refused (401, 403 ...): asking again will not help
            return None

        if not res['content']:
            return None

        try:
            return json_records(res['content'])
        except Exception as e:
            self.debug(f"Error processing JSON response: {e}")

        return None

    def _lost_certificate(self, cert_id) -> None:
        self.cert_ids.pop(cert_id, None)        # when the domain is asked about again, only these are fetched
        self._certs_lost[cert_id] = True

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return

        if event.data in self.results:
            return

        self.results[event.data] = True

        self.debug(f"Received event, {event.eventType}, from {event.module}")

        data = self.queryDomain(event.data)
        self._note_lost()

        if not data:
            self.debug(
                f"No certificate transparency results for domain {event.data}")
            return

        evt = SpiderFootEvent("RAW_RIR_DATA", str(data), self.__name__, event)
        self.notifyListeners(evt)

        domains = list()
        certs = list()

        # Extract all domains and certificate IDs from each certificate
        for cert_info in data:
            cert_id = cert_info.get('id')

            if not cert_id:
                continue

            if cert_id in self.cert_ids:
                continue

            self.cert_ids[cert_id] = True

            if self.opts['fetchcerts']:
                certs.append(cert_id)

            domain = cert_info.get('name_value')

            if not domain:
                continue

            for d in domain.split("\n"):
                if d.lower() == event.data.lower():
                    continue
                domains.append(d.lower().replace("*.", ""))

        if self.opts['fetchcerts'] and len(certs) > 0:
            self.info(f"Retrieving {len(set(certs))} certificates ...")

        # Fetch and store each certificate
        # Report SAN domains for each certificate
        unread = []
        for cert_id in set(certs):
            if self.checkForStop():
                return

            if self.errorState:
                unread.append(f"{cert_id} (not asked)")
                self._lost_certificate(cert_id)
                continue

            params = {
                'd': str(cert_id)
            }

            res = self._fetch_with_retry('https://crt.sh/?' + urllib.parse.urlencode(params))

            time.sleep(0.5)

            code = str((res or {}).get('code') or '')
            if code != '200' or not res['content']:
                unread.append(f"{cert_id} (HTTP {code or 'none'})")
                self._lost_certificate(cert_id)
                if code == '404':
                    self.noteReply("crt.sh", 503)       # it listed this certificate itself, so it is out of order
                continue
            # A busy crt.sh also sends its error page with status 200
            if "-----BEGIN CERTIFICATE-----" not in str(res['content']):
                unread.append(f"{cert_id} (not a certificate)")
                self.noteReply("crt.sh", 503)
                self._lost_certificate(cert_id)
                continue
            self._certs_lost.pop(cert_id, None)

            try:
                cert = self.sf.parseCert(str(res['content']))
            except Exception as e:
                self.info(f"Error parsing certificate: {e}")
                continue

            cert_text = cert.get('text')

            if cert_text:
                evt = SpiderFootEvent("SSL_CERTIFICATE_RAW", str(
                    cert_text), self.__name__, event)
                self.notifyListeners(evt)

            sans = cert.get('altnames', list())

            if not sans:
                continue

            for san in sans:
                if san.lower() == event.data.lower():
                    continue
                domains.append(san.lower().replace("*.", ""))

        self._note_lost()
        if unread:
            self.error(f"crt.sh did not give {len(unread)} of {len(set(certs))} certificates for {event.data}: "
                       + ", ".join(unread[:10]) + (" ..." if len(unread) > 10 else ""))

        if self.opts['verify'] and len(domains) > 0:
            self.info(f"Resolving {len(set(domains))} domains ...")

        for domain in set(domains):
            if domain in self.results:
                continue

            if not self.sf.validHost(domain, self.opts['_internettlds']):
                continue

            if self.getTarget().matches(domain, includeChildren=True, includeParents=True):
                evt_type = 'INTERNET_NAME'
                if self.opts['verify'] and not self.resolve_host(domain) and not self.resolve_host6(domain):
                    self.debug(f"Host {domain} could not be resolved")
                    evt_type += '_UNRESOLVED'
            else:
                evt_type = 'CO_HOSTED_SITE'

            evt = SpiderFootEvent(evt_type, domain, self.__name__, event)
            self.notifyListeners(evt)

            if self.sf.isDomain(domain, self.opts['_internettlds']):
                if evt_type == 'CO_HOSTED_SITE':
                    evt = SpiderFootEvent(
                        'CO_HOSTED_SITE_DOMAIN', domain, self.__name__, event)
                    self.notifyListeners(evt)
                else:
                    evt = SpiderFootEvent(
                        'DOMAIN_NAME', domain, self.__name__, event)
                    self.notifyListeners(evt)

# End of sfp_crt class
