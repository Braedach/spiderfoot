from __future__ import annotations

"""SpiderFoot plug-in module: sslcert."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_sslcert
# Purpose:      Gather information about SSL certificates behind HTTPS sites.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     23/08/2013
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

from urllib.parse import urlparse

from spiderfoot import SpiderFootEvent
from spiderfoot import SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.scan_pace import CLOSED, OPEN, port_states
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_sslcert(SpiderFootAsyncPlugin):

    """Gather information about SSL certificates used by the target"""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.DNS, Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.FAST,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "SSL Certificate Analyzer",
        'summary': "Gather information about SSL certificates used by the target's HTTPS sites.",
        "dataSource": {
            "website": None,
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": [],
            "description": "Analyze SSL/TLS certificates for hostnames, expiry, and chain validation.",
        },
    }

    # Default options
    opts = {
        "tryhttp": True,
        'verify': True,
        "ssltimeout": 10,
        "certexpiringdays": 30
    }

    # Option descriptions
    optdescs = {
        "tryhttp": "Also try to HTTPS-connect to HTTP sites and hostnames.",
        'verify': "Verify certificate subject alternative names resolve.",
        "ssltimeout": "Seconds before giving up trying to HTTPS connect.",
        "certexpiringdays": "Number of days in the future a certificate expires to consider it as expiring."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    _no_answer: dict = {}       # (host, port) that gave no answer in time -> the event it came from (its own from setup)

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self._no_answer = {}
        self._never = []            # servers that gave no answer at the end of the scan either

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.
    # What events is this module interested in for input
    # * = be notified about all events.
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["INTERNET_NAME", "LINKED_URL_INTERNAL", "IP_ADDRESS"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ['TCP_PORT_OPEN', 'INTERNET_NAME', 'INTERNET_NAME_UNRESOLVED',
                'CO_HOSTED_SITE', 'CO_HOSTED_SITE_DOMAIN',
                "SSL_CERTIFICATE_ISSUED", "SSL_CERTIFICATE_ISSUER",
                "SSL_CERTIFICATE_MISMATCH", "SSL_CERTIFICATE_EXPIRED",
                "SSL_CERTIFICATE_EXPIRING", "SSL_CERTIFICATE_RAW",
                "DOMAIN_NAME"]

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventName == "LINKED_URL_INTERNAL":
            if not eventData.lower().startswith("https://") and not self.opts['tryhttp']:
                return

            try:
                # Handle URLs containing port numbers
                u = urlparse(eventData)
                port = 443
                if u.port:
                    port = u.port
                fqdn = self.sf.urlFQDN(eventData.lower())
            except Exception as e:
                self.debug("Couldn't parse URL: " + eventData)
                return
        else:
            fqdn = eventData
            port = 443

        if fqdn not in self.results:
            self.results[fqdn] = True
        else:
            return

        self._check(fqdn, port, event, self.opts['ssltimeout'])

    def finish(self) -> None:
        """The scan is quiet now: ask the servers that did not answer in time once more, when they accept connections."""
        waiting, self._no_answer = self._no_answer, {}
        if self.errorState or not waiting or self.checkForStop():
            return
        states = port_states(waiting)
        for place, event in waiting.items():
            if states[place] == OPEN and not self.checkForStop():
                self._check(*place, event, self.opts['ssltimeout'] * 2)
            elif states[place] != CLOSED:           # closed: there is no server, so no certificate either
                self._no_answer[place] = event
        self._never.extend(f"{host}:{port}" for host, port in self._no_answer)
        self._no_answer = {}
        if self._never:
            gap = (f"{len(self._never)} server(s) did not answer in time or cut the connection, also at the end of the scan, so their "
                   f"certificate was not read: {self.someOf(self._never, 20)}.")
            self.error(gap)
            self.noteGap("connect", gap, "timed-out")

    def _check(self, fqdn: str, port: int, event: SpiderFootEvent, timeout: float) -> None:
        """Read the certificate of one server and report what it says."""
        eventName = event.eventType
        self.debug("Testing SSL for: " + fqdn + ':' + str(port))
        # Re-fetch the certificate from the site and process
        try:
            sock = self.sf.safeSSLSocket(fqdn, port, timeout)
            sock.do_handshake()
            dercert = sock.getpeercert(True)
            pemcert = SpiderFootHelpers.sslDerToPem(dercert)
            cert = self.sf.parseCert(
                str(pemcert), fqdn, self.opts['certexpiringdays'])
        except Exception as x:
            if isinstance(x, (TimeoutError, ConnectionResetError)):
                self._no_answer[(fqdn, port)] = event      # busy, or a firewall that limits connections
            self.info("Unable to SSL-connect to " + fqdn + " (" + str(x) + ")")
            return

        if eventName in ['INTERNET_NAME', 'IP_ADDRESS']:
            evt = SpiderFootEvent('TCP_PORT_OPEN', fqdn +
                                  ':' + str(port), self.__name__, event)
            self.notifyListeners(evt)

        if not cert.get('text'):
            self.info("Failed to parse the SSL cert for " + fqdn)
            return

        # Generate the event for the raw cert (in text form)
        # Cert raw data text contains a lot of gems..
        rawevt = SpiderFootEvent(
            "SSL_CERTIFICATE_RAW", cert['text'], self.__name__, event)
        self.notifyListeners(rawevt)

        if cert.get('issued'):
            evt = SpiderFootEvent('SSL_CERTIFICATE_ISSUED',
                                  cert['issued'], self.__name__, event)
            self.notifyListeners(evt)

        if cert.get('issuer'):
            evt = SpiderFootEvent('SSL_CERTIFICATE_ISSUER',
                                  cert['issuer'], self.__name__, event)
            self.notifyListeners(evt)

        if eventName != "IP_ADDRESS" and cert.get('mismatch'):
            # The names the certificate is valid for. An event cannot have empty data, so a certificate that lists none
            # (rare, but it crashed the module) is reported as such.
            hosts = ', '.join(cert.get('hosts') or []) or f"the certificate lists no host names (served for {fqdn})"
            evt = SpiderFootEvent('SSL_CERTIFICATE_MISMATCH', hosts, self.__name__, event)
            self.notifyListeners(evt)

        for san in set(cert.get('altnames', list())):
            domain = san.replace("*.", "")

            if self.getTarget().matches(domain, includeChildren=True):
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

        if cert.get('expired'):
            evt = SpiderFootEvent("SSL_CERTIFICATE_EXPIRED", cert.get(
                'expirystr', 'Unknown'), self.__name__, event)
            self.notifyListeners(evt)
            return

        if cert.get('expiring'):
            evt = SpiderFootEvent("SSL_CERTIFICATE_EXPIRING", cert.get(
                'expirystr', 'Unknown'), self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_sslcert class
