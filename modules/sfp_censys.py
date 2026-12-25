# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_censys
# Purpose:     Query Censys.io API
#
# Author:      Steve Micallef
#
# Created:     01/02/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""SpiderFoot plug-in module: censys."""

import json
import time
from datetime import datetime, timezone
from urllib.parse import quote

from netaddr import IPNetwork

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, no_key
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)

API = "https://api.platform.censys.io/v3"


class sfp_censys(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to obtain host information from Censys.io."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('censys_api_key',)),
        speed=Speed.FAST,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Censys', 'https://censys.io/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Censys",
        'summary': "Obtain host information from Censys.io.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "An independent internet-wide scan with certificates and services; the gateway and AI "
                          "exposure modules read its results too.",
                'plan': "Free: 100 credits a month, one for each lookup.",
            },
            'website': "https://censys.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://docs.censys.com/reference/get-started",
                "https://docs.censys.com/reference/v3-globaldata-asset-host",
            ],
            'apiKeyInstructions': [
                "Visit https://platform.censys.io/",
                "Register a free account",
                "Create a Personal Access Token in your account settings",
                "Paid plans only: also enter your Organization ID",
            ],
            'favIcon': "https://censys.io/assets/favicon.png",
            'logo': "https://censys.io/assets/logo.png",
            'description': "Discover exposures and other common entry points for attackers.\n"
            "Censys scans the entire internet constantly, including obscure ports. "
            "We use a combination of banner grabs and deep protocol handshakes "
            "to provide industry-leading visibility and an accurate depiction of what is live on the internet.",
        }
    }

    opts = {
        "censys_api_key": "",
        "censys_organization_id": "",
        'delay': 3,
        'netblocklookup': True,
        'maxnetblock': 24,
        'maxv6netblock': 120,
        "age_limit_days": 90,
    }

    optdescs = {
        "censys_api_key": "Censys Platform Personal Access Token.",
        "censys_organization_id": "Censys Organization ID (paid plans only; leave empty on a free account).",
        'delay': 'Delay between requests, in seconds.',
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible blacklisted hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxv6netblock': "If looking up owned netblocks, the maximum IPv6 netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        "age_limit_days": "Ignore any records older than this many days. 0 = unlimited.",
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the credit balance endpoint (costs no credits)."""
        token = opt(self, "censys_api_key")
        if not token:
            return no_key("Censys needs a Personal Access Token.")
        org = opt(self, "censys_organization_id")
        path = f"organizations/{quote(org, safe='')}/credits" if org else "users/credits"
        return http_check(self, f"{API}/accounts/{path}", headers={"Authorization": f"Bearer {token}"},
                          service="Censys")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "IP_ADDRESS",
            "IPV6_ADDRESS",
            "NETBLOCK_OWNER",
            "NETBLOCKV6_OWNER",
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "BGP_AS_MEMBER",
            "UDP_PORT_OPEN",
            "TCP_PORT_OPEN",
            "TCP_PORT_OPEN_BANNER",
            "OPERATING_SYSTEM",
            "SOFTWARE_USED",
            "WEBSERVER_HTTPHEADERS",
            "NETBLOCK_MEMBER",
            "NETBLOCKV6_MEMBER",
            "GEOINFO",
            "RAW_RIR_DATA",
            "INTERNET_NAME",
            "AFFILIATE_INTERNET_NAME",
            "IPV6_ADDRESS",
            "IP_ADDRESS",
        ]

    def queryHosts(self, qry: str) -> dict | None:
        """Look up one host (Platform API v3)."""
        headers = {
            'Authorization': f"Bearer {opt(self, 'censys_api_key')}",
            'Accept': "application/vnd.censys.api.v3.host.v1+json",
        }
        org = opt(self, "censys_organization_id")
        if org:
            headers['X-Organization-ID'] = org

        res = self.fetch_url(
            f"{API}/global/asset/host/{qry}",
            timeout=self.opts['_fetchtimeout'],
            useragent="SpiderFoot",
            headers=headers
        )

        # Free accounts allow one request at a time
        time.sleep(self.opts['delay'])

        return self.parseApiResponse(res)

    def parseApiResponse(self, res: dict) -> dict | None:
        """Parse ApiResponse."""
        if not res:
            self.error("No response from Censys.")
            return None

        code = str(res.get('code'))

        if code in ("400", "422"):
            self.error("Censys rejected the request as invalid.")
            return None

        if code == "404":
            self.info('Censys returned no results')
            return None

        fatal = {
            "401": "Censys refused the Personal Access Token.",
            "403": "Censys refused access: check the plan and the Organization ID.",
            "429": "Censys request rate limit exceeded.",
        }
        if code != '200':
            self.error(fatal.get(code, f"Unexpected HTTP response code {code} from Censys API."))
            self.errorState = True
            return None

        if res['content'] is None:
            self.info('Censys returned no results')
            return None

        try:
            data = json.loads(res['content'])
        except Exception as e:
            self.error(f"Error processing JSON response from Censys: {e}")
            return None

        return data

    def lastSeen(self, rec: dict) -> datetime | None:
        """The newest scan_time of the host's services (v3 has no host-level timestamp)."""
        times = []
        for service in rec.get('services') or []:
            try:
                seen = datetime.fromisoformat(str(service.get('scan_time') or '').replace('Z', '+00:00'))
            except ValueError:
                continue
            times.append(seen if seen.tzinfo else seen.replace(tzinfo=timezone.utc))
        return max(times, default=None)

    def emit(self, etype: str, data: str, source: SpiderFootEvent) -> None:
        self.notifyListeners(SpiderFootEvent(etype, data, self.__name__, source))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return

        eventName = event.eventType

        self.debug(f"Received event, {eventName}, from {event.module}")

        if not opt(self, "censys_api_key"):
            self.error(
                f"You enabled {self.__class__.__name__} but did not set a Personal Access Token!")
            self.errorState = True
            return

        eventData = event.data

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        self.results[eventData] = True

        if eventName in ['NETBLOCK_OWNER', 'NETBLOCKV6_OWNER']:
            if not self.opts['netblocklookup']:
                return

            if eventName == 'NETBLOCKV6_OWNER':
                max_netblock = self.opts['maxv6netblock']
            else:
                max_netblock = self.opts['maxnetblock']

            if IPNetwork(eventData).prefixlen < max_netblock:
                self.debug(
                    f"Network size bigger than permitted: {IPNetwork(eventData).prefixlen} > {max_netblock}")
                return

        qrylist = list()
        if eventName.startswith("NETBLOCK"):
            for ipaddr in IPNetwork(eventData):
                qrylist.append(str(ipaddr))
                self.results[str(ipaddr)] = True
        else:
            qrylist.append(eventData)

        for addr in qrylist:
            if self.checkForStop():
                return

            data = self.queryHosts(addr)

            if not data:
                continue

            rec = (data.get("result") or {}).get("resource")

            if not rec:
                self.info(f"Censys.io returned no results for {addr}")
                continue

            self.debug(f"Found results for {addr} in Censys.io")

            # For netblocks, we need to create the associated IP address event first.
            if eventName == 'NETBLOCK_OWNER':
                pevent = SpiderFootEvent(
                    "IP_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            elif eventName == 'NETBLOCKV6_OWNER':
                pevent = SpiderFootEvent(
                    "IPV6_ADDRESS", addr, self.__name__, event)
                self.notifyListeners(pevent)
            else:
                pevent = event

            e = SpiderFootEvent("RAW_RIR_DATA", json.dumps(
                rec), self.__name__, pevent)
            self.notifyListeners(e)

            seen = self.lastSeen(rec)
            if self.opts['age_limit_days'] > 0 and seen:
                if seen.timestamp() < time.time() - 86400 * self.opts['age_limit_days']:
                    self.debug(f"Record found but too old ({seen}), skipping.")
                    continue

            try:
                location = rec.get('location')
                if location:
                    parts = [
                        _f for _f in [
                            location.get('city'),
                            location.get('province'),
                            location.get('postal_code'),
                            location.get('country'),
                            location.get('continent'),
                        ] if _f
                    ]

                    coordinates = location.get('coordinates')
                    if coordinates:
                        lat = coordinates.get('latitude')
                        lon = coordinates.get('longitude')
                        if lat is not None and lon is not None:
                            parts.append(f"({lat}, {lon})")

                    geoinfo = ', '.join(parts)
                    if geoinfo:
                        e = SpiderFootEvent(
                            "GEOINFO", geoinfo, self.__name__, pevent)
                        self.notifyListeners(e)
            except Exception as e:
                self.error(
                    f"Error encountered processing location record for {addr}: {e}")

            try:
                softwares = list()
                tcp_banners = list()
                for service in rec.get('services') or []:
                    port = service.get('port')
                    if port:
                        transport = str(service.get('transport_protocol') or '').lower()
                        if transport in ("udp", "quic"):
                            self.emit("UDP_PORT_OPEN", f"{addr}:{port}", pevent)
                        elif transport == "tcp":
                            self.emit("TCP_PORT_OPEN", f"{addr}:{port}", pevent)
                            if service.get('banner'):
                                tcp_banners.append(str(service['banner']))

                    for sw in service.get('software') or []:
                        name = ' '.join(filter(None, [sw.get('vendor'), sw.get('product'), sw.get('version')]))
                        if name:
                            softwares.append(name)

                    for endpoint in service.get('endpoints') or []:
                        headers = (endpoint.get('http') or {}).get('headers')
                        if headers:
                            flat = {k: ', '.join((v or {}).get('headers') or []) for k, v in headers.items()}
                            e = SpiderFootEvent("WEBSERVER_HTTPHEADERS", json.dumps(flat, ensure_ascii=False),
                                                self.__name__, pevent)
                            e.actualSource = addr
                            self.notifyListeners(e)

                for software in set(softwares):
                    self.emit("SOFTWARE_USED", software, pevent)

                for banner in set(tcp_banners):
                    self.emit("TCP_PORT_OPEN_BANNER", banner, pevent)
            except Exception as e:
                self.error(
                    f"Error encountered processing services record for {addr}: {e}")

            try:
                autonomous_system = rec.get('autonomous_system')
                if autonomous_system:
                    asn = autonomous_system.get('asn')
                    if asn:
                        e = SpiderFootEvent("BGP_AS_MEMBER", str(
                            asn), self.__name__, pevent)
                        self.notifyListeners(e)

                    bgp_prefix = autonomous_system.get('bgp_prefix')
                    if bgp_prefix and self.sf.validIpNetwork(bgp_prefix):
                        if ':' in bgp_prefix:
                            e = SpiderFootEvent("NETBLOCKV6_MEMBER", str(
                                bgp_prefix), self.__name__, pevent)
                        else:
                            e = SpiderFootEvent("NETBLOCK_MEMBER", str(
                                bgp_prefix), self.__name__, pevent)
                        self.notifyListeners(e)
            except Exception as e:
                self.error(
                    f"Error encountered processing autonomous_system record for {addr}: {e}")

            try:
                operating_system = rec.get('operating_system')
                if operating_system:
                    os_str = ' '.join(
                        filter(
                            None,
                            [
                                operating_system.get('vendor'),
                                operating_system.get('product'),
                                operating_system.get('version'),
                                operating_system.get('edition')
                            ]
                        )
                    )

                    if os_str:
                        e = SpiderFootEvent(
                            "OPERATING_SYSTEM", os_str, self.__name__, pevent)
                        self.notifyListeners(e)
            except Exception as e:
                self.error(
                    f"Error encountered processing operating_system record for {addr}: {e}")

            for name in (rec.get('dns') or {}).get('names') or []:
                if name and name not in self.results:
                    self.results[name] = True
                    self.emit(self.hostNameType(name), name, pevent)

# End of sfp_censys class
