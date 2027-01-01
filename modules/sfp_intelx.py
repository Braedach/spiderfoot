from __future__ import annotations

"""SpiderFoot plug-in module: intelx."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_intelx
# Purpose:      Query IntelligenceX (intelx.io) for identified IP addresses,
#               domains, e-mail addresses and phone numbers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     28/04/2019
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------

import datetime
import json
import time

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_intelx(SpiderFootAsyncPlugin):

    """Obtain information from IntelligenceX about identified IP addresses, domains, e-mail addresses and phone numbers."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('IntelligenceX', 'https://intelx.io/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "IntelligenceX",
        'summary': "Obtain information from IntelligenceX about identified IP addresses, domains, e-mail addresses and phone numbers.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'scans',
                'reason': "Leak-site and dark-web mentions of the target that no other module found in our test "
                          "scans.",
                'plan': "Free account: 50 searches a day. Paid from EUR 3,000 a year.",
            },
            'website': "https://intelx.io/",
            'model': "FREE_AUTH_LIMITED",
            'references': [
                "https://ginseg.com/wp-content/uploads/sites/2/2019/07/Manual-Intelligence-X-API.pdf",
                "https://blog.intelx.io/2019/01/25/new-developer-tab/",
                "https://github.com/IntelligenceX/SDK"
            ],
            'apiKeyInstructions': [
                "Visit https://intelx.io/",
                "Register a free account",
                "Navigate to https://intelx.io/account?tab=developer",
                "The API key is listed under 'Your API details'"
            ],
            'favIcon': "https://intelx.io/favicon/favicon-32x32.png",
            'logo': "https://intelx.io/assets/img/IntelligenceX.svg",
            'description': "Intelligence X is an independent European technology company founded in 2018 by Peter Kleissner. "
            "Its mission is to develop and maintain the search engine and data archive.\n"
            "The search works with selectors, i.e. specific search terms such as "
            "email addresses, domains, URLs, IPs, CIDRs, Bitcoin addresses, IPFS hashes, etc.\n"
            "It searches in places such as the darknet, document sharing platforms, whois data, public data leaks and others.\n"
            "It keeps a historical data archive of results, "
            "similar to how the Wayback Machine from archive.org stores historical copies of websites.",
        }
    }

    # Default options
    # quota guard: this provider answers 402 when the paid credits or points are used up
    quota_codes = ("402", "429")

    opts = {
        "api_key": "",
        "base_url": "2.intelx.io",
        "checkcohosts": False,
        "checkaffiliates": False,
        'netblocklookup': False,
        'maxnetblock': 24,
        'subnetlookup': False,
        'maxsubnet': 24,
        'maxage': 90
    }

    # Option descriptions
    optdescs = {
        "api_key": "IntelligenceX API key.",
        "base_url": "API host, as shown in your IntelligenceX account settings (2.intelx.io for a paid key, free.intelx.io for the free one). A pasted https:// address is accepted.",
        "checkcohosts": "Check co-hosted sites?",
        "checkaffiliates": "Check affiliates?",
        'netblocklookup': "Look up all IPs on netblocks deemed to be owned by your target for possible hosts on the same target subdomain/domain?",
        'maxnetblock': "If looking up owned netblocks, the maximum netblock size to look up all IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'subnetlookup': "Look up all IPs on subnets which your target is a part of?",
        'maxsubnet': "If looking up subnets, the maximum subnet size to look up all the IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'maxage': "Maximum age (in days) of results to be considered valid. 0 = unlimited."
    }

    # Be sure to completely clear any class variables in setup()
    # or you run the risk of data persisting between scan runs.

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False

        # Clear / reset any other class member variables here
        # or you risk them persisting between threads.
    # What events is this module interested in for input
    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the account information endpoint (no search credits used)."""
        host = self.host() or "free.intelx.io"
        return http_check(self, f"https://{host}/authenticate/info", headers={"x-key": opt(self, "api_key"), "User-Agent": "SpiderFoot"},
                          service="Intelligence X", refused_codes=("401", "402", "403"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["IP_ADDRESS", "AFFILIATE_IPADDR", "INTERNET_NAME", "EMAILADDR",
                "CO_HOSTED_SITE", "PHONE_NUMBER", "BITCOIN_ADDRESS"]

    # What events this module produces
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["LEAKSITE_URL", "DARKNET_MENTION_URL",
                "INTERNET_NAME", "DOMAIN_NAME", "AFFILIATE_INTERNET_NAME", "AFFILIATE_DOMAIN_NAME",
                "EMAILADDR", "EMAILADDR_GENERIC"]

    def host(self) -> str:
        """The API host from the ``base_url`` option, however it was typed.

        The account page shows the address as ``https://free.intelx.io/``, so people paste that; the module adds the
        scheme itself, which produced ``https://https://free.intelx.io//...`` and a search that never reached the server.
        """
        from urllib.parse import urlparse
        raw = str(self.opts.get('base_url') or '').strip()
        if not raw:
            return ""
        parsed = urlparse(raw if "://" in raw else "//" + raw)
        return (parsed.netloc or parsed.path).strip("/").lower()

    def query(self, qry: str, qtype: str):
        """Query the data source."""
        retdata = list()

        headers = {
            "User-Agent": "SpiderFoot",
            "x-key": self.opts['api_key'],
        }

        payload = {
            "term": qry,
            "buckets": [],
            "lookuplevel": 0,
            "maxresults": 100,
            "timeout": 0,
            "datefrom": "",
            "dateto": "",
            "sort": 4,
            "media": 0,
            "terminate": []
        }

        url = 'https://' + self.host() + '/' + qtype + '/search'
        res = self.fetch_url(url, postData=json.dumps(payload),
                               headers=headers, timeout=self.opts['_fetchtimeout'])

        if res['content'] is None:
            self.info("No IntelligenceX info found for " + qry)
            return None

        if res['code'] == "402":
            self.info("IntelligenceX credits expired.")
            self.errorState = True
            return None

        try:
            ret = json_object(res['content'])
        except Exception as e:
            self.error(
                f"Error processing JSON response from IntelligenceX: {e}")
            self.errorState = True
            return None

        if ret.get('status', -1) == 0:
            # Craft API URL with the id to return results
            resulturl = f"{url}/result?id={ret['id']}"
            limit = 30
            count = 0
            status = 3  # status 3 = No results yet, keep trying. 0 = Success with results
            while status in [3, 0] and count < limit:
                if self.checkForStop():
                    return None

                res = self.fetch_url(resulturl, headers=headers)
                if res['content'] is None:
                    self.info(
                        "No IntelligenceX info found for results from " + qry)
                    return None

                if res['code'] == "402":
                    self.info("IntelligenceX credits expired.")
                    self.errorState = True
                    return None

                try:
                    ret = json_object(res['content'])
                except Exception as e:
                    self.error(
                        "Error processing JSON response from IntelligenceX: " + str(e))
                    return None

                status = ret.get('status', 2)
                count += 1

                retdata.append(ret)
                # No more results left
                if status == 1:
                    # print data in json format to manipulate as desired
                    break

                time.sleep(1)

        return retdata

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        if self.opts['api_key'] == "" or self.host() == "":
            self.error(
                "You enabled sfp_intelx but did not set an API key and/or base URL!")
            self.errorState = True
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Skipping {eventData}, already checked.")
            return

        if eventName.startswith("AFFILIATE") and not self.opts['checkaffiliates']:
            return

        if eventName == 'CO_HOSTED_SITE' and not self.opts['checkcohosts']:
            return

        # only now: one that a setting leaves out may come again as one that is wanted, e.g. your own address
        self.results[eventData] = True

        data = self.query(eventData, "intelligent")
        if data is None:
            return

        # query() returns a list even when the search found nothing, and a result page can carry "records": null
        # (seen on a phone-number scan: "TypeError: 'NoneType' object is not iterable"). Count what is really there.
        pages = [info for info in data if isinstance(info, dict)]
        found = sum(len(info.get("records") or []) for info in pages)
        if found:
            self.info(f"Found {found} IntelligenceX record(s) for {eventData}")
        else:
            self.debug(f"IntelligenceX has no records for {eventData}")
        agelimit = int(time.time() * 1000) - (86400000 * self.opts['maxage'])
        for info in pages:
            for rec in info.get("records") or []:
                try:
                    last_seen = int(datetime.datetime.strptime(rec['added'][:19],
                                    '%Y-%m-%dT%H:%M:%S').strftime('%s')) * 1000
                    if self.opts['maxage'] > 0 and last_seen < agelimit:
                        self.debug("Record found but too old, skipping.")
                        continue

                    val = None
                    evt = None
                    bucket = rec.get('bucket') or ''
                    if "pastes" in bucket:
                        # the paste's own address, when the record carries it
                        values = [kv.get('value') for kv in rec.get('keyvalues') or [] if isinstance(kv, dict)]
                        evt = "LEAKSITE_URL"
                        val = next((v for v in values if v), None)
                    if bucket.startswith("darknet."):
                        evt = "DARKNET_MENTION_URL"
                        val = rec.get('name')

                    if not val or not evt:
                        # Try generically extracting it
                        if not rec.get('systemid'):
                            continue
                        evt = "LEAKSITE_URL"
                        val = "https://intelx.io/?did=" + rec['systemid']
                except Exception as e:
                    self.error(f"Error processing content from IntelX: {type(e).__name__}: {e}")
                    continue

                # Notify other modules of what you've found
                e = SpiderFootEvent(evt, val, self.__name__, event)
                self.notifyListeners(e)

        # The free and public tiers do not include the phonebook search, so only the paid host is asked for it.
        if self.host() in ("public.intelx.io", "free.intelx.io") or eventName != "INTERNET_NAME":
            return

        data = self.query(eventData, "phonebook")
        if data is None:
            return

        pages = [info for info in data if isinstance(info, dict)]
        if sum(len(info.get("selectors") or []) for info in pages):
            self.info(f"Found IntelligenceX host and email data for {eventData}")
        for info in pages:
            for rec in info.get("selectors") or []:
                try:
                    val = rec['selectorvalueh']
                    evt = None
                    if rec['selectortype'] == 1:  # Email
                        evt = "EMAILADDR"
                        if val.split("@")[0] in self.opts['_genericusers'].split(","):
                            evt = "EMAILADDR_GENERIC"
                    if rec['selectortype'] == 2:  # Domain
                        evt = self.hostNameType(val)
                        if val == eventData:
                            continue
                    if rec['selectortype'] == 3:  # URL
                        evt = "LINKED_URL_INTERNAL"

                    if not val or not evt:
                        self.debug("Unexpected record, skipping.")
                        continue
                except Exception as e:
                    self.error(f"Error processing content from IntelX: {e}")
                    continue

                # Notify other modules of what you've found
                e = SpiderFootEvent(evt, val, self.__name__, event)
                self.notifyListeners(e)

                if evt.endswith("INTERNET_NAME") and self.sf.isDomain(val, self.opts['_internettlds']):
                    e = SpiderFootEvent(evt.replace("INTERNET", "DOMAIN"), val,
                                        self.__name__, event)
                    self.notifyListeners(e)

# End of sfp_intelx class
