from __future__ import annotations

"""SpiderFoot plug-in module: tron."""

# -------------------------------------------------------------------------------
# Name:         sfp_tron
# Purpose:      Find TRON addresses in scraped web pages and look each one up on TronGrid.
#
# Licence:      MIT
# -------------------------------------------------------------------------------
#
# A TRON address is Base58Check: 34 characters starting with T, the last four bytes a checksum of the rest. Only
# strings whose checksum is right are reported, so ordinary words that happen to look like an address are not.
# TronGrid answers without a key (rate limited).

import hashlib
import json
import re
from datetime import datetime, timezone

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_CANDIDATE = re.compile(r"(?<![0-9A-Za-z])(T[1-9A-HJ-NP-Za-km-z]{33})(?![0-9A-Za-z])")
_SUN = 1_000_000


def is_tron_address(text: str) -> bool:
    """True when ``text`` is a TRON address with a valid checksum."""
    if not text or len(text) != 34 or text[0] != "T":
        return False
    num = 0
    for ch in text:
        pos = _B58.find(ch)
        if pos < 0:
            return False
        num = num * 58 + pos
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    payload, checksum = raw[:21], raw[21:]
    return payload[0] == 0x41 and hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum


class sfp_tron(SpiderFootAsyncPlugin):
    """Find TRON addresses in web content and look them up on TronGrid."""
    module_type = ModuleType(
        category=Category.CONTENT_ANALYSIS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('TRON', 'https://www.trongrid.io/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "TRON",
        'summary': "Find TRON addresses in scraped web pages and look each one up on TronGrid (balance, when it was "
                   "created, tokens held).",
        'useCases': ['Footprint', 'Investigate'],
        'dataSource': {
            'website': "https://www.trongrid.io/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': ["https://developers.tron.network/reference/get-account-info-by-address"],
            'description': "TronGrid, TRON's public API. No key; rate limited.",
        },
    }

    opts = {
        'lookup': True,
        'api_url': "https://api.trongrid.io",
    }
    optdescs = {
        'lookup': "Look up each address found on TronGrid (otherwise only report the address).",
        'api_url': "TronGrid API address.",
    }

    results = None

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["TARGET_WEB_CONTENT"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["TRON_ADDRESS", "RAW_RIR_DATA"]

    def lookup(self, address: str) -> dict | None:
        """TronGrid's account record, {} for an address never used, or None when there was no usable answer."""
        res = self.fetch_url(f"{self.opts['api_url'].rstrip('/')}/v1/accounts/{address}",
                             headers={"Accept": "application/json"},
                             timeout=self.opts.get('_fetchtimeout', 15),
                             useragent=self.opts.get('_useragent', "SpiderFoot"))
        if not res or str(res.get('code')) != "200" or not res.get('content'):
            self.info(f"TronGrid gave no answer for {address} (HTTP {res.get('code') if res else 'none'}).")
            return None
        try:
            data = json.loads(res['content']).get("data") or []
        except (ValueError, AttributeError) as e:
            self.info(f"TronGrid gave an unreadable answer for {address}: {e}")
            return None
        return data[0] if data and isinstance(data[0], dict) else {}

    @staticmethod
    def describe(address: str, account: dict) -> str:
        balance = int(account.get("balance") or 0) / _SUN
        parts = [f"TRON address {address}: balance {balance:.6f} TRX"]
        created = account.get("create_time")
        if created:
            parts.append("created " + datetime.fromtimestamp(int(created) / 1000, tz=timezone.utc).strftime("%Y-%m-%d"))
        tokens = account.get("trc20") or []
        if tokens:
            parts.append(f"{len(tokens)} TRC-20 token(s) held")
        return ", ".join(parts) + f".\n<SFURL>https://tronscan.org/#/address/{address}</SFURL>"

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report each valid TRON address once per scan, and look it up."""
        if self.errorState:
            return
        name = getattr(self, '__name__', self.__class__.__name__)
        for address in sorted(set(_CANDIDATE.findall(event.data or ""))):
            if address in self.results or not is_tron_address(address):
                continue
            self.results[address] = True
            found = SpiderFootEvent("TRON_ADDRESS", address, name, event)
            self.notifyListeners(found)
            if not self.opts.get('lookup'):
                continue
            if self.checkForStop():
                return
            account = self.lookup(address)
            if account:
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", self.describe(address, account), name, found))

# End of sfp_tron class
