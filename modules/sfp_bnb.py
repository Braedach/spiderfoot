from __future__ import annotations

"""SpiderFoot plug-in module: bnb."""

# -------------------------------------------------------------------------------
# Name:         sfp_bnb
# Purpose:      Check found 0x addresses on BNB Smart Chain (balance, transactions sent, contract or wallet).
#
# Licence:      MIT
# -------------------------------------------------------------------------------
#
# BNB Smart Chain uses the same 0x address format as Ethereum, so an address found on a page (by sfp_ethereum) may
# hold funds there too. The lookups go to the chain's own public JSON-RPC node, which needs no key: Etherscan's API
# covers BNB Chain only on paid plans since late 2025.

import json

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

_WEI = 10 ** 18


class sfp_bnb(SpiderFootAsyncPlugin):
    """Check 0x addresses on BNB Smart Chain through its public node."""
    module_type = ModuleType(
        category=Category.PUBLIC_REGISTRIES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('BNB Smart Chain', 'https://www.bnbchain.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "BNB Smart Chain",
        'summary': "Check addresses found in the scan on BNB Smart Chain: balance, transactions sent, and whether "
                   "the address is a contract.",
        'useCases': ['Footprint', 'Investigate'],
        'dataSource': {
            'website': "https://www.bnbchain.org/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://docs.bnbchain.org/bnb-smart-chain/developers/json_rpc/json-rpc-endpoint/",
            ],
            'description': "BNB Smart Chain's public JSON-RPC endpoints, run by BNB Chain. No key; rate limited.",
        },
    }

    opts = {
        'rpc_url': "https://bsc-dataseed.bnbchain.org",
        'report_unused': False,
    }
    optdescs = {
        'rpc_url': "BNB Smart Chain JSON-RPC endpoint (the public node, or your own).",
        'report_unused': "Also report addresses that have never been used on BNB Smart Chain (no balance, nothing "
                         "sent, no contract).",
    }

    results = None

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["ETHEREUM_ADDRESS"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["BNB_ADDRESS", "RAW_RIR_DATA"]

    def lookup(self, address: str) -> dict | None:
        """Balance (wei), nonce and code of ``address``, or None when the node gave no usable answer."""
        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [address, "latest"]},
            {"jsonrpc": "2.0", "id": 2, "method": "eth_getTransactionCount", "params": [address, "latest"]},
            {"jsonrpc": "2.0", "id": 3, "method": "eth_getCode", "params": [address, "latest"]},
        ]
        res = self.fetch_url(self.opts['rpc_url'], method="POST", data=json.dumps(calls),
                             headers={"Content-Type": "application/json"},
                             timeout=self.opts.get('_fetchtimeout', 15),
                             useragent=self.opts.get('_useragent', "SpiderFoot"))
        if not res or str(res.get('code')) != "200" or not res.get('content'):
            self.info(f"BNB Smart Chain node gave no answer for {address} (HTTP {res.get('code') if res else 'none'}).")
            return None
        try:
            answers = {a.get("id"): a.get("result") for a in json.loads(res['content']) if isinstance(a, dict)}
            return {
                "balance": int(answers[1], 16),
                "nonce": int(answers[2], 16),
                "contract": (answers.get(3) or "0x") not in ("0x", "0x0", ""),
            }
        except (ValueError, TypeError, KeyError, AttributeError) as e:
            self.info(f"BNB Smart Chain node gave an unreadable answer for {address}: {e}")
            return None

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Look up each address once per scan."""
        if self.errorState:
            return
        address = (event.data or "").strip()
        key = address.lower()
        if not address or key in self.results:
            return
        self.results[key] = True

        info = self.lookup(address)
        if info is None:
            return
        used = info["balance"] or info["nonce"] or info["contract"]
        if not used and not self.opts.get('report_unused'):
            self.debug(f"{address} has never been used on BNB Smart Chain.")
            return

        name = getattr(self, '__name__', self.__class__.__name__)
        found = SpiderFootEvent("BNB_ADDRESS", address, name, event)
        self.notifyListeners(found)
        kind = "contract" if info["contract"] else "wallet"
        summary = (f"BNB Smart Chain {kind} {address}: balance {info['balance'] / _WEI:.6f} BNB, "
                   f"{info['nonce']} transaction(s) sent.\n<SFURL>https://bscscan.com/address/{address}</SFURL>")
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", summary, name, found))

# End of sfp_bnb class
