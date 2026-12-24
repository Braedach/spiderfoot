from __future__ import annotations

"""SpiderFoot plug-in module: arbitrum."""

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, etherscan_judge
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)

class sfp_arbitrum(SpiderFootAsyncPlugin):
    """Monitors Arbitrum blockchain for transactions and emits events."""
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
        service=Service('Arbitrum Blockchain Monitor', 'https://arbiscan.io/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Arbitrum Blockchain Monitor",
        'summary': "Monitors Arbitrum blockchain for transactions and emits events.",
        'dataSource': {
            'name': 'Etherscan (Arbitrum One)',
            'summary': 'Etherscan API V2 (Arbitrum One) for Arbitrum blockchain monitoring',
            'model': 'FREE_AUTH_LIMITED',
            'apiKeyInstructions': [
                'Register at https://etherscan.io/register (one Etherscan key covers Arbitrum and the other chains).',
                'Create a key at https://etherscan.io/myapikey and paste it into the module configuration.'
            ]
        }
    }

    opts = {
        "api_key": "",
        "addresses": "",  # Comma-separated Arbitrum addresses
        "max_transactions": 10,
        "start_block": 0,
        "end_block": 0,
        "min_value": 0.0,
        "event_types": "transfer,contract",  # Comma-separated event types
        "output_format": "summary"  # summary, full
    }

    optdescs = {
        "api_key": "Etherscan API key (Etherscan API V2; Arbiscan keys no longer work).",
        "addresses": "Comma-separated list of Arbitrum addresses.",
        "max_transactions": "Maximum number of transactions to fetch per address.",
        "start_block": "Start block number for filtering transactions (0 for earliest).",
        "end_block": "End block number for filtering transactions (0 for latest).",
        "min_value": "Minimum transaction value (ETH) to include.",
        "event_types": "Comma-separated list of event types to include (e.g., transfer,contract).",
        "output_format": "Output format: summary (default) or full."
    }

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.debug(f"[setup] Options: {self.opts}")
        # Option validation
        if not self.opts.get("api_key"):
            self.error("[setup] API key is required.")
            self.errorState = True

            return
        if not self.opts.get("addresses") or not str(self.opts.get("addresses")).strip():
            self.error("[setup] addresses is required.")
            self.errorState = True

            return
        if not isinstance(self.opts.get("max_transactions"), int) or self.opts["max_transactions"] <= 0:
            self.error("[setup] max_transactions must be a positive integer.")
            self.errorState = True

            return
        if self.opts.get("output_format") not in ["summary", "full"]:
            self.error("[setup] output_format must be 'summary' or 'full'.")
            self.errorState = True

            return

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the price endpoint of the explorer API (no lookup of a target)."""
        from urllib.parse import quote, urlencode

        return http_check(self, f"https://api.etherscan.io/v2/api?chainid=42161&module=stats&action=ethprice&apikey={quote(opt(self, 'api_key'), safe='')}",
                          service="Etherscan (Arbitrum)", judge=etherscan_judge("Etherscan (Arbitrum)"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["ROOT"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["ARBITRUM_ADDRESS", "ARBITRUM_TX"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """
        Handle ROOT event and monitor Arbitrum blockchain for transactions for configured addresses.
        Emits ARBITRUM_TX and ARBITRUM_ADDRESS events for each relevant transaction found.
        """
        if self.errorState:
            return

        self.debug(f"[handleEvent] Received event: {event.eventType}")
        if event.eventType not in self.watchedEvents():
            self.debug(f"[handleEvent] Ignoring event type: {event.eventType}")
            return

        import requests
        addresses = [a.strip() for a in str(self.opts.get("addresses", "")).split(",") if a.strip()]
        api_key = self.opts.get("api_key")
        max_tx = int(self.opts.get("max_transactions", 10))
        start_block = int(self.opts.get("start_block", 0))
        end_block = int(self.opts.get("end_block", 0))
        min_value = float(self.opts.get("min_value", 0.0))
        event_types = [e.strip().lower() for e in str(self.opts.get("event_types", "transfer,contract")).split(",") if e.strip()]
        output_format = self.opts.get("output_format", "summary")

        for address in addresses:
            if self.checkForStop():
                return

            url = (
                f"https://api.etherscan.io/v2/api?chainid=42161&module=account&action=txlist&address={address}"
                f"&startblock={start_block}&endblock={end_block if end_block > 0 else 99999999}"
                f"&sort=desc&apikey={api_key}"
            )
            self.debug(f"[handleEvent] Fetching transactions for {address} from {url}")
            try:
                resp = requests.get(url, timeout=30)
                self.noteReply("api.etherscan.io", resp.status_code)
                if resp.status_code != 200:
                    self.error(f"[handleEvent] Etherscan API error: {resp.status_code}")
                    continue
                data = resp.json()
                if data.get("status") != "1" or not data.get("result"):
                    self.info(f"[handleEvent] No transactions found for {address}.")
                    continue
                txs = data["result"][:max_tx]
                for tx in txs:
                    value_eth = float(tx.get("value", 0)) / 1e18
                    if value_eth < min_value:
                        continue
                    tx_type = "transfer" if tx.get("input", "0x") == "0x" else "contract"
                    if tx_type not in event_types:
                        continue
                    if output_format == "summary":
                        tx_summary = f"From: {tx.get('from')} To: {tx.get('to')} Value: {value_eth} ETH Hash: {tx.get('hash')} Block: {tx.get('blockNumber')}"
                        evt = SpiderFootEvent(
                            "ARBITRUM_TX",
                            tx_summary,
                            self.__class__.__name__,
                            event
                        )
                        self.notifyListeners(evt)
                    else:
                        evt = SpiderFootEvent(
                            "ARBITRUM_TX",
                            str(tx),
                            self.__class__.__name__,
                            event
                        )
                        self.notifyListeners(evt)
                # Emit ARBITRUM_ADDRESS event for the address
                evt_addr = SpiderFootEvent(
                    "ARBITRUM_ADDRESS",
                    address,
                    self.__class__.__name__,
                    event
                )
                self.notifyListeners(evt_addr)
            except requests.RequestException as e:
                self.noteReply("api.etherscan.io")
                self.error(f"Etherscan did not answer for {address}: {type(e).__name__}")    # e holds the URL, and so the key
            except Exception as e:
                self.error(f"[handleEvent] Error fetching Arbitrum transactions for {address}: {e}")

    def shutdown(self) -> None:
        """Shutdown."""
        self.debug("[shutdown] Shutting down Arbitrum module.")
