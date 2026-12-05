from __future__ import annotations

"""SpiderFoot plug-in module: ethereum."""

# -------------------------------------------------------------------------------
# Name:         sfp_ethereum
# Purpose:      Identify Ethereum addresses in content retrieved by other modules (such as sfp_spider).
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     03/09/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------
#
# The original extractor, restored. A later rewrite had turned this module into a stub that watched the scan root,
# asked for an API key and produced nothing, so no Ethereum address was found in web content and sfp_etherscan (which
# looks them up) never had anything to look up.

import re

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

# An address is 0x and 40 hex digits, not part of a longer hex string (a transaction hash has 64).
_ADDRESS = re.compile(r"(?<![0-9A-Za-z])(0x[0-9a-fA-F]{40})(?![0-9A-Za-z])")
_ZERO = "0x" + "0" * 40


class sfp_ethereum(SpiderFootAsyncPlugin):
    """Identify Ethereum addresses in scraped web pages."""
    module_type = ModuleType(
        category=Category.CONTENT_ANALYSIS,
        contacts={Contact.NONE},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "Ethereum Address Extractor",
        'summary': "Identify Ethereum addresses in scraped web pages.",
        'useCases': ['Footprint', 'Investigate'],
        "dataSource": {
            "website": None,
            "model": "FREE_NOAUTH_UNLIMITED",
            "references": [],
            "description": "Local data processing and extraction (no external API).",
        },
    }

    opts = {}
    optdescs = {}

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
        return ["ETHEREUM_ADDRESS"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Report each Ethereum address found in the page, once per scan."""
        if self.errorState:
            return
        for address in sorted(set(_ADDRESS.findall(event.data or ""))):
            key = address.lower()
            if key == _ZERO or key in self.results:
                continue
            self.results[key] = True
            self.debug(f"Ethereum address found: {address}")
            self.notifyListeners(SpiderFootEvent(
                "ETHEREUM_ADDRESS", address, getattr(self, '__name__', self.__class__.__name__), event))

# End of sfp_ethereum class
