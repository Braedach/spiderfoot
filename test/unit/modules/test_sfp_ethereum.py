"""sfp_ethereum: finds Ethereum addresses in web page content (restored extractor)."""
from __future__ import annotations

from modules.sfp_ethereum import sfp_ethereum
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase

ADDR = "0x52908400098527886E0F7030069857D2E4169EE7"
TX_HASH = "0x" + "ab" * 32


class TestSfpEthereum(TestModuleBase):

    def _module(self):
        m = sfp_ethereum()
        m.__name__ = "sfp_ethereum"
        m.setup(SpiderFoot(self.default_options), {})
        self.found = []
        m.notifyListeners = lambda evt: self.found.append(evt)
        return m

    def _page(self, text):
        root = SpiderFootEvent("ROOT", "example.com", "", "")
        return SpiderFootEvent("TARGET_WEB_CONTENT", text, "sfp_spider", root)

    def test_watches_web_content_and_needs_no_key(self):
        m = self._module()
        assert m.watchedEvents() == ["TARGET_WEB_CONTENT"]
        assert m.producedEvents() == ["ETHEREUM_ADDRESS"]
        assert not any("key" in o for o in m.opts)

    def test_finds_addresses_once_per_scan(self):
        m = self._module()
        m.handleEvent(self._page(f"Donate: {ADDR}<br>or {ADDR.lower()} (same address)"))
        m.handleEvent(self._page(f'<a href="https://etherscan.io/address/{ADDR}">'))
        assert [e.data for e in self.found] == [ADDR]
        assert self.found[0].eventType == "ETHEREUM_ADDRESS"

    def test_ignores_hashes_and_the_zero_address(self):
        m = self._module()
        m.handleEvent(self._page(f"tx {TX_HASH} burn 0x{'0' * 40} id=0x{'1' * 41}"))
        assert self.found == []
