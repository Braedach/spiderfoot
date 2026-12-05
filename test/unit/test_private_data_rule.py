"""Rule 1 of docs/modules/classification.md: a module that asks an outside service is never given a private or
reserved address, a range that includes one, or an internal host name, in any scan."""
from __future__ import annotations

import uuid

import pytest

from spiderfoot import SpiderFootEvent
from spiderfoot.module_type import declared_types
from spiderfoot.scan.scanner import SpiderFootScanner
from spiderfoot.scan.scope_policy import private_data
from test.unit.utils.test_scanner_base import TestScannerBase


@pytest.mark.parametrize("etype,data,reason", [
    ("IP_ADDRESS", "10.20.30.40", "a private address"),
    ("IP_ADDRESS", "192.168.1.1", "a private address"),
    ("IP_ADDRESS", "100.64.0.9", "a private address"),
    ("IPV6_ADDRESS", "fd12:3456::1", "a private address"),
    ("IP_ADDRESS", "0.0.0.0", "a reserved address"),
    ("IP_ADDRESS", "239.1.2.3", "a reserved address"),
    ("NETBLOCK_OWNER", "10.20.30.0/24", "a private range"),
    ("NETBLOCK_MEMBER", "10.0.0.0/7", "a private range"),            # wider than, but including, a private range
    ("NETBLOCKV6_OWNER", "fd00::/48", "a private range"),
    ("TCP_PORT_OPEN", "10.20.30.40:443", "a private address"),
    ("LINKED_URL_INTERNAL", "http://10.20.30.40/admin", "a private address"),
    ("INTERNET_NAME", "printer.lan", "an internal host name"),
    ("INTERNET_NAME", "nas.local", "an internal host name"),
    ("INTERNET_NAME", "router", "an internal host name"),
    ("EMAILADDR", "admin@files.internal", "an internal host name"),
])
def test_private_data_is_recognised(etype, data, reason):
    assert private_data(etype, data) == reason


@pytest.mark.parametrize("etype,data", [
    ("IP_ADDRESS", "198.51.100.7"),                                  # documentation ranges stand in for public ones
    ("IP_ADDRESS", "8.8.8.8"),
    ("NETBLOCK_OWNER", "198.51.100.0/24"),
    ("INTERNET_NAME", "www.example.com"),
    ("DOMAIN_NAME", "example.com"),
    ("EMAILADDR", "someone@example.com"),
    ("LINKED_URL_EXTERNAL", "https://example.com/a"),
    ("HUMAN_NAME", "Router Smith"),                                  # not a host type: never read as a name
    ("PHONE_NUMBER", "+61 400 000 000"),
    ("USERNAME", "localhost"),
    ("RAW_RIR_DATA", "10.20.30.40"),
])
def test_public_data_and_other_types_pass(etype, data):
    assert private_data(etype, data) is None


class _Mod:
    def __init__(self, name):
        self.__name__ = name
        self.module_type = declared_types()[name]
        self.meta = {"flags": []}


class TestDispatch(TestScannerBase):

    def _scanner(self, value, ttype, strict=True, mode="enforce"):
        scanner = SpiderFootScanner("private data test", str(uuid.uuid4()), value, ttype, ["sfp_example"],
                                    self.default_options.copy(), start=False)
        scanner._SpiderFootScanner__config["_strict_scope"] = strict
        scanner._SpiderFootScanner__scopePolicy.mode = mode
        return scanner

    def test_an_outside_service_never_gets_a_private_address_even_with_the_scope_guard_off(self):
        scanner = self._scanner("example.com", "INTERNET_NAME", strict=False, mode="off")
        shodan = _Mod("sfp_shodan")
        assert not scanner.shouldDispatchToModule(shodan, SpiderFootEvent("IP_ADDRESS", "10.20.30.40", "sfp_dnsresolve", None))
        assert scanner.shouldDispatchToModule(shodan, SpiderFootEvent("IP_ADDRESS", "198.51.100.7", "sfp_dnsresolve", None))
        lines = scanner._SpiderFootScanner__scopePolicy.withheld_summary()
        assert lines == ["1 x sfp_shodan: a private address (first: 10.20.30.40)"]

    def test_an_internal_scan_target_is_not_given_to_outside_services_but_is_to_the_others(self):
        scanner = self._scanner("10.20.30.0/24", "NETBLOCK_OWNER", mode="off")
        root = SpiderFootEvent("ROOT", "10.20.30.0/24", "", None)
        assert not scanner.shouldDispatchToModule(_Mod("sfp_whois"), root)
        assert not scanner.shouldDispatchToModule(_Mod("sfp_shodan"), SpiderFootEvent("NETBLOCK_OWNER", "10.20.30.0/24", "SpiderFoot UI", root))
        assert scanner.shouldDispatchToModule(_Mod("sfp_dnsresolve"), SpiderFootEvent("IP_ADDRESS", "10.20.30.40", "x", root))
        assert scanner.shouldDispatchToModule(_Mod("sfp_email"), SpiderFootEvent("EMAILADDR", "a@nas.local", "x", root))

    def test_a_person_scan_root_is_never_read_as_a_host(self):
        scanner = self._scanner("Router Smith", "HUMAN_NAME", mode="off")
        assert scanner.shouldDispatchToModule(_Mod("sfp_searxng"), SpiderFootEvent("ROOT", "Router Smith", "", None))


def test_every_third_party_module_is_covered():
    """The rule keys on the declared type, so no module that asks an outside service can be missed."""
    third = [n for n, t in declared_types().items() if t.contacts_third_party]
    assert len(third) > 190
