"""A name that shares an address with the target but not its domain is an affiliate, and starts no look-alike search."""
from __future__ import annotations

from unittest import mock

import pytest

from modules.sfp_builtwith import sfp_builtwith
from modules.sfp_censys import sfp_censys
from modules.sfp_deepinfo import sfp_deepinfo
from modules.sfp_dnsresolve import sfp_dnsresolve
from modules.sfp_fofa import sfp_fofa
from modules.sfp_intelx import sfp_intelx
from modules.sfp_similar import sfp_similar
from modules.sfp_tldsearch import sfp_tldsearch
from modules.sfp_tool_dnstwist import sfp_tool_dnstwist
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.sflib import SpiderFoot

TLDS = ["// ===BEGIN ICANN DOMAINS===", "com", "net", "org", "// ===END ICANN DOMAINS==="]
ADDRESS = "203.0.113.9"
PROVIDERS = "9.113.0.203.bc.cloudprovider.com"      # the reverse name a cloud provider gives the address


def _module(cls, target="example.com", kind="INTERNET_NAME", **opts):
    module = cls()
    module.__name__ = cls.__name__
    module.setup(SpiderFoot({"_internettlds": TLDS, "_dnsserver": "", "_useragent": "t", "_fetchtimeout": 5}),
                 {"_internettlds": TLDS, "_useragent": "t", "_fetchtimeout": 5, **opts})
    module.setTarget(SpiderFootTarget(target, kind))
    module.found = []
    module.notifyListeners = lambda e: module.found.append((e.eventType, e.data))
    module.resolve_host = lambda name: [ADDRESS]
    module.resolve_host6 = lambda name: []
    module.reverse_resolve = lambda ip: [PROVIDERS]
    return module


def _event(etype, data, module="sfp_other"):
    root = SpiderFootEvent("ROOT", "example.com", "", None)
    return SpiderFootEvent(etype, data, module, root)


@pytest.mark.parametrize("host, own", [
    ("example.com", True), ("a.b.example.com", True), ("EXAMPLE.com", True), (PROVIDERS, False), ("notexample.com", False),
])
def test_a_domain_scan_knows_its_own_names(host, own):
    assert _module(sfp_dnsresolve).isTargetsName(host) is own


def test_a_sibling_under_the_same_registered_domain_is_still_the_target_s():
    assert _module(sfp_dnsresolve, target="www.example.com").hostNameType("mail.example.com") == "INTERNET_NAME"


def test_the_provider_s_reverse_name_is_kept_as_an_affiliate():
    module = _module(sfp_dnsresolve)
    module.handleEvent(_event("IP_ADDRESS", ADDRESS, "sfp_tool_dnsx"))
    assert ("AFFILIATE_INTERNET_NAME", PROVIDERS) in module.found
    assert ("AFFILIATE_DOMAIN_NAME", "cloudprovider.com") in module.found
    assert not [e for e in module.found if e[0] == "INTERNET_NAME"]


def test_the_target_s_own_reverse_name_stays_the_target_s():
    module = _module(sfp_dnsresolve)
    module.reverse_resolve = lambda ip: ["mail.example.com"]
    module.handleEvent(_event("IP_ADDRESS", ADDRESS))
    assert ("INTERNET_NAME", "mail.example.com") in module.found


def test_an_address_scan_keeps_its_reverse_name():
    module = _module(sfp_dnsresolve, target=ADDRESS, kind="IP_ADDRESS")
    module.handleEvent(_event("IP_ADDRESS", ADDRESS))
    assert ("INTERNET_NAME", PROVIDERS) in module.found


def test_names_in_an_owned_netblock_follow_the_same_rule():
    module = _module(sfp_dnsresolve, maxnetblock=24)
    module.handleEvent(_event("NETBLOCK_OWNER", "203.0.113.8/30"))
    assert ("AFFILIATE_INTERNET_NAME", PROVIDERS) in module.found and ("INTERNET_NAME", PROVIDERS) not in module.found


def test_the_provider_s_name_does_not_make_the_target_s_address_a_shared_one():
    module = _module(sfp_dnsresolve)
    module.handleEvent(_event("IP_ADDRESS", ADDRESS))
    module.handleEvent(_event("AFFILIATE_INTERNET_NAME", PROVIDERS, "sfp_sslcert"))      # the same name from another module
    assert not module.getTarget().isSharedIP(ADDRESS)
    assert ("AFFILIATE_IPADDR", ADDRESS) not in module.found
    module.handleEvent(_event("AFFILIATE_INTERNET_NAME", "shop.elsewhere.net", "sfp_sslcert"))
    assert module.getTarget().isSharedIP(ADDRESS)                       # another customer on it still counts


def test_tld_searcher_starts_only_from_the_target_s_names():
    module = _module(sfp_tldsearch)
    module._search = mock.Mock()
    module.handleEvent(_event("INTERNET_NAME", PROVIDERS))
    module._search.assert_not_called()
    module.handleEvent(_event("INTERNET_NAME", "www.example.com"))
    assert set(module._search.call_args.args[0]) == {"example.net", "example.org"}


def test_tld_searcher_skips_a_name_made_from_the_address_in_an_address_scan():
    module = _module(sfp_tldsearch, target=ADDRESS, kind="IP_ADDRESS")
    module._search = mock.Mock()
    module.handleEvent(_event("INTERNET_NAME", PROVIDERS))
    module._search.assert_not_called()
    module.handleEvent(_event("INTERNET_NAME", "mail.mycompany.com"))
    module._search.assert_called_once()


@pytest.mark.parametrize("cls", [sfp_similar, sfp_tool_dnstwist])
def test_the_other_look_alike_modules_do_not_start_from_another_domain(cls):
    module = _module(cls)
    module.sf.domainKeyword = mock.Mock(return_value="")
    module.handleEvent(_event("DOMAIN_NAME", "cloudprovider.com"))
    module.sf.domainKeyword.assert_not_called()
    module.handleEvent(_event("DOMAIN_NAME", "example.com"))
    module.sf.domainKeyword.assert_called_once()


def test_fofa_rows_about_other_hosts_are_affiliates():
    module = _module(sfp_fofa, api_key="k", api_email="e")
    module.query = lambda q: {"results": [
        {"host": "https://www.example.com:8443", "domain": "example.com", "ip": ADDRESS},
        {"host": "shop.elsewhere.net", "domain": "elsewhere.net", "ip": "198.51.100.7"}]}
    module.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert ("IP_ADDRESS", ADDRESS) in module.found and ("DOMAIN_NAME", "example.com") in module.found
    assert [e for e in module.found if e[1] in ("shop.elsewhere.net", "elsewhere.net", "198.51.100.7")] == [
        ("AFFILIATE_INTERNET_NAME", "shop.elsewhere.net"), ("AFFILIATE_DOMAIN_NAME", "elsewhere.net"),
        ("AFFILIATE_IPADDR", "198.51.100.7")]


def test_intelx_and_deepinfo_names_outside_the_target_are_affiliates():
    module = _module(sfp_intelx, api_key="k", base_url="2.intelx.io")
    module.query = lambda q, kind: [{"selectors": [
        {"selectortype": 2, "selectorvalueh": "dev.example.com"}, {"selectortype": 2, "selectorvalueh": "elsewhere.net"}]}
    ] if kind == "phonebook" else []
    module.handleEvent(_event("INTERNET_NAME", "example.com"))
    assert module.found == [("INTERNET_NAME", "dev.example.com"), ("AFFILIATE_INTERNET_NAME", "elsewhere.net"),
                            ("AFFILIATE_DOMAIN_NAME", "elsewhere.net")]
    module = _module(sfp_deepinfo, api_key="k")
    module.query_passive_dns = lambda name: {"results": [{"hostname": "dev.example.com"}, {"hostname": "elsewhere.net"}]}
    module.handleEvent(_event("INTERNET_NAME", "example.com"))
    assert module.found == [("INTERNET_NAME", "dev.example.com"), ("AFFILIATE_INTERNET_NAME", "elsewhere.net")]


def test_builtwith_can_read_names_on_a_shared_address():
    module = _module(sfp_builtwith, api_key="k", maxage=30)
    module.queryDomainInfo = lambda t: None
    module.queryRelationships = lambda t: [{"Domain": "example.com", "Identifiers": [
        {"Type": "ip", "Value": name, "Last": 9e15} for name in ("dev.example.com", "elsewhere.net")]}]
    module.handleEvent(_event("DOMAIN_NAME", "example.com"))
    assert ("INTERNET_NAME", "dev.example.com") in module.found and ("CO_HOSTED_SITE", "elsewhere.net") in module.found


def test_censys_names_of_another_customer_are_affiliates():
    module = _module(sfp_censys, censys_api_key="k")
    module.queryHosts = lambda q: {"result": {"resource": {"dns": {"names": ["www.example.com", "elsewhere.net"]}}}}
    module.handleEvent(_event("IP_ADDRESS", ADDRESS))
    names = [e for e in module.found if e[0].endswith("INTERNET_NAME")]
    assert names == [("INTERNET_NAME", "www.example.com"), ("AFFILIATE_INTERNET_NAME", "elsewhere.net")]
