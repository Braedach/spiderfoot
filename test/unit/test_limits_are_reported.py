"""A limit in Settings that leaves work undone says so in the module's outcome."""
from __future__ import annotations

import pytest

from spiderfoot import SpiderFootEvent


def event(data, kind="LINKED_URL_INTERNAL"):
    return SpiderFootEvent(kind, data, "sfp_spider", SpiderFootEvent("ROOT", "x", "", None))


def make(cls, **options):
    module = cls()
    module.__name__ = cls.__name__
    module.opts = {**cls.opts, **options}
    module.results = {}
    module.said = []
    module.info = module.said.append
    return module


def test_one_item_is_counted_once_and_the_examples_stay_short():
    from modules.sfp_tool_sqlmap import sfp_tool_sqlmap
    module = make(sfp_tool_sqlmap)
    for name in "a b a c d e".split():
        module.leftOut("endpoint(s) not tested", name, 10, "max_targets")
    assert module.not_checked == "5 endpoint(s) not tested: the limit of 10 (max_targets) was reached (a, b, c and 2 more)."
    assert module.not_checked_reason == "own-limit"
    assert len(module.said) == 1


def test_sqlmap_reports_both_limits():
    from modules.sfp_tool_sqlmap import sfp_tool_sqlmap
    module = make(sfp_tool_sqlmap, max_targets=1, max_form_pages=1)
    module._runs = module._form_runs = 1
    module.handleEvent(event("http://h.example.com/a.php?id=1"))
    assert "1 endpoint(s) not tested" in module.not_checked and "1 page(s) not checked for forms" in module.not_checked


def test_katana_reports_start_addresses_and_hosts():
    from modules.sfp_tool_katana import sfp_tool_katana
    module = make(sfp_tool_katana, max_seed_urls=1, max_host_seeds=1)
    module.seedKeys, module.hostSeeds, module.seedCount = set(), set(), 0
    for url in ("http://a.example.com/x", "http://a.example.com/y", "http://b.example.com/z"):
        module._should_crawl_from(event(url))
    assert "1 address(es) not used to start a crawl" in module.not_checked
    assert "1 host(s) not crawled" in module.not_checked and "b.example.com" in module.not_checked


def test_gobuster_reports_folders():
    from modules.sfp_tool_gobuster import sfp_tool_gobuster
    module = make(sfp_tool_gobuster, max_targets=0)
    module._runs = 0
    module.handleEvent(event("http://h.example.com/a/"))
    module.handleEvent(event("http://h.example.com/b/"))
    assert module.not_checked.startswith("2 folder(s) not brute-forced")


def test_ffuf_reports_sites_and_sub_folders():
    from modules.sfp_tool_ffuf import sfp_tool_ffuf
    module = make(sfp_tool_ffuf, max_targets=0, max_subdirs_per_host=0)
    module._runs = 0
    assert not module._within_budget("https://h.example.com/", "https://h.example.com", "/")
    assert not module._within_budget("https://h.example.com/a/", "https://h.example.com", "/a/")
    assert "1 site(s) not fuzzed" in module.not_checked and "1 sub-folder(s) not fuzzed" in module.not_checked


def test_version_lookups_past_the_limit_are_reported():
    from modules.sfp_cve_by_version import sfp_cve_by_version
    module = make(sfp_cve_by_version, max_lookups=0)
    module._lookups, module._late = 0, False
    module._check(event("nginx/1.18.0", "WEBSERVER_BANNER"), "nginx", "1.18.0", "", "", declared=False)
    assert "1 software version(s) not looked up" in module.not_checked and "nginx 1.18.0" in module.not_checked


def test_cves_past_the_limit_per_version_are_reported():
    from modules.sfp_cve_by_version import sfp_cve_by_version
    module = make(sfp_cve_by_version, max_per_product=1, use_osv=False)
    module._lookups, module._late = 0, False
    module.notifyListeners = lambda e: None
    module.nvd_cves = lambda *args: [{"id": f"CVE-2000-000{n}", "kev": False, "score": 5.0, "summary": "s",
                                      "source": "NVD"} for n in (1, 2)]
    module._check(event("nginx/1.18.0", "WEBSERVER_BANNER"), "nginx", "1.18.0", "", "", declared=False)
    assert "nginx 1.18.0: 2 CVEs" in module.not_checked


def test_nothing_is_reported_while_under_the_limits():
    from modules.sfp_tool_ffuf import sfp_tool_ffuf
    module = make(sfp_tool_ffuf)
    module._runs = 0
    assert module._within_budget("https://h.example.com/", "https://h.example.com", "/")
    assert not getattr(module, "not_checked", "")
