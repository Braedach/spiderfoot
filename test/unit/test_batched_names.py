"""Modules that guess names check every name, in groups of ``batch_size`` (one name per group used to be skipped, and the
cloud storage modules never checked the last group)."""
from __future__ import annotations

import importlib

import pytest

from spiderfoot import SpiderFootEvent


def load(name, **opts):
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    module = cls.__new__(cls)
    module.opts = {**cls.opts, **opts}
    return module


@pytest.mark.parametrize("name", ["sfp_azureblobstorage", "sfp_s3bucket", "sfp_googleobjectstorage", "sfp_digitaloceanspace"])
@pytest.mark.parametrize("count", [1, 3, 4, 7, 8])
def test_storage_modules_check_every_address(name, count):
    module, groups = load(name, batch_size=4), []

    def check(sites):
        groups.append(sites)
        return {site: "1" for site in sites}

    module.threadSites = check
    sites = [f"https://{i}" for i in range(count)]
    found = module.batchSites(sites)
    assert [s for group in groups for s in group] == sites
    assert max(map(len, groups)) <= 4
    assert len(found) == count


def test_dnsbrute_tries_every_name(monkeypatch):
    module, tried = load("sfp_dnsbrute", batch_size=4, numbersuffix=False), []
    module.events, module.errorState = {}, False
    module.sublist = {f"n{i}": True for i in range(23)}
    module.debug = lambda *a: None
    module.checkForStop = lambda: False
    module.sf = type("Sf", (), {"hashstring": staticmethod(str), "checkDnsWildcard": staticmethod(lambda d: False)})()
    module.getTarget = lambda: type("T", (), {"matches": staticmethod(lambda *a, **k: True)})()
    module.tryHostWrapper = lambda names, event: tried.extend(names)
    module.handleEvent(SpiderFootEvent("DOMAIN_NAME", "example.com", "sfp_test", SpiderFootEvent("ROOT", "example.com", "", None)))
    assert tried == [f"n{i}.example.com" for i in range(23)]


def test_hosting_ranges_include_their_first_and_last_address():
    module = load("sfp_hosting")
    module._ranges = module._starts = None
    module.errorState = False
    module.cache_get = lambda *a: '1.0.0.0,1.0.0.255,First,http://first/\n2.0.0.0,2.0.0.9,"Second, Inc",http://second/\nbad line\n'
    assert module.queryAddr("1.0.0.0") == ["First", "http://first/"]
    assert module.queryAddr("1.0.0.255") == ["First", "http://first/"]
    assert module.queryAddr("2.0.0.5") == ["Second, Inc", "http://second/"]
    for outside in ("0.255.255.255", "1.0.1.0", "2.0.0.10", "2001:db8::1", "not an address"):
        assert module.queryAddr(outside) is None


def test_module_log_lines_name_the_module():
    import logging
    from spiderfoot.observability.logger import SpiderFootDbLogHandler as Handler
    handler = Handler.__new__(Handler)
    handler.shutdown_hook, lines = True, []
    handler.log_queue = type("Q", (), {"put": staticmethod(lines.append)})()
    for logger_name in ("spiderfoot.sfp_dnsbrute", "spiderfoot.scan.scanner"):
        record = logging.LogRecord(logger_name, logging.INFO, "/x/plugin.py", 1, "hello", None, None)
        record.scanId = "s1"
        handler.emit(record)
    assert [line[3] for line in lines] == ["sfp_dnsbrute", "plugin"]
