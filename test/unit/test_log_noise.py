"""Worker and AI-service log noise found on a live scan, and scan-log gaps.

- The scan start/finish events went to an in-process event bus that a Celery worker never connects:
  "Cannot publish: event bus not running" twice per scan.
- urllib3 warned on every deliberate unverified HTTPS request a module made (thousands of lines per scan).
- Warnings from modules had no way into the scan's log, and errors from the shared network helpers left out the
  scan ID, so they never reached it either.
- The local embedding model ran with onnxruntime's default threads, which pins CPUs the container may not have.
"""
from __future__ import annotations

import logging
import warnings

import pytest


class _Registry:
    def __init__(self, bus):
        self.bus = bus

    def has(self, name):
        return True

    def get(self, name):
        return self.bus


def test_scan_events_are_not_published_to_a_bus_that_is_not_running(monkeypatch, caplog):
    from spiderfoot import service_integration
    from spiderfoot.eventbus.memory import InMemoryEventBus
    bus = InMemoryEventBus()
    monkeypatch.setattr("spiderfoot.service_registry.get_registry", lambda: _Registry(bus))
    published = []
    monkeypatch.setattr(bus, "publish_sync", lambda env: published.append(env) or True)
    with caplog.at_level(logging.WARNING):
        service_integration._wire_scan_eventbus("SCAN1")
    assert published == [] and "Cannot publish" not in caplog.text
    assert service_integration._connected_event_bus() is None


def test_scan_events_still_go_to_a_connected_bus(monkeypatch):
    from spiderfoot import service_integration
    from spiderfoot.eventbus.memory import InMemoryEventBus
    bus = InMemoryEventBus()
    bus._running = True
    monkeypatch.setattr("spiderfoot.service_registry.get_registry", lambda: _Registry(bus))
    published = []
    monkeypatch.setattr(bus, "publish_sync", lambda env: published.append(env) or True)
    service_integration._wire_scan_eventbus("SCAN1")
    assert [e.topic for e in published] == ["scan.started"]


def test_unverified_https_warning_is_silenced_once_modules_are_loaded():
    import subprocess
    import sys
    code = ("import warnings; warnings.simplefilter('always'); import spiderfoot.plugins.plugin, urllib3\n"
            "with warnings.catch_warnings(record=True) as seen:\n"
            "    warnings.warn('unverified', urllib3.exceptions.InsecureRequestWarning)\n"
            "    warnings.warn('other', UserWarning)\n"
            "print([str(w.message) for w in seen])")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert out.stdout.strip().splitlines()[-1] == "['other']", out.stderr[-500:]


def _plugin():
    from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin

    class _P(SpiderFootModernPlugin):
        pass
    p = _P()
    p.__name__ = "sfp_test"
    p.setScanId("SCAN9")
    return p


def test_module_warnings_carry_the_scan_id(caplog):
    p = _plugin()
    with caplog.at_level(logging.WARNING):
        p.warning("the service answered slowly")
    rec = [r for r in caplog.records if "answered slowly" in r.getMessage()][0]
    assert rec.levelname == "WARNING" and rec.scanId == "SCAN9"


def test_network_helper_errors_carry_the_scan_id(caplog):
    p = _plugin()

    class _Boom:
        def fetchUrl(self, *a, **k):
            raise RuntimeError("connection reset")
    p.sf = _Boom()
    p._http_service = None
    p._get_service = lambda name: None
    with caplog.at_level(logging.ERROR):
        assert p.fetch_url("https://example.com/") is None
    rec = [r for r in caplog.records if "connection reset" in r.getMessage()][0]
    assert rec.scanId == "SCAN9"


def test_db_log_handler_keeps_warnings():
    from spiderfoot.observability.logger import SpiderFootDbLogHandler
    h = SpiderFootDbLogHandler.__new__(SpiderFootDbLogHandler)
    h.shutdown_hook = True
    import queue
    h.log_queue = queue.Queue()
    rec = logging.LogRecord("spiderfoot.module.sfp_test", logging.WARNING, "", 0, "slow", (), None)
    rec.scanId = "SCAN9"
    h.emit(rec)
    assert h.log_queue.get_nowait()[:3] == ("SCAN9", "WARNING", "slow")


@pytest.fixture
def db_log(monkeypatch):
    """A listener whose database handler writes to the list it returns."""
    from queue import Queue
    from spiderfoot.observability import logger
    saved = []

    def handle(self):
        self.dbh = type("Db", (), {"scanLogEvents": lambda _self, batch: saved.extend(b[2] for b in batch) or True})()

    monkeypatch.setattr(logger.SpiderFootDbLogHandler, "makeDbh", handle)
    monkeypatch.setattr(logger.SpiderFootDbLogHandler, "FLUSH_SECONDS", 0.5)
    queue = Queue()
    listener = logger.logListenerSetup(queue, {})
    yield listener, queue, saved
    logger.stop_listener(listener)


def _line(text):
    rec = logging.LogRecord("spiderfoot.module.sfp_test", logging.INFO, "", 0, text, (), None)
    rec.scanId = "SCAN9"
    return rec


def test_a_single_line_is_saved_while_the_scan_is_quiet(db_log):
    """Lines were saved in fives, so a quiet scan's log stayed empty until it was nearly done."""
    import time
    _, queue, saved = db_log
    queue.put(_line("only line"))
    end = time.monotonic() + 10
    while not saved and time.monotonic() < end:
        time.sleep(0.05)
    assert saved == ["only line"]


def test_stopping_the_listener_saves_the_last_lines_and_ends_its_thread(db_log):
    from spiderfoot.observability.logger import SpiderFootDbLogHandler
    listener, queue, saved = db_log
    queue.put(_line("last line"))
    listener.stop()
    assert saved == ["last line"]
    handler = next(h for h in listener.handlers if isinstance(h, SpiderFootDbLogHandler))
    assert not handler.logging_thread.is_alive()


@pytest.mark.parametrize("env,expected", [("3", 3), ("", None), ("zero", None)])
def test_embedding_threads(monkeypatch, env, expected):
    import os
    from spiderfoot.services.embedding_service import _embedding_threads
    monkeypatch.setenv("SF_EMBEDDING_THREADS", env)
    n = _embedding_threads()
    if expected is None:
        assert 1 <= n <= 4 and n <= (len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else 4)
    else:
        assert n == expected
