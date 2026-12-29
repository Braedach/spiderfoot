"""How many scanning tools run at once (docs/design/tool-capacity.md)."""
from __future__ import annotations

import subprocess
import threading
from unittest.mock import MagicMock

import pytest

from spiderfoot import capacity, target_rate


@pytest.fixture(autouse=True)
def alone(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    monkeypatch.setattr(target_rate, "WAIT_SECONDS", 0.01)
    target_rate.reset()
    yield
    target_rate.reset()


def module(slots=1):
    m = MagicMock()
    m.opts = {} if slots is None else {"_toolsatonce": slots}
    m.checkForStop.return_value = False
    m._slot_waited = 0.0
    return m


def cgroup(tmp_path, monkeypatch, limit, used, cached=0, cpu="max 100000"):
    for name, text in (("memory.max", limit), ("memory.current", used), ("memory.stat", f"inactive_file {cached}\n"),
                       ("cpu.max", cpu)):
        (tmp_path / name).write_text(str(text))
    monkeypatch.setattr(capacity, "_CGROUP", str(tmp_path))


def test_slots_are_the_fewer_of_cores_and_gigabytes(tmp_path, monkeypatch):
    monkeypatch.setattr(capacity.os, "sched_getaffinity", lambda pid: set(range(6)), raising=False)
    cgroup(tmp_path, monkeypatch, 6 * 1024 ** 3, 0)
    assert capacity.automatic() == 6
    cgroup(tmp_path, monkeypatch, 3 * 1024 ** 3, 0)
    assert capacity.automatic() == 3
    cgroup(tmp_path, monkeypatch, 16 * 1024 ** 3, 0, cpu="100000 100000")
    assert capacity.automatic() == capacity.FEWEST


def test_cached_files_count_as_free(tmp_path, monkeypatch):
    cgroup(tmp_path, monkeypatch, 1000, 900, cached=300)
    assert capacity.memory_free() == 400


def test_a_second_tool_waits_for_the_slot():
    started, waiting = [], module()
    told = threading.Event()
    waiting.info.side_effect = lambda *_: told.set()
    held = capacity.slot(module())
    held.__enter__()
    thread = threading.Thread(target=lambda: capacity.run(waiting, lambda cmd: started.append(cmd), ["tool"]))
    thread.start()
    assert told.wait(2) and not started
    held.__exit__(None, None, None)
    thread.join(2)
    assert started == [["tool"]] and waiting._slot_waited > 0


def test_low_memory_holds_the_next_tool_but_never_the_only_one(tmp_path, monkeypatch):
    cgroup(tmp_path, monkeypatch, 1000, 999)
    with capacity.slot(module(4)) as first:
        assert first
        stopping = module(4)
        stopping.checkForStop.return_value = True
        with capacity.slot(stopping) as second:
            assert not second


def test_a_stopped_scan_starts_nothing():
    stopping = module()
    stopping.checkForStop.return_value = True
    with capacity.slot(module()):
        result = capacity.run(stopping, lambda cmd: pytest.fail("started"), ["tool"])
    assert isinstance(result, subprocess.CompletedProcess) and result.returncode is None


def test_without_the_option_nothing_is_limited():
    with capacity.slot(module(None)) as a, capacity.slot(module(None)) as b:
        assert a and b
