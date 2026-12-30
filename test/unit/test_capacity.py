"""How many scanning tools run at once (docs/design/tool-capacity.md)."""
from __future__ import annotations

import subprocess
import threading
from unittest.mock import MagicMock

import pytest

from spiderfoot import capacity, refused_paths, target_rate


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
    return m


def cgroup(tmp_path, monkeypatch, limit, used, cached=0, cpu="max 100000"):
    for name, text in (("memory.max", limit), ("memory.current", used), ("memory.stat", f"inactive_file {cached}\n"),
                       ("cpu.max", cpu)):
        (tmp_path / name).write_text(str(text))
    monkeypatch.setattr(capacity, "_CGROUP", str(tmp_path))
    monkeypatch.setattr(capacity, "_PROC_CGROUP", str(tmp_path / "none"))


def test_slots_leave_the_worker_its_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(capacity.os, "sched_getaffinity", lambda pid: set(range(6)), raising=False)
    for gigabytes, slots in ((6, 4), (3, capacity.FEWEST), (16, 6)):
        cgroup(tmp_path, monkeypatch, gigabytes * 1024 ** 3, 0)
        assert capacity.automatic() == slots
    cgroup(tmp_path, monkeypatch, 16 * 1024 ** 3, 0, cpu="100000 100000")
    assert capacity.automatic() == capacity.FEWEST


def test_the_limit_of_its_own_control_group_is_read(tmp_path, monkeypatch):
    cgroup(tmp_path, monkeypatch, "max", 0)
    own = tmp_path / "lxc" / "worker"
    own.mkdir(parents=True)
    (own / "memory.max").write_text(str(6 * 1024 ** 3))
    (tmp_path / "self").write_text("0::/lxc/worker\n")
    monkeypatch.setattr(capacity, "_PROC_CGROUP", str(tmp_path / "self"))
    assert capacity.memory_limit() == 6 * 1024 ** 3


def test_cached_files_count_as_free(tmp_path, monkeypatch):
    cgroup(tmp_path, monkeypatch, 1000, 900, cached=300)
    assert capacity.memory_free() == 400


def test_a_second_tool_waits_for_the_slot():
    started, queued, waiting = [], [], module()
    told = threading.Event()
    waiting.info.side_effect = lambda *_: told.set()
    held = capacity.slot(module())
    held.__enter__()
    def second():
        capacity.run(waiting, lambda cmd: started.append(cmd), ["tool"])
        queued.append(capacity.waited())

    thread = threading.Thread(target=second)
    thread.start()
    assert told.wait(2) and not started
    held.__exit__(None, None, None)
    thread.join(2)
    assert started == [["tool"]] and queued[0] > 0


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


def test_never_more_tools_at_once_than_slots():
    running, most, lock = [], [0], threading.Lock()

    def tool(cmd):
        with lock:
            running.append(cmd)
            most[0] = max(most[0], len(running))
        threading.Event().wait(0.03)
        with lock:
            running.remove(cmd)

    threads = [threading.Thread(target=capacity.run, args=(module(4), tool, [str(n)])) for n in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
    assert most[0] == 4 and not running


def test_waiting_for_a_slot_is_not_taken_from_the_retry_time(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(refused_paths.time, "monotonic", lambda: clock[0])

    def a_round(batch, rate, seconds):      # waits an hour for a slot, then answers one path in 10 s
        clock[0] += 3610
        target_rate._waits.seconds = capacity.waited() + 3600
        return batch[1:], 0, 0.0

    left, _, used = refused_paths.ask_again(["a", "b", "c"], 0, None, a_round, 100)
    assert left == [] and used == pytest.approx(30)
