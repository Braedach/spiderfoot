"""The external tools (nmap, nuclei, testssl.sh ...) a scan has running, so that stopping the scan ends them too.

A scan has a process of its own (a Celery worker process, or a detached one), so every process below it belongs to the
scan. Read from /proc: Linux only, and nothing is found anywhere else.
"""
from __future__ import annotations

import os
import signal
import time

GRACE_SECONDS = 5.0         # between asking a tool to end and ending it by force

Process = tuple[int, str]   # (process ID, start time): an ID alone can be used again by another process


def _table() -> dict[int, tuple[int, str, str]]:
    """Every process: ID -> (parent, start time, state)."""
    table: dict[int, tuple[int, str, str]] = {}
    try:
        pids = [int(name) for name in os.listdir("/proc") if name.isdigit()]
    except OSError:
        return table
    for pid in pids:
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as f:
                fields = f.read().rsplit(")", 1)[1].split()     # the name before ")" can hold anything
            table[pid] = (int(fields[1]), fields[19], fields[0])
        except (OSError, IndexError, ValueError):
            continue
    return table


def running() -> frozenset[Process]:
    """The live processes started below this one, at any depth."""
    table = _table()
    children: dict[int, list[int]] = {}
    for pid, (parent, _, _) in table.items():
        children.setdefault(parent, []).append(pid)
    found: set[Process] = set()
    todo = list(children.get(os.getpid(), []))
    while todo:
        pid = todo.pop()
        todo.extend(children.get(pid, []))
        if table[pid][2] != "Z":
            found.add((pid, table[pid][1]))
    return frozenset(found)


def _send(processes: frozenset[Process], sig: int) -> None:
    for pid, _ in processes:
        try:
            os.kill(pid, sig)
        except OSError:
            continue                # it has just ended


def end_all(besides: frozenset[Process] = frozenset()) -> int:
    """End the processes below this one except ``besides``. Returns how many there were."""
    todo = running() - besides
    if not todo:
        return 0
    _send(todo, signal.SIGTERM)
    deadline = time.monotonic() + GRACE_SECONDS
    while time.monotonic() < deadline:
        if not running() & todo:
            return len(todo)
        time.sleep(0.1)
    _send(running() & todo, signal.SIGKILL)
    return len(todo)
