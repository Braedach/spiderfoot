"""How many scanning tools run at once, worked out from the machine (docs/design/tool-capacity.md).

Every module runs on its own thread, so a large scan could start all of its tools together, two scans twice as many. A
tool now takes a slot first. There are as many slots as the scan worker has CPU cores, or gigabytes of memory beyond
what the worker itself needs, the fewer of the two, and when memory runs low the next tool waits for one that runs to
end. Waiting is never counted against a tool's time limit or a module's time budget (``waited``).
"""
from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from spiderfoot import target_rate, tuning

SLOTS_KEY = "sf:tools"
FEWEST = 2
WORKER_GIGABYTES = 2                # kept for the worker itself: its scan processes and their modules
LOW_MEMORY = 1024 * 1024 * 1024     # with less than this free, the next tool waits for a running one
_CGROUP = "/sys/fs/cgroup"
_PROC_CGROUP = "/proc/self/cgroup"
_waits = threading.local()


def waited() -> float:
    """Seconds this thread has spent waiting for a slot, ever. Time budgets take the difference off what they used."""
    return getattr(_waits, "seconds", 0.0)


def _directory() -> str:
    """This process's own control group, else the root (which is the container's in a private cgroup namespace)."""
    try:
        with open(_PROC_CGROUP, encoding="ascii") as handle:
            own = next((line[3:].strip() for line in handle if line.startswith("0::")), "")
    except OSError:
        own = ""
    path = os.path.join(_CGROUP, own.strip("/"))
    return path if own.strip("/") and os.path.exists(os.path.join(path, "memory.max")) else _CGROUP


def _read(name: str) -> str:
    try:
        with open(os.path.join(_directory(), name), encoding="ascii") as handle:
            return handle.read()
    except OSError:
        return ""


def cores() -> int:
    """CPU cores this container may use."""
    try:
        count = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        count = os.cpu_count() or 1
    quota = _read("cpu.max").split()
    if len(quota) == 2 and quota[0].isdigit():
        count = min(count, max(1, int(quota[0]) // int(quota[1])))
    return count


def memory_limit() -> int:
    """Bytes of memory this container may use, else what the machine has; 0 when neither can be read."""
    limit = _read("memory.max").strip()
    if limit.isdigit():
        return int(limit)
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return 0


def memory_free() -> int | None:
    """Bytes left under the container's limit, not counting cached files it can give up; None when unknown."""
    limit, used = _read("memory.max").strip(), _read("memory.current").strip()
    if not (limit.isdigit() and used.isdigit()):
        return None
    cached = next((int(line.split()[1]) for line in _read("memory.stat").splitlines()
                   if line.startswith("inactive_file ")), 0)
    return int(limit) - int(used) + cached


def automatic() -> int:
    limit = memory_limit()
    if not limit:
        return max(FEWEST, cores())
    return max(FEWEST, min(cores(), limit // (1024 ** 3) - WORKER_GIGABYTES))


@contextmanager
def slot(module: Any) -> Iterator[bool]:
    """Hold one of the tool slots while the block runs. False when the scan stopped before one was free.

    Without the ``_toolsatonce`` option (a module run on its own) nothing is limited.
    """
    setting = module.opts.get("_toolsatonce")
    if setting is None:
        yield True
        return
    slots = int(float(setting or 0)) or automatic()

    def enough_memory() -> bool:
        free = memory_free()
        # one tool may always run: waiting for memory that no other tool holds would never end
        return free is None or free >= LOW_MEMORY or not target_rate.held(SLOTS_KEY)

    free = memory_free()
    tuning.publish_worker({"cores": cores(), "memory_limit": memory_limit(), "memory_free": free, "tools_at_once": slots,
                           "automatic": not int(float(setting or 0))})
    started = time.monotonic()
    with target_rate.lease([SLOTS_KEY], slots, 1, 1, module.checkForStop,
                           lambda: module.info("Waiting for a free tool slot."), enough_memory) as got:
        _waits.seconds = waited() + time.monotonic() - started
        yield bool(got)


def run(module: Any, start: Callable, cmd: Any, *args: Any, **kwargs: Any) -> Any:
    """``start(cmd, ...)`` (subprocess.run) once a slot is free; its time limit starts then."""
    with slot(module) as free:
        if not free:
            return subprocess.CompletedProcess(cmd, None, "", "")
        return start(cmd, *args, **kwargs)
