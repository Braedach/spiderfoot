"""How fast a port scanner may go, and which hosts deserve a second look (docs/design/gentle-scans.md).

A firewall that limits new connections drops what comes above its limit without a word, and a dropped probe looks like a
closed port. Port scanners therefore start slow, and are only as fast as their port list needs to be done in time.
"""
from __future__ import annotations

import math
import re
import socket
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor

GENTLE_RATE = 40        # probes per second: common limits for new connections from one address start at 50
ALL_PORTS = 65535
_TOP = re.compile(r"^(?:-F|top-100)$|^(?:--?top-ports\s+|top-)(\d+)$")


def port_count(ports: str) -> int:
    """How many ports a port option names: ``-F``, ``top-100``, ``--top-ports 1000``, ``full``, ``-p-``, ``22,80,1-1000``."""
    text = str(ports or "").strip()
    top = _TOP.match(text)
    if top:
        return int(top.group(1) or 100)
    text = re.sub(r"^-p\s*", "", text)
    if text in ("full", "-", ""):
        return ALL_PORTS
    count = 0
    for part in text.split(","):
        first, dash, last = re.sub(r"^\s*[TUSP]:", "", part).strip().partition("-")
        if not dash:
            count += 1
            continue
        try:
            count += max(1, int(last or ALL_PORTS) - int(first or 1) + 1)
        except ValueError:
            count += 1
    return count


def rate_for(rate: int, ports: str, tries: int, seconds: float) -> int:
    """``rate``, or as much more as it takes to send every probe in half of the ``seconds`` a run may last."""
    needed = math.ceil(port_count(ports) * max(1, int(tries)) / max(1.0, seconds / 2))
    return max(int(rate), needed)


OPEN, CLOSED, SILENT = "open", "closed", "silent"


def port_state(host: str, port: int, seconds: float = 5) -> str:
    """``open``, ``closed`` (the host says that nothing listens there) or ``silent`` (nothing came back, or no such host)."""
    try:
        with socket.create_connection((host, port), timeout=seconds):
            return OPEN
    except ConnectionRefusedError:
        return CLOSED
    except (OSError, UnicodeError):
        return SILENT


def port_states(places: Iterable[tuple[str, int]], seconds: float = 5, at_once: int = 8) -> dict[tuple[str, int], str]:
    """``port_state`` of every (host, port), a few at a time."""
    places = list(dict.fromkeys(places))
    if not places:
        return {}
    with ThreadPoolExecutor(max_workers=at_once) as pool:
        return dict(zip(places, pool.map(lambda place: port_state(*place, seconds), places)))


def answering(places: dict[str, tuple[str, Iterable[int]]], seconds: float = 5, at_once: int = 8) -> list[str]:
    """Which places accept a connection now. ``places`` gives a host and the ports to try for each key; the keys of those
    that answer come back, in the same order. Only a few are asked at a time, so that this stays gentle too."""
    def is_there(place: tuple[str, Iterable[int]]) -> bool:
        host, ports = place
        return any(port_state(host, port, seconds) == OPEN for port in ports)

    if not places:
        return []
    with ThreadPoolExecutor(max_workers=at_once) as pool:
        return [key for key, there in zip(places, pool.map(is_there, places.values())) if there]
