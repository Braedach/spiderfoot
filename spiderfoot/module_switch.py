"""Modules that are switched off, and so left out of every scan.

A module can ship switched off (``meta['disabledByDefault']``): one whose service only some people may use, with
``meta['requirements']`` saying who. An administrator switches any module on or off on the Modules page, and that
choice is kept in the database as ``<module>:_switch`` = ``on`` or ``off``. Settings that start with ``_`` are never
read as module options, so this row stays out of a module's options.
"""
from __future__ import annotations

import logging

OPTION = "_switch"
ON, OFF = "on", "off"

log = logging.getLogger("spiderfoot.module_switch")


def switches(stored: object) -> dict[str, str]:
    """The choices made on the Modules page, from the stored settings."""
    if not isinstance(stored, dict):
        return {}
    suffix = f":{OPTION}"
    return {k[:-len(suffix)]: str(v) for k, v in stored.items() if k.endswith(suffix) and str(v) in (ON, OFF)}


def off_by_default(info: object) -> bool:
    return bool(isinstance(info, dict) and (info.get("meta") or {}).get("disabledByDefault"))


def is_on(name: str, info: object, chosen: dict[str, str]) -> bool:
    if name.startswith("sfp__"):        # storage saves the results
        return True
    if name in chosen:
        return chosen[name] == ON
    return not off_by_default(info)


def read(dbh) -> dict[str, str]:
    """The saved choices; without them (the database did not answer) every module keeps its default."""
    try:
        return switches(dbh.configGet())
    except Exception as e:
        log.warning("Could not read which modules are switched on or off: %s", e)
        return {}


def save(dbh, names: list[str], on: bool) -> None:
    dbh.configSet({f"{name}:{OPTION}": ON if on else OFF for name in names})


def split(names: list[str], modules: dict, chosen: dict[str, str]) -> tuple[list[str], list[str]]:
    """``(to run, left out because switched off)``, each in the order given."""
    on = [n for n in names if is_on(n, (modules or {}).get(n), chosen)]
    return on, [n for n in names if n not in set(on)]
