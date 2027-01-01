"""A downloaded list of names (or addresses, or other one-line entries), kept between scans and matched here rather than asked about one name at a time.

A module asks for the list when it first has a name to check. A copy younger than the module's own number of hours is
used as it is; otherwise it is downloaded again. If that fails, the last good copy is used for up to seven days (a module may
set its own time) and the scan says how old it is. With no copy at all the answer is None: nothing was checked, which is not the same as clean.
"""

from __future__ import annotations

import re
import time
from email.utils import parsedate_to_datetime
from ipaddress import ip_address

KEPT_HOURS = 7 * 24         # how long a copy stands in for a download that fails
STALE_DAYS = 30             # a source that has not changed for this long is named

_NAME = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$")


def parse_names(content: str) -> set[str]:
    """The names in a list of plain names, hosts-file lines or bare ``||name^`` filter rules."""
    names = set()
    for line in (content or "").splitlines():
        line = line.strip().lower()
        fields = line.split()
        if len(fields) > 1 and fields[0] in ("0.0.0.0", "127.0.0.1"):
            line = fields[1]
        elif line.startswith("||") and line.endswith("^"):
            line = line[2:-1]
        if _NAME.match(line):
            names.add(line)
    return names


def listed(name: str, names: set[str]) -> str:
    """The entry that covers ``name``: the name itself or a domain it sits under. Empty if none does."""
    labels = str(name).strip().lower().rstrip(".").split(".")
    for start in range(len(labels) - 1):
        entry = ".".join(labels[start:])
        if entry in names:
            return entry
    return ""


def parse_ips(content: str) -> set[str]:
    """The addresses in a list of one a line."""
    found = set()
    for line in (content or "").splitlines():
        try:
            found.add(str(ip_address(line.strip())))
        except ValueError:
            continue
    return found


def _age(seconds: float) -> str:
    hours = int(seconds // 3600)
    return f"{hours // 24} days" if hours >= 48 else f"{hours} hours"


def _days_unchanged(headers: dict | None) -> int:
    """Days since the server says the list changed, or 0 if it does not say."""
    said = {str(k).lower(): v for k, v in (headers or {}).items()}.get("last-modified")
    try:
        return int((time.time() - parsedate_to_datetime(said).timestamp()) // 86400)
    except (TypeError, ValueError):
        return 0


def load(module, label: str, what: str, urls: list[str], hours, minimum: int, parse=parse_names,
         combine: bool = False, halving: bool = True, line_filter=None, hold=KEPT_HOURS) -> set[str] | None:
    """The names of a list, from the kept copy or downloaded.

    Args:
        module: the module asking; its fetch_url, cache files and gap notes are used
        label: name of the kept copy
        what: the list's name, as said to the user
        urls: where to download it, in the order to try
        hours: how old the kept copy may be before it is downloaded again
        minimum: fewer names than this is an error page or a broken file, not the list
        parse: turns the download into the set of entries, each on one line
        combine: the addresses are parts of one list, all needed, not other places to get the same one
        halving: take a list that lost half its entries since the last copy for a broken one. Off for a list of
            recent entries only, which shrinks in a quiet week
        line_filter: for a large file, what to keep of each line. The file is then read as a stream
        hold: hours after its download that the copy may stand in for a download that fails. 0 for never

    Returns:
        set of names, or None if the list could not be read and there is no copy to use
    """
    try:
        hours = max(0.0, float(hours))
    except (TypeError, ValueError):
        hours = 24.0
    try:
        hold = max(0.0, float(hold))
    except (TypeError, ValueError):
        hold = KEPT_HOURS

    fetched, kept = 0.0, set()
    saved = module.sf.cacheGet(label, int(max(KEPT_HOURS, hours, hold)))
    if saved:
        stamp, _, rest = saved.partition("\n")
        try:
            fetched, kept = float(stamp), set(rest.split("\n"))
        except ValueError:
            pass
    if kept and time.time() - fetched < hours * 3600:
        return kept

    code = None
    wanted = max(minimum, len(kept) // 2 if halving else 0)
    for group in [urls] if combine else [[url] for url in urls]:
        parts, changed = [], {}
        for url in group:
            extra = {"lineFilter": line_filter} if line_filter else {}
            res = module.fetch_url(url, timeout=max(60 if line_filter else 30, module.opts['_fetchtimeout']),
                                   useragent=module.opts['_useragent'], **extra) or {}
            code = res.get("code")
            if code != "200":
                break
            parts.append(res.get("content") or "")
            changed = res.get("headers")
        names = parse("\n".join(parts)) if len(parts) == len(group) else set()
        if len(names) < wanted or not names:
            continue
        module.sf.cachePut(label, "\n".join([str(int(time.time()))] + sorted(names)))
        days = _days_unchanged(changed)
        module.noteGap(label, f"{what} has not changed for {days} days, so newer entries may be missing."
                       if days > STALE_DAYS else "")
        return names

    why = f"HTTP {code or 'no answer'}"
    if kept and time.time() - fetched < hold * 3600:
        gap = (f"{what} could not be downloaded ({why}), so the copy from {_age(time.time() - fetched)} ago "
               "was used.")
        module.info(gap)
        module.noteGap(label, gap)
        return kept
    gap = f"{what} could not be downloaded ({why}), so nothing was compared with it."
    module.error(gap)
    module.noteGap(label, gap)
    return None
