"""A downloaded list, kept between scans and matched here rather than asked about one name at a time.

The list is names unless the module gives its own reader of the download (``parse``), which answers one string per entry.

A module asks for the list when it first has a name to check. A copy younger than the module's own number of hours is
used as it is; otherwise it is downloaded again. If that fails, the last good copy is used for up to seven days and the
scan says how old it is. With no copy at all the answer is None: nothing was checked, which is not the same as clean.
"""

from __future__ import annotations

import re
import time
from email.utils import parsedate_to_datetime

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


def load(module, label: str, what: str, urls: list[str], hours, minimum: int, parse=parse_names) -> set[str] | None:
    """The entries of a list, from the kept copy or downloaded.

    Args:
        module: the module asking; its fetch_url, cache files and gap notes are used
        label: name of the kept copy
        what: the list's name, as said to the user
        urls: where to download it, in the order to try
        hours: how old the kept copy may be before it is downloaded again
        minimum: fewer entries than this is an error page or a broken file, not the list
        parse: reads the download into a set of one-line strings; an empty set means it could not be read

    Returns:
        set of names, or None if the list could not be read and there is no copy to use
    """
    try:
        hours = max(0.0, float(hours))
    except (TypeError, ValueError):
        hours = 24.0

    fetched, kept = 0.0, set()
    saved = module.sf.cacheGet(label, int(max(KEPT_HOURS, hours)))
    if saved:
        stamp, _, rest = saved.partition("\n")
        try:
            fetched, kept = float(stamp), set(rest.split("\n"))
        except ValueError:
            pass
    if kept and time.time() - fetched < hours * 3600:
        return kept

    code = None
    for url in urls:
        res = module.fetch_url(url, timeout=max(30, module.opts['_fetchtimeout']),
                               useragent=module.opts['_useragent']) or {}
        code = res.get("code")
        names = parse(res.get("content")) if code == "200" else set()
        # A list that has lost half its names since the last copy is taken for a broken one
        if len(names) < max(minimum, len(kept) // 2):
            continue
        module.sf.cachePut(label, "\n".join([str(int(time.time()))] + sorted(names)))
        days = _days_unchanged(res.get("headers"))
        if days > STALE_DAYS:
            module.noteGap(label, f"{what} has not changed for {days} days, so newer entries may be missing.")
        return names

    why = f"HTTP {code or 'no answer'}"
    if kept:
        gap = (f"{what} could not be downloaded ({why}), so the copy from {_age(time.time() - fetched)} ago "
               "was used.")
        module.info(gap)
        module.noteGap(label, gap)
        return kept
    gap = f"{what} could not be downloaded ({why}), so nothing was compared with it."
    module.error(gap)
    module.noteGap(label, gap)
    return None
