"""Keep API keys and passwords out of every log line.

Some services take their key in the address (abuse.ch exports, IPQualityScore), in the query string, or in the DNS name
(Spamhaus DQS, Project Honey Pot). The shared HTTP and DNS code logs addresses and names, and so do libraries such as
urllib3, so hiding the key where one module logs is not enough. This works where every log record is made:

* ``remember_secrets`` is told the settings in use, and every key and password in them is hidden wherever it appears.
* The usual places for a key (``?api_key=``, ``Bearer``, ``user:password@``) are hidden even when the key is not known,
  such as one that was typed but not saved.

Installed when the ``spiderfoot`` package is imported. It covers all loggers and handlers of the process: container
output, log files and the scan log in the database.
"""
from __future__ import annotations

import logging
import os
import re
import threading
from typing import Any
from urllib.parse import quote, quote_plus

from spiderfoot.db.secret_options import SECRET_MASK, is_secret_option

HIDDEN = "***"

# A shorter value, or a short plain word used as a password, would blank out ordinary text all over the log
_MIN_LENGTH = 8
_MIN_LENGTH_WORD = 16

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # ?key=, &api_key=, &access_token=, &apiKey=
    (re.compile(r"([?&](?:[\w.-]*(?:key|token|secret|password|passwd|pwd)|pass|auth|signature)=)[^&\s\"'<>]+", re.I), rf"\1{HIDDEN}"),
    (re.compile(r"(\bBearer\s+)[\w.~+/=-]{16,}", re.I), rf"\1{HIDDEN}"),
    # scheme://user:password@host
    (re.compile(r"(://[^:/?#@\s\"']*:)[^/?#@\s\"']+(?=@)"), rf"\1{HIDDEN}"),
    # abuse.ch exports: the key is a folder in the path
    (re.compile(r"(/files/exports/)[^/\s\"']+"), rf"\1{HIDDEN}"),
    # Spamhaus DQS and Project Honey Pot: the key is a label of the DNS name
    (re.compile(r"\b[a-z0-9]{16,}(?=\.[a-z-]+\.dq\.spamhaus\.net\b)", re.I), HIDDEN),
    (re.compile(r"\b[a-z]{12}(?=(?:\.\d{1,3}){4}\.dnsbl\.httpbl\.org\b)", re.I), HIDDEN),
)
# Text without any of these cannot match a pattern
_HINTS = ("=", "bearer", "@", "/exports/", ".dq.spamhaus.", ".httpbl.")

_lock = threading.Lock()
_known: frozenset[str] = frozenset()     # lower case: DNS names lose the case of the key
_known_re: re.Pattern[str] | None = None


def _usable(value: str) -> bool:
    return len(value) >= (_MIN_LENGTH_WORD if value.isalpha() else _MIN_LENGTH)


def _forms(value: Any) -> set[str]:
    """The texts under which a secret can appear in a log line."""
    if not isinstance(value, str) or value.strip() in ("", SECRET_MASK):
        return set()
    parts = {value.strip(), *re.split(r"[\s,;]+", value)}
    # "id:secret": the id alone may be a name or an address that has to stay readable
    parts |= {p.rsplit(":", 1)[1] for p in parts if ":" in p}
    return {form.lower() for p in parts if _usable(p) for form in (p, quote(p, safe=""), quote_plus(p))}


def remember_values(*values: Any) -> None:
    """Hide these secrets from now on. A replaced key stays hidden until the process ends."""
    global _known, _known_re
    new = set().union(*map(_forms, values)) - _known
    if not new:
        return
    with _lock:
        known = _known | new
        # longest first, so that a key that contains another one is hidden whole
        _known_re = re.compile("|".join(re.escape(v) for v in sorted(known, key=len, reverse=True)), re.I)
        _known = known


def remember_secrets(config: Any) -> None:
    """Hide every key and password in a configuration: global options and the options of ``__modules__``."""
    if not isinstance(config, dict):
        return
    modules = config.get("__modules__")
    groups = [config]
    if isinstance(modules, dict):
        groups += [m["opts"] for m in modules.values() if isinstance(m, dict) and isinstance(m.get("opts"), dict)]
    # An address with a password in it is left to the pattern: the whole address is not a secret
    remember_values(*(v for group in groups for k, v in group.items()
                      if isinstance(v, str) and v and "://" not in v and is_secret_option(k)))


def redact(text: str) -> str:
    """The text with every known secret, and everything that is placed like one, replaced by ``***``."""
    low = text.lower()
    if _known_re is not None and any(v in low for v in _known):
        text = _known_re.sub(HIDDEN, text)
    if any(h in low for h in _HINTS):
        for pattern, replacement in _PATTERNS:
            text = pattern.sub(replacement, text)
    return text


def _redact_arg(arg: Any) -> Any:
    """The argument itself when it is harmless, so that %d and formatters that read the arguments keep working."""
    text = str(arg)
    clean = redact(text)
    return arg if clean == text else clean


def redact_record(record: logging.LogRecord) -> logging.LogRecord:
    """Remove secrets from the message, the arguments and the traceback of a record."""
    try:
        message = record.getMessage()
    except Exception:   # wrong number of arguments: logging reports that itself, and prints the parts
        parts = f"{record.msg} {record.args}"
        if redact(parts) != parts:
            record.msg, record.args = redact(parts), None
        return record
    clean = redact(message)
    if clean != message:
        if isinstance(record.args, dict):
            record.args = {k: _redact_arg(v) for k, v in record.args.items()}
        elif record.args:
            record.args = tuple(_redact_arg(a) for a in record.args)
        # Harmless parts can add up to a secret, and then only the finished text can be cleaned
        try:
            done = redact(record.getMessage()) == record.getMessage()
        except Exception:
            done = False
        if not done:
            record.msg, record.args = clean, None
    if record.exc_info and record.exc_info[0] is not None:
        trace = logging.Formatter().formatException(record.exc_info)
        clean = redact(trace)
        if clean != trace:
            record.exc_text = clean     # formatters use this text instead of formatting the exception again
    return record


def install() -> None:
    """Clean every log record this process makes from now on. Safe to call more than once."""
    make_record = logging.getLogRecordFactory()
    if getattr(make_record, "redacts", False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        return redact_record(make_record(*args, **kwargs))

    factory.redacts = True
    logging.setLogRecordFactory(factory)
    # Keys and passwords given in the environment (a path to a secret file is not one)
    remember_values(*(v for k, v in os.environ.items() if is_secret_option(k) and not v.startswith("/") and "://" not in v))
