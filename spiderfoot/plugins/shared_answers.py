"""Answers of a service with a small daily allowance, kept so that the next scan does not spend it on the same question.

In Redis when there is one, because the scans run in several containers; else in SpiderFoot's cache folder.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any

from . import shared_rate

log = logging.getLogger("spiderfoot.shared_answers")
_PREFIX = "sf:answer:"


def keep(module: Any, question: str, text: str, hours: float) -> None:
    """Remember an answer. Never raises: without it the question is asked again."""
    if hours <= 0:
        return
    entry = json.dumps({"at": time.time(), "text": text})
    try:
        client = shared_rate._client()
        if client is not None:
            client.set(_PREFIX + hashlib.sha256(question.encode()).hexdigest(), entry, ex=int(hours * 3600))
            return
    except Exception as e:
        log.debug("An answer could not be kept in Redis: %s", e)
    try:
        module.sf.cachePut(_PREFIX + question, entry)
    except Exception as e:
        log.debug("An answer could not be kept: %s", e)


def recall(module: Any, question: str, hours: float) -> tuple[str, float] | None:
    """The kept answer and when it was given (a Unix time), or None when there is none of the last ``hours``."""
    if hours <= 0:
        return None
    entry = None
    try:
        client = shared_rate._client()
        if client is not None:
            entry = client.get(_PREFIX + hashlib.sha256(question.encode()).hexdigest())
    except Exception as e:
        log.debug("Kept answers can not be read from Redis: %s", e)
    try:
        found = json.loads(entry or module.sf.cacheGet(_PREFIX + question, 24 * 7) or "")
        at, text = float(found["at"]), str(found["text"])
    except Exception:
        return None
    return (text, at) if 0 <= time.time() - at < hours * 3600 else None
