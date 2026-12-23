"""Read a service's JSON reply and check that it has the shape the module is written for.

``json.loads`` accepts ``null``, a bare list or a plain string. A module that then calls ``.get`` on it raises, and
five of those switch the module off for the rest of the scan. These two raise a ``json.JSONDecodeError`` instead,
which every caller already handles as "this reply can't be read".
"""

from __future__ import annotations

import json
from typing import Any


def json_object(text: str | bytes | None) -> dict[str, Any]:
    """The JSON object in a reply. ``null`` and an empty list, which some services send for "nothing found", give {}."""
    value = json.loads(text or "null")
    if value is None or value == []:
        return {}
    if not isinstance(value, dict):
        raise json.JSONDecodeError(f"expected an object, got {type(value).__name__}", str(text)[:200], 0)
    return value


def json_records(text: str | bytes | None) -> list[dict[str, Any]]:
    """The records in a reply that is a list of objects. ``null`` gives []; items that are not objects are left out."""
    value = json.loads(text or "null")
    if value is None or value == {}:
        return []
    if not isinstance(value, list):
        raise json.JSONDecodeError(f"expected a list, got {type(value).__name__}", str(text)[:200], 0)
    return [item for item in value if isinstance(item, dict)]
