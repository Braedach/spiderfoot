"""Shared wording for what phone lookup services say about a number.

Each service names line types its own way ("wireless", "fixed-line", "nonFixedVoip"). They are reported in the words
the offline Phone Number Extractor uses, so the same line type from several services is one result, not several.
"""

from __future__ import annotations

import re

# Values services return when they have nothing to say
_BLANK = {"", "n/a", "na", "none", "null", "unknown", "not available", "-"}

# Keys are lower case with spaces, hyphens and underscores removed
_LINE_TYPES = {
    "mobile": "Mobile",
    "wireless": "Mobile",
    "cellular": "Mobile",
    "cell": "Mobile",
    "landline": "Fixed line",
    "fixedline": "Fixed line",
    "fixed": "Fixed line",
    "fixedlineormobile": "Fixed line or mobile",
    "voip": "VoIP",
    "fixedvoip": "VoIP (fixed)",
    "nonfixedvoip": "VoIP (non-fixed)",
    "tollfree": "Toll free",
    "premium": "Premium rate",
    "premiumrate": "Premium rate",
    "sharedcost": "Shared cost",
    "personal": "Personal number",
    "personalnumber": "Personal number",
    "pager": "Pager",
    "paging": "Pager",
    "uan": "Universal access number",
    "voicemail": "Voicemail",
    "satellite": "Satellite",
    "specialservices": "Special services",
    "prepaid": "Prepaid",
}


def is_blank(value) -> bool:
    """True for a missing value or a placeholder such as "N/A" or "Unknown"."""
    if value is None:
        return True
    return str(value).strip().lower() in _BLANK


def clean(value) -> str | None:
    """The value as tidy text, or None when it is blank or a placeholder."""
    if is_blank(value):
        return None
    return " ".join(str(value).split())


def line_type(raw) -> str | None:
    """A service's line type in the Phone Number Extractor's words, or None when the service did not know."""
    text = clean(raw)
    if text is None:
        return None
    key = re.sub(r"[\s_-]", "", text).lower()
    if key in _LINE_TYPES:
        return _LINE_TYPES[key]
    return text[:1].upper() + text[1:]


def e164(raw: str) -> str:
    """A number with its formatting removed: '+' and digits when it was given with '+', otherwise digits only."""
    text = str(raw or "").strip()
    digits = re.sub(r"\D", "", text)
    return f"+{digits}" if text.startswith("+") else digits
