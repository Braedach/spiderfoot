"""Whether a leak-site listing is about a domain or an organisation, not just a name that contains it."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

# Legal-form words left out when two organisation names are compared ("Acme Pty Ltd" is "Acme").
LEGAL_FORMS = {
    "inc", "incorporated", "ltd", "limited", "llc", "llp", "lp", "plc", "pty", "corp", "corporation", "co",
    "company", "gmbh", "ag", "sa", "sas", "sarl", "srl", "spa", "bv", "nv", "oy", "ab", "as", "kk", "the", "group",
}


def host_of(value: str) -> str:
    """The host name in a website field ("https://www.acme.com/x" is acme.com), lower case."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    try:
        host = urlsplit(value if "://" in value else "//" + value).hostname or ""
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


def name_key(value: str) -> str:
    """An organisation name reduced for comparison: lower case, no punctuation, no legal-form words."""
    words = re.findall(r"[0-9a-z]+", (value or "").lower().replace("&", " and "))
    while words and (words[-1] in LEGAL_FORMS or words[-1] == "and"):  # "& Co" leaves an "and"
        words.pop()
    while words and words[0] == "the":
        words.pop(0)
    return " ".join(words)


def is_domain(term: str) -> bool:
    return " " not in term.strip() and "." in term.strip(". ")
