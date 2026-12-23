"""Find what can be investigated in a document's text: host names, addresses, emails, links, hashes and so on.

Works offline. Threat reports write addresses so that nobody clicks them (``hxxps://bad[.]example``); those are read too.
Every pattern matches a run of characters first and is judged in Python afterwards, so a hostile text cannot make a
pattern take exponential time.
"""
from __future__ import annotations

import functools
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

MAX_PER_TYPE = 500

# Kind -> label, in the order the page shows them
TYPES = {
    "email": "Email addresses", "domain": "Host names", "ip": "Public IP addresses", "internal_ip": "Private IP addresses",
    "url": "Web addresses", "phone": "Phone numbers", "cve": "CVE numbers", "hash": "File hashes",
    "bitcoin": "Bitcoin addresses", "ethereum": "Ethereum addresses", "coordinates": "Coordinates",
}

# Endings that are real top-level domains but, for a bare two-part name in a document, nearly always a file: setup.py
_FILE_ENDINGS = frozenset({"py", "sh", "md", "rs", "ps", "so", "zip", "mov"})
# Named by the file formats themselves, not by the author
_FORMAT_HOSTS = frozenset({"schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "purl.org", "ns.adobe.com"})

_URL = re.compile(r"(?i)\bhttps?://[^\s<>\"'\\^`{}|]{3,2000}")
_EMAIL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{4,253}")
_NAME = re.compile(r"(?<![\w.@%+/-])[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10}(?![\w@-])")
_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{1,4}:[0-9A-Fa-f:]{3,35}(?![\w:])")
_HEX = re.compile(r"(?<![\w-])[A-Fa-f0-9]{32,128}(?![\w-])")
_CVE = re.compile(r"(?i)\bCVE-\d{4}-\d{4,7}\b")
_PHONE = re.compile(r"(?<![\w+])\+\d[\d\s().-]{6,20}\d(?!\w)")
_BTC = re.compile(r"\b(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|bc1[02-9ac-hj-np-z]{11,71})\b")
_ETH = re.compile(r"\b0x[A-Fa-f0-9]{40}\b")
_HASH_LENGTHS = {32, 40, 64, 128}  # MD5, SHA-1, SHA-256, SHA-512


def refang(text: str) -> str:
    """Undo the usual ways of making an address unclickable: hxxp://, bad[.]example, user[at]bad(dot)example."""
    text = re.sub(r"(?i)\bh(?:xx|\*\*|tt)p(s?)(?:://|\[:\]//|\[://\])", r"http\1://", text)
    text = re.sub(r"(?i)[ ]?(?:\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\})[ ]?", ".", text)
    return re.sub(r"(?i)[ ]?(?:\[(?:@|at)\]|\((?:@|at)\))[ ]?", "@", text)


@functools.lru_cache(maxsize=1)
def _suffixes():
    from publicsuffixlist import PublicSuffixList
    return PublicSuffixList(only_icann=True, accept_unknown=False)      # the copy that comes with the package


def host_name(value: str) -> str | None:
    """``value`` as a lower-case host name under a real top-level domain, or None."""
    name = value.strip(".-").lower()
    if len(name) > 253 or ".." in name or any(p.startswith("-") or p.endswith("-") for p in name.split(".")):
        return None
    if name.rsplit(".", 1)[-1].isdigit() or not _suffixes().privatesuffix(name):
        return None
    return None if name in _FORMAT_HOSTS else name


def _address(value: str) -> tuple[str, str] | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return None
    if ip.version == 4 and (value.startswith(("0.", "255.")) or ip.is_reserved):
        return None
    from spiderfoot.sflib.dns_override import is_private_address
    return ("internal_ip" if is_private_address(str(ip)) else "ip"), str(ip)


def _bitcoin(value: str) -> bool:
    if value.startswith("bc1"):
        return len(value) in (42, 62) and any(c.isdigit() for c in value[4:])
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for c in value:
        number = number * 58 + alphabet.index(c)
    try:
        raw = number.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _phone(value: str) -> str | None:
    import phonenumbers
    try:
        number = phonenumbers.parse(value, None)
    except phonenumbers.NumberParseException:
        return None
    if not phonenumbers.is_valid_number(number):
        return None
    return phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)


def find(text: str, metadata: dict[str, str] | None = None) -> dict[str, list[str]]:
    """``{kind: [values]}``, in the order they first appear, at most MAX_PER_TYPE + 1 of each (one more shows there were more)."""
    metadata = metadata or {}
    found: dict[str, dict[str, None]] = {kind: {} for kind in TYPES}

    def add(kind: str, value: str | None) -> None:
        if value and len(found[kind]) <= MAX_PER_TYPE:
            found[kind][value] = None

    source = refang(text + "\n" + "\n".join(v for k, v in metadata.items() if k != "Coordinates"))

    for match in _URL.finditer(source):
        url = match.group().rstrip(".,;:!?*")
        while url and url[-1] in ")]" and url.count(url[-1]) > url.count({")": "(", "]": "["}[url[-1]]):
            url = url[:-1].rstrip(".,;:!?*")
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            continue
        ip = _address(host)
        name = None if ip else host_name(host)
        if ip:
            add(*ip)
        add("domain", name)
        if ip or name:
            add("url", url)
    for match in _EMAIL.finditer(source):
        user, _, host = match.group().partition("@")
        user, name = user.strip(".'").lower(), host_name(host)
        if user and name:
            add("email", f"{user}@{name}")
            add("domain", name)
    for match in _NAME.finditer(source):
        name = host_name(match.group())
        if name and not (name.count(".") == 1 and name.rsplit(".", 1)[-1] in _FILE_ENDINGS):
            add("domain", name)
    for pattern in (_IPV4, _IPV6):
        for match in pattern.finditer(source):
            ip = _address(match.group())
            if ip:
                add(*ip)
    for match in _HEX.finditer(source):
        value = match.group().lower()
        if len(value) in _HASH_LENGTHS and len(set(value)) > 4 and not value.isdigit():
            add("hash", value)
    for match in _CVE.finditer(source):
        add("cve", match.group().upper())
    for match in _PHONE.finditer(source):
        add("phone", _phone(match.group()))
    for match in _BTC.finditer(source):
        add("bitcoin", match.group() if _bitcoin(match.group()) else None)
    for match in _ETH.finditer(source):
        add("ethereum", match.group() if len(set(match.group()[2:].lower())) > 4 else None)
    add("coordinates", metadata.get("Coordinates"))
    return {kind: list(values) for kind, values in found.items() if values}


def limit(found: dict[str, list[str]]) -> tuple[dict[str, list[str]], list[str]]:
    """At most MAX_PER_TYPE values of each kind, and a sentence for every kind that was cut."""
    notes = [f"More than {MAX_PER_TYPE} {TYPES[k][0].lower() + TYPES[k][1:] if k not in ('cve', 'bitcoin', 'ethereum') else TYPES[k]}"
             f" were found: the first {MAX_PER_TYPE} are listed." for k, v in found.items() if len(v) > MAX_PER_TYPE]
    return {k: v[:MAX_PER_TYPE] for k, v in found.items()}, notes
