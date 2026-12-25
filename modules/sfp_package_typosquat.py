from __future__ import annotations

"""SpiderFoot plug-in module: package_typosquat."""

# -------------------------------------------------------------------------------
# Name:         sfp_package_typosquat
# Purpose:      Find npm and PyPI packages that use the target's brand or a close misspelling of it, and check them
#               against the known-malicious packages that OSV records (OpenSSF's malicious-packages list).
#
# Licence:      MIT
# -------------------------------------------------------------------------------
#
# A package named after a company, or one letter away from one of its packages, is how dependency-confusion and
# typosquatting attacks start: a developer (or a build that looks in the public registry before the private one)
# installs the attacker's package instead of the real one. The module works only from public registry data:
#
# - the brand is the keyword of each of the target's own domains (example.com.au gives "example"), plus any names set
#   in the "brands" option;
# - npm's public search is asked for the brand, and npm and PyPI are each asked whether a fixed list of lookalike
#   names exists (the brand itself, the brand with common suffixes and prefixes such as -sdk and py-, and one-letter
#   misspellings: a letter left out, doubled, swapped with its neighbour or replaced by the key beside it);
# - every lookalike name, found or not, is checked in one OSV batch query. OSV imports OpenSSF's malicious-packages
#   list as MAL- records, so a MAL- record means the name has been used to ship malware, even when the registry has
#   since taken the package down. npm also replaces a removed malicious package with a "0.0.1-security" holding
#   package, which is reported in the same way.
#
# Nothing is installed or downloaded beyond the registries' JSON metadata, and the target is never contacted.

import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins import refusal
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"
OSV = "https://api.osv.dev/v1"

# suffixes and prefixes that real packages put on a company's name, and that attackers copy
AFFIXES_AFTER = ("js", "sdk", "api", "client", "cli", "core", "utils", "lib", "auth", "config", "internal", "dev",
                 "python", "py", "node")
AFFIXES_BEFORE = ("py", "python", "node", "js")

# the keys beside each key on a QWERTY keyboard (replacing a letter with a neighbour is the commonest typo)
_KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl",
    "p": "ol", "a": "qsz", "s": "awdz", "d": "sefx", "f": "drgc", "g": "fthv", "h": "gyjb", "j": "hukn",
    "k": "jilm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm",
    "m": "njk",
}
# characters that look alike in a package name
_LOOKALIKE = {"o": "0", "0": "o", "l": "1", "1": "l", "i": "1", "s": "5", "e": "3"}

# which lookalikes are reported first when there are more than "max_results": misspellings and the bare brand are the
# typosquatting and dependency-confusion names; any package that merely has the brand in its name comes last
_PRIORITY = {"misspelling of the brand": 0, "the brand itself": 1, "published under the brand's npm scope": 2,
             "brand with a suffix": 3, "brand with a prefix": 3, "the brand under another npm scope": 4,
             "brand with a suffix or prefix": 4}

_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SEPARATORS = re.compile(r"[-_.]+")


def normalise(name: str) -> str:
    """A package name as PyPI compares names (PEP 503): lower case, runs of '-', '_' and '.' made one '-'."""
    return _SEPARATORS.sub("-", (name or "").lower()).strip("-")


def misspellings(brand: str) -> list[str]:
    """One-edit misspellings of ``brand``: a letter left out, doubled, swapped, replaced by a neighbouring key or by a
    character that looks like it, and a hyphen put between two letters. In a fixed order, without ``brand``."""
    out: list[str] = []

    def add(name: str) -> None:
        if name and name != brand and name not in out and _NAME.match(name):
            out.append(name)

    for i in range(len(brand)):
        add(brand[:i] + brand[i + 1:])                       # omission
    for i in range(len(brand) - 1):
        add(brand[:i] + brand[i + 1] + brand[i] + brand[i + 2:])  # transposition
    for i, ch in enumerate(brand):
        if ch in _LOOKALIKE:
            add(brand[:i] + _LOOKALIKE[ch] + brand[i + 1:])  # look-alike character
    for i in range(len(brand)):
        add(brand[:i + 1] + brand[i] + brand[i + 1:])        # repetition
    for i, ch in enumerate(brand):
        for near in _KEYBOARD.get(ch, ""):
            add(brand[:i] + near + brand[i + 1:])            # neighbouring key
    for i in range(1, len(brand)):
        add(brand[:i] + "-" + brand[i:])                     # hyphen inserted
    return out


def candidates(brand: str, limit: int, typos: bool = True) -> list[tuple[str, str]]:
    """The lookalike names to check for ``brand``, each with why it is one, at most ``limit`` of them."""
    out: list[tuple[str, str]] = [(brand, "the brand itself")]
    for a in AFFIXES_AFTER:
        out.append((f"{brand}-{a}", "brand with a suffix"))
    for a in AFFIXES_BEFORE:
        out.append((f"{a}-{brand}", "brand with a prefix"))
    if typos:
        out += [(m, "misspelling of the brand") for m in misspellings(brand)]
    seen, unique = set(), []
    for name, why in out:
        if normalise(name) not in seen:
            seen.add(normalise(name))
            unique.append((name, why))
    return unique[:max(1, limit)]


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (optimal string alignment) between ``a`` and ``b``."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def lookalike_reason(name: str, brand: str) -> str | None:
    """Why the npm search result ``name`` copies ``brand``, or None when it does not."""
    bare = name.lower().split("/", 1)[1] if name.startswith("@") and "/" in name else name.lower()
    scope = name.lower()[1:].split("/", 1)[0] if name.startswith("@") else ""
    if scope == brand:
        return "published under the brand's npm scope"
    tokens = [t for t in _SEPARATORS.split(bare) if t]
    if bare == brand:
        return "the brand under another npm scope" if scope else "the brand itself"
    if brand in tokens:
        return "brand with a suffix or prefix"
    if len(brand) >= 5 and edit_distance(bare.replace("-", ""), brand) == 1:
        return "misspelling of the brand"
    return None


class sfp_package_typosquat(SpiderFootAsyncPlugin):
    """Find npm and PyPI packages that copy the target's brand, and known-malicious ones among them."""
    module_type = ModuleType(
        category=Category.PUBLIC_REGISTRIES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('npm, PyPI and OSV', 'https://osv.dev/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Package Typosquats",
        'summary': "Find npm and PyPI packages named after the target's brand or a close misspelling of it (the setup "
                   "for dependency-confusion and typosquatting attacks), and report any that OSV and OpenSSF's "
                   "malicious-packages list record as malware.",
        'dataSource': {
            'website': "https://osv.dev/",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': [
                "https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md",
                "https://docs.pypi.org/api/json/",
                "https://google.github.io/osv.dev/post-v1-querybatch/",
                "https://github.com/ossf/malicious-packages",
            ],
            'description': "The public npm registry and its search, PyPI's JSON API, and OSV's batch query, which "
                           "includes OpenSSF's malicious-packages records (MAL- identifiers). No key.",
        },
    }

    opts = {
        'brands': "",
        'own_accounts': "",
        'check_npm': True,
        'check_pypi': True,
        'misspellings': True,
        'max_names': 80,
        'max_results': 50,
        'min_brand_length': 4,
    }
    optdescs = {
        'brands': "Comma-separated brand or product names to check as well as the keyword of the target's domains.",
        'own_accounts': "Comma-separated npm and PyPI account names that belong to the target. Their packages are not "
                        "reported as lookalikes.",
        'check_npm': "Look for lookalike packages on npm.",
        'check_pypi': "Look for lookalike packages on PyPI.",
        'misspellings': "Check one-letter misspellings of the brand, not only the brand with common suffixes and "
                        "prefixes.",
        'max_names': "Most lookalike names to check in each registry for each brand.",
        'max_results': "Most lookalike packages reported for each brand. Known-malicious packages, misspellings and the "
                       "bare brand come first; packages that only have the brand in their name come last.",
        'min_brand_length': "Shortest brand to check. Misspellings of brands shorter than five letters are not checked "
                            "(they match too many unrelated packages).",
    }

    results = None

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self._brands_added = False

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["SIMILAR_ACCOUNT_EXTERNAL", "VULNERABILITY_GENERAL", "RAW_RIR_DATA"]

    # -- helpers ----------------------------------------------------------------------------------------------------

    def _get(self, url: str, what: str) -> tuple[str, object]:
        """GET ``url`` as JSON: ('ok', data), ('missing', None) on a 404, or ('failed', None)."""
        res = self.fetch_url(url, headers={"Accept": "application/json"},
                             timeout=self.opts.get('_fetchtimeout', 15),
                             useragent=self.opts.get('_useragent', "SpiderFoot"))
        code = str((res or {}).get('code') or "")
        if code == "404":
            return "missing", None
        if code != "200" or not (res or {}).get('content'):
            self.info(f"{what} gave no usable answer (HTTP {code or 'none'}): not checked.")
            return "failed", None
        if refusal.read(res):               # "too many requests" with HTTP 200 does not mean that the package exists
            self.info(f"{what} was refused: not checked.")
            return "failed", None
        try:
            return "ok", json.loads(res['content'])
        except ValueError:
            self.info(f"{what} did not answer in JSON: not checked.")
            return "failed", None

    def own_accounts(self) -> set[str]:
        return {a.strip().lower() for a in str(self.opts.get('own_accounts') or "").split(",") if a.strip()}

    def brand_of(self, domain: str) -> str | None:
        tlds = self.opts.get('_internettlds')
        kw = None
        if tlds:
            try:
                kw = self.sf.domainKeyword(domain, tlds)
            except Exception:
                kw = None
        if not kw:
            kw = domain.lower().split(".")[0]
        kw = (kw or "").strip().lower()
        return kw if _NAME.match(kw or "") else None

    def target_domains(self) -> list[str]:
        try:
            names = self.getTarget().getNames()
        except Exception:
            names = []
        return [str(n).lower() for n in names if n]

    def links_to_target(self, text: str) -> bool:
        text = (text or "").lower()
        return any(d and d in text for d in self.target_domains())

    # -- npm --------------------------------------------------------------------------------------------------------

    def npm_search(self, brand: str) -> dict[str, dict]:
        """npm search results for ``brand`` that copy it, by name."""
        status, data = self._get(f"{NPM_REGISTRY}/-/v1/search?text={urllib.parse.quote(brand)}&size=250",
                                 f"npm search for {brand}")
        found: dict[str, dict] = {}
        if status != "ok" or not isinstance(data, dict):
            return found
        for obj in data.get("objects") or []:
            pkg = (obj or {}).get("package") or {}
            name = str(pkg.get("name") or "")
            why = lookalike_reason(name, brand) if name else None
            if not why:
                continue
            links = pkg.get("links") or {}
            found[name] = {
                "why": why,
                "description": pkg.get("description") or "",
                "version": pkg.get("version") or "",
                "date": str(pkg.get("date") or "")[:10],
                "publisher": ((pkg.get("publisher") or {}).get("username") or ""),
                "maintainers": [str(m.get("username") or "") for m in pkg.get("maintainers") or [] if m],
                "links": " ".join(str(v) for v in links.values()),
            }
        return found

    def npm_package(self, name: str) -> tuple[str, dict | None]:
        status, doc = self._get(f"{NPM_REGISTRY}/{urllib.parse.quote(name, safe='@')}", f"npm package {name}")
        if status != "ok" or not isinstance(doc, dict):
            return status, None
        latest = str((doc.get("dist-tags") or {}).get("latest") or "")
        info = (doc.get("versions") or {}).get(latest) or {}
        times = doc.get("time") or {}
        repo = info.get("repository") or doc.get("repository") or {}
        return status, {
            "description": info.get("description") or doc.get("description") or "",
            "version": latest,
            "date": str(times.get("created") or "")[:10],
            "maintainers": [str(m.get("name") or "") for m in doc.get("maintainers") or [] if isinstance(m, dict)],
            "publisher": "",
            "links": " ".join(str(x) for x in (doc.get("homepage") or "",
                                               repo.get("url") if isinstance(repo, dict) else repo) if x),
            "holding": latest.endswith("-security") and "security holding" in str(info.get("description") or ""),
        }

    # -- PyPI -------------------------------------------------------------------------------------------------------

    def pypi_package(self, name: str) -> tuple[str, dict | None]:
        status, doc = self._get(f"{PYPI}/{urllib.parse.quote(name)}/json", f"PyPI package {name}")
        if status != "ok" or not isinstance(doc, dict):
            return status, None
        info = doc.get("info") or {}
        uploads = sorted(str(f.get("upload_time") or "")[:10]
                         for files in (doc.get("releases") or {}).values() for f in files or [] if f)
        urls = info.get("project_urls") or {}
        return status, {
            "description": info.get("summary") or "",
            "version": info.get("version") or "",
            "date": uploads[0] if uploads else "",
            "maintainers": [x for x in (str(info.get("author") or ""), str(info.get("maintainer") or "")) if x],
            "publisher": "",
            "links": " ".join([str(info.get("home_page") or "")] + [str(v) for v in urls.values()]),
            "holding": False,
        }

    # -- OSV --------------------------------------------------------------------------------------------------------

    def osv_malicious(self, names: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]] | None:
        """The MAL- record ids OSV holds for each (ecosystem, name), or None when OSV gave no answer."""
        if not names:
            return {}
        out: dict[tuple[str, str], list[str]] = {}
        for start in range(0, len(names), 1000):  # OSV takes at most 1,000 queries a batch
            chunk = names[start:start + 1000]
            body = json.dumps({"queries": [{"package": {"ecosystem": eco, "name": n}} for eco, n in chunk]})
            res = self.fetch_url(f"{OSV}/querybatch", method="POST", data=body,
                                 headers={"Content-Type": "application/json", "Accept": "application/json"},
                                 timeout=self.opts.get('_fetchtimeout', 15),
                                 useragent=self.opts.get('_useragent', "SpiderFoot"))
            code = str((res or {}).get('code') or "")
            if code != "200" or not (res or {}).get('content'):
                self.info(f"OSV gave no usable answer (HTTP {code or 'none'}): known-malicious packages not checked.")
                return None
            try:
                results = json.loads(res['content']).get("results") or []
            except (ValueError, AttributeError):
                self.info("OSV did not answer in JSON: known-malicious packages not checked.")
                return None
            for key, result in zip(chunk, results):
                ids = [str(v.get("id")) for v in (result or {}).get("vulns") or []
                       if str(v.get("id", "")).startswith("MAL-")]
                if ids:
                    out[key] = ids
        return out

    def osv_summary(self, vuln_id: str) -> str:
        status, doc = self._get(f"{OSV}/vulns/{urllib.parse.quote(vuln_id)}", f"OSV record {vuln_id}")
        if status != "ok" or not isinstance(doc, dict):
            return ""
        text = str(doc.get("summary") or doc.get("details") or "").strip()
        return text.splitlines()[0][:200] if text else ""

    # -- the scan ---------------------------------------------------------------------------------------------------

    @staticmethod
    def page(ecosystem: str, name: str) -> str:
        if ecosystem == "npm":
            return f"https://www.npmjs.com/package/{name}"
        return f"https://pypi.org/project/{name}/"

    def check_brand(self, brand: str, source: SpiderFootEvent) -> None:
        name = getattr(self, '__name__', self.__class__.__name__)
        limit = int(self.opts.get('max_names') or 80)
        typos = bool(self.opts.get('misspellings')) and len(brand) >= 5
        names = candidates(brand, limit, typos)
        own = self.own_accounts()
        found: dict[tuple[str, str], dict] = {}

        registries = []
        if self.opts.get('check_npm', True):
            registries.append("npm")
        if self.opts.get('check_pypi', True):
            registries.append("PyPI")

        for eco in registries:
            if eco == "npm":
                for pkg, info in self.npm_search(brand).items():
                    found[("npm", pkg)] = info
            seen = {normalise(n) for e, n in found if e == eco}
            for cand, why in names:
                if self.checkForStop():
                    return
                if normalise(cand) in seen:
                    continue
                status, info = self.npm_package(cand) if eco == "npm" else self.pypi_package(cand)
                if status == "ok" and info:
                    info["why"] = why
                    found[(eco, cand)] = info

        # every lookalike name, registered or not, against the malicious-packages records
        queries = sorted({(eco, n) for eco in registries for n, _ in names} | set(found))
        malicious = self.osv_malicious(queries)

        reported, left_out = 0, 0
        most = int(self.opts.get('max_results') or 50)
        for (eco, pkg), info in sorted(found.items(), key=lambda kv: (
                not (malicious or {}).get(kv[0]) and not kv[1].get("holding"), _PRIORITY.get(kv[1].get("why"), 9),
                kv[0])):
            people = {p.lower() for p in info.get("maintainers", []) + [info.get("publisher", "")] if p}
            if people & own:
                continue
            if self.links_to_target(info.get("links", "")):
                self.debug(f"{eco} package {pkg} links to the target's own domain: taken as the target's own.")
                continue
            if reported >= most:
                left_out += 1
                continue
            url = self.page(eco, pkg)
            similar = SpiderFootEvent("SIMILAR_ACCOUNT_EXTERNAL",
                                      f"{eco} package {pkg} ({info.get('why')} '{brand}')\n<SFURL>{url}</SFURL>",
                                      name, source)
            self.notifyListeners(similar)
            reported += 1
            lines = [f"{eco} package: {pkg}", f"Lookalike of: {brand} ({info.get('why')})"]
            for label, key in (("Description", "description"), ("Latest version", "version"),
                               ("First published", "date")):
                if info.get(key):
                    lines.append(f"{label}: {info[key]}")
            if people:
                lines.append("Maintainers: " + ", ".join(sorted(people)))
            if info.get("links"):
                lines.append("Links: " + info["links"])
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", "\n".join(lines), name, similar))
            if info.get("holding") and not (malicious or {}).get((eco, pkg)):
                self.notifyListeners(SpiderFootEvent(
                    "VULNERABILITY_GENERAL",
                    f"Malicious {eco} package {pkg}, lookalike of '{brand}': npm removed it for security reasons and "
                    f"holds the name\n<SFURL>{url}</SFURL>", name, similar))

        for (eco, pkg), ids in sorted((malicious or {}).items()):
            summary = self.osv_summary(ids[0])
            gone = (eco, pkg) not in found or found[(eco, pkg)].get("holding")
            state = (". The registry has taken it down, but the name has been used against this brand" if gone
                     else ". Still on the registry")
            text = (f"Known-malicious {eco} package {pkg}, lookalike of '{brand}': " + ", ".join(ids)
                    + (f" ({summary})" if summary else "") + state
                    + f"\n<SFURL>https://osv.dev/vulnerability/{ids[0]}</SFURL>")
            self.notifyListeners(SpiderFootEvent("VULNERABILITY_GENERAL", text, name, source))

        checked = "malicious-packages check not done" if malicious is None else f"{len(malicious)} known-malicious"
        self.info(f"Package typosquats for '{brand}': {len(names)} names checked in "
                  f"{', '.join(registries) or 'no registry'}, {reported} lookalike packages reported"
                  + (f" ({left_out} more left out: 'Most packages reported')" if left_out else "") + f", {checked}.")

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Check the brand of each of the target's domains once per scan, and any brands set in the options."""
        if self.errorState:
            return
        brands: list[str] = []
        if not self._brands_added:
            self._brands_added = True
            brands += [b.strip().lower() for b in str(self.opts.get('brands') or "").split(",") if b.strip()]
        kw = self.brand_of(event.data or "")
        if kw:
            brands.append(kw)
        minimum = int(self.opts.get('min_brand_length') or 4)
        for brand in brands:
            if brand in self.results:
                continue
            self.results[brand] = True
            if len(brand) < minimum or not _NAME.match(brand):
                self.info(f"Brand '{brand}' is shorter than {minimum} letters or not a package name: not checked.")
                continue
            if self.checkForStop():
                return
            self.check_brand(brand, event)

# End of sfp_package_typosquat class
