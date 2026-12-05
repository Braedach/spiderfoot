"""The module type: one declared, checked classification of every SpiderFoot module.

See docs/modules/classification.md (section 3). Every field has a fixed set of values; a declaration with a missing
field, a misspelt value or a contradiction (an invasive module that never contacts the target, a third-party module
with no service) fails when it is built, which is when the module is imported.

While modules move over (plan steps 3 and 4), ``legacy_meta`` produces the old ``meta`` classification fields
(``categories``, ``flags``, ``useCases``, ``dataSource``) from the type, so code that still reads ``meta`` keeps working.
Nothing here changes what a scan does.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Category(str, Enum):
    """What kind of information the module works with: exactly one per module."""

    CONTENT_ANALYSIS = "Content Analysis"
    CRAWLING_AND_SCANNING = "Crawling and Scanning"
    DNS = "DNS"
    LEAKS_DUMPS_AND_BREACHES = "Leaks, Dumps and Breaches"
    PASSIVE_DNS = "Passive DNS"
    PUBLIC_REGISTRIES = "Public Registries"
    REAL_WORLD = "Real World"
    REPUTATION_SYSTEMS = "Reputation Systems"
    SEARCH_ENGINES = "Search Engines"
    SECONDARY_NETWORKS = "Secondary Networks"
    SOCIAL_MEDIA = "Social Media"
    STORAGE = "Storage"


class Contact(str, Enum):
    """Whom the module sends data to."""

    NONE = "none"                   # only analyses what the scan already found
    TARGET = "target"               # connects to the target: its name servers, web pages, ports
    THIRD_PARTY = "third_party"     # asks an outside service or site
    DNS = "dns"                     # asks the scan's DNS server (public names encrypted, internal names locally)


class Reach(str, Enum):
    """Which targets the module is useful for."""

    PUBLIC = "public"
    INTERNAL = "internal"
    ANY = "any"


class KeyNeed(str, Enum):
    NONE = "none"
    OPTIONAL = "optional"
    REQUIRED = "required"


class Speed(str, Enum):
    FAST = "fast"
    NORMAL = "normal"
    SLOW = "slow"


class Network(str, Enum):
    DIRECT = "direct"
    TOR = "tor"


class Reliability(str, Enum):
    NORMAL = "normal"
    UNRELIABLE = "unreliable"


class ReachOut(str, Enum):
    """Whether the module asks one outside service, or many sites (an identifier checked across hundreds of sites)."""

    ONE = "one"
    MANY = "many"


class Cost(str, Enum):
    FREE = "free"
    FREE_WITH_KEY = "free_with_key"
    PAID = "paid"


class Results(str, Enum):
    """What the module's results are, for the AI report."""

    GENERAL = "general"
    IDENTIFIER_CHECK = "identifier_check"   # asks a site about the exact identifier searched
    PERSON_RECORD = "person_record"         # returns a record about that person


class ModuleTypeError(ValueError):
    """A module type declaration that is incomplete, misspelt or contradicts itself."""


def _require(value: object, kind: type[Enum], name: str) -> None:
    if not isinstance(value, kind):
        allowed = ", ".join(f"{kind.__name__}.{m.name}" for m in kind)
        raise ModuleTypeError(f"{name} must be one of {allowed}; got {value!r}")


@dataclass(frozen=True)
class Key:
    """Whether the module needs an API key, and the option(s) that hold it."""

    need: KeyNeed = KeyNeed.NONE
    options: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(self.need, KeyNeed, "key.need")
        if not isinstance(self.options, tuple) or not all(isinstance(o, str) and o for o in self.options):
            raise ModuleTypeError(f"key.options must be a tuple of option names; got {self.options!r}")
        if self.need is KeyNeed.NONE and self.options:
            raise ModuleTypeError("key.options are given but key.need is NONE")
        if self.need is not KeyNeed.NONE and not self.options:
            raise ModuleTypeError("key.need is OPTIONAL or REQUIRED but no option holding the key is named")


@dataclass(frozen=True)
class Service:
    """The outside service a third-party module asks."""

    name: str
    website: str
    reach_out: ReachOut = ReachOut.ONE
    cost: Cost = Cost.FREE

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ModuleTypeError("service.name is required")
        if not isinstance(self.website, str) or not self.website.startswith(("https://", "http://")):
            raise ModuleTypeError(f"service.website must be an http(s) address; got {self.website!r}")
        _require(self.reach_out, ReachOut, "service.reach_out")
        _require(self.cost, Cost, "service.cost")


@dataclass(frozen=True)
class ModuleType:
    """The classification every module declares (docs/modules/classification.md, section 3)."""

    category: Category
    contacts: frozenset[Contact]
    reach: Reach
    invasive: bool
    key: Key
    speed: Speed
    network: Network
    reliability: Reliability
    results: Results
    service: Service | None = None
    tool: str | None = None

    def __post_init__(self) -> None:
        _require(self.category, Category, "category")
        contacts = self.contacts        # any iterable of Contact is accepted and stored as a frozenset
        if isinstance(contacts, (str, Enum)) or not hasattr(contacts, "__iter__"):
            raise ModuleTypeError(f"contacts must be a set of Contact values; got {contacts!r}")
        contacts = frozenset(contacts)
        object.__setattr__(self, "contacts", contacts)
        if not contacts:
            raise ModuleTypeError("contacts must name at least one Contact value")
        for c in contacts:
            _require(c, Contact, "contacts")
        if Contact.NONE in contacts and len(contacts) > 1:
            raise ModuleTypeError("contacts NONE cannot be combined with another Contact value")
        _require(self.reach, Reach, "reach")
        if not isinstance(self.invasive, bool):
            raise ModuleTypeError(f"invasive must be True or False; got {self.invasive!r}")
        if self.invasive and Contact.TARGET not in contacts:
            raise ModuleTypeError("an invasive module must have TARGET in contacts")
        if not isinstance(self.key, Key):
            raise ModuleTypeError(f"key must be a Key; got {self.key!r}")
        _require(self.speed, Speed, "speed")
        _require(self.network, Network, "network")
        _require(self.reliability, Reliability, "reliability")
        _require(self.results, Results, "results")
        if Contact.THIRD_PARTY in contacts:
            if not isinstance(self.service, Service):
                raise ModuleTypeError("a module with THIRD_PARTY in contacts must name its service")
        elif self.service is not None:
            raise ModuleTypeError("service is given but contacts do not include THIRD_PARTY")
        if self.tool is not None and (not isinstance(self.tool, str) or not self.tool.strip()):
            raise ModuleTypeError(f"tool must be the program's name or None; got {self.tool!r}")
        if self.category is Category.STORAGE and contacts != frozenset({Contact.NONE}):
            raise ModuleTypeError("a Storage module contacts nothing (contacts must be {NONE})")

    # ------------------------------------------------------------------ worked out from the type, never kept by hand

    @property
    def kind(self) -> str:
        """Passive, Active, Invasive or Storage, as the Modules and Documentation pages show it."""
        if self.category is Category.STORAGE:
            return "Storage"
        if self.invasive:
            return "Invasive"
        if Contact.TARGET in self.contacts:
            return "Active"
        return "Passive"

    @property
    def contacts_target(self) -> bool:
        return Contact.TARGET in self.contacts

    @property
    def contacts_third_party(self) -> bool:
        return Contact.THIRD_PARTY in self.contacts


# Old dataSource pricing model for each cost. The old vocabulary also told limited from unlimited; nothing reads that.
_LEGACY_MODEL = {Cost.FREE: "FREE_NOAUTH_UNLIMITED", Cost.FREE_WITH_KEY: "FREE_AUTH_LIMITED",
                 Cost.PAID: "COMMERCIAL_ONLY"}


def legacy_flags(mt: ModuleType) -> list[str]:
    """The old ``flags`` list, in a fixed order."""
    flags = []
    if mt.key.need is KeyNeed.REQUIRED:    # a module that works without its optional key is not "keyed"
        flags.append("apikey")
    if mt.speed is Speed.SLOW:
        flags.append("slow")
    if mt.tool:
        flags.append("tool")
    if mt.reliability is Reliability.UNRELIABLE:
        flags.append("errorprone")
    if mt.invasive:
        flags.append("invasive")
    if mt.network is Network.TOR:
        flags.append("tor")
    return flags


def legacy_meta(mt: ModuleType, *, name: str, summary: str, use_cases: list[str] | None = None,
                data_source: dict | None = None) -> dict:
    """The old ``meta`` dictionary produced from the type: the bridge while readers still use ``meta``.

    ``use_cases`` keeps a module's old use cases exactly until profiles select by field (plan step 6); without it,
    Footprint and Investigate are given, plus Passive when the module never contacts the target. ``data_source`` carries
    the descriptive parts of the old ``dataSource`` (references, key instructions, logo); its website and pricing model
    come from ``service`` unless given.
    """
    if not isinstance(mt, ModuleType):
        raise ModuleTypeError(f"legacy_meta needs a ModuleType; got {mt!r}")
    if use_cases is None:
        use_cases = ["Footprint", "Investigate"] + ([] if mt.contacts_target else ["Passive"])
    meta: dict = {"name": name, "summary": summary, "flags": legacy_flags(mt), "useCases": list(use_cases),
                  "categories": [mt.category.value]}
    if mt.service is not None or data_source:
        ds = dict(data_source or {})
        if mt.service is not None:
            ds.setdefault("website", mt.service.website)
            ds.setdefault("model", _LEGACY_MODEL[mt.service.cost])
        meta["dataSource"] = ds
    return meta


# Classification fields of the old ``meta`` that the type now produces. ``group`` and ``labels`` were misspellings of
# ``useCases`` and ``flags`` in a few modules.
_PRODUCED = ("flags", "categories", "useCases", "group", "labels")


def apply_to_meta(mt: ModuleType, meta: dict | None) -> dict:
    """A module's ``meta`` with its classification fields produced from its type (plan step 3).

    Descriptive fields (name, summary, dataSource, toolDetails) are kept. ``useCases`` keeps the module's own Footprint
    and Investigate until profiles select by field (step 6); Passive comes from the type: the module does not contact
    the target.
    """
    if not isinstance(mt, ModuleType):
        raise ModuleTypeError(f"module_type must be a ModuleType; got {mt!r}")
    meta = dict(meta or {})
    declared = meta.get("useCases", meta.get("group", [])) or []
    cases = [c for c in ("Footprint", "Investigate") if c in declared]
    if mt.category is not Category.STORAGE and not mt.contacts_target:
        cases.append("Passive")
    for k in _PRODUCED:
        meta.pop(k, None)
    meta.update(flags=legacy_flags(mt), categories=[mt.category.value], useCases=cases)
    if mt.service is not None:
        ds = dict(meta.get("dataSource") or {})
        ds.setdefault("website", mt.service.website)
        ds.setdefault("model", _LEGACY_MODEL[mt.service.cost])
        meta["dataSource"] = ds
    return meta


# ----------------------------------------------------------------------------------------------- reading the types
# Plan step 4: the lists that classified modules by name are queries over the declared types.

_NAMESPACE = {n: globals()[n] for n in ("Category", "Contact", "Cost", "Key", "KeyNeed", "ModuleType", "Network",
                                        "Reach", "ReachOut", "Reliability", "Results", "Service", "Speed")}


def _modules_dir() -> str:
    from spiderfoot import get_modules_path   # the same search the scanner uses to load the modules
    return get_modules_path()


def read_declared_types(modules_dir: str | None = None) -> dict[str, ModuleType]:
    """Every module's ``module_type``, read from its source without importing the module.

    A declaration is a ``ModuleType(...)`` call over the enumerations above, so it is evaluated with only those names
    in scope: fast, and free of the modules' own imports. A module without one is left out.
    """
    import ast
    import os
    folder = modules_dir or _modules_dir()
    types: dict[str, ModuleType] = {}
    for f in sorted(os.listdir(folder)):
        if not (f.startswith("sfp_") and f.endswith(".py")):
            continue
        name = f[:-3]
        with open(os.path.join(folder, f), encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=f)
        for cls in tree.body:
            if not (isinstance(cls, ast.ClassDef) and cls.name == name):
                continue
            for node in cls.body:
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "module_type"
                                                        for t in node.targets):
                    code = compile(ast.Expression(node.value), f, "eval")
                    types[name] = eval(code, {"__builtins__": {}, **_NAMESPACE}, {})  # noqa: S307 (own enums only)
    return types


_TYPES: dict[str, ModuleType] | None = None


def declared_types() -> dict[str, ModuleType]:
    """The declared types of the installed modules, read once per process."""
    global _TYPES
    if _TYPES is None:
        types = read_declared_types()
        if not types:
            # the scope guard's active modules and the report's record modules are queries over these: an empty
            # answer would quietly switch them off, so a missing modules folder is an error, not "no modules"
            raise RuntimeError(f"no module declares a module_type under {_modules_dir()}")
        _TYPES = types
    return _TYPES


def type_of(module_name: str) -> ModuleType | None:
    return declared_types().get(module_name)


def modules_where(test) -> frozenset[str]:
    """Names of the modules whose type passes ``test``."""
    return frozenset(n for n, t in declared_types().items() if test(t))


# What a profile can select on (plan step 6). Each trait is worked out from the type; profiles name traits, never modules
# by a hand-kept flag.
TRAITS = ("passive", "active", "invasive", "storage", "keyed", "key_optional", "tool", "slow", "tor", "unreliable",
          "third_party", "dns", "many_sites", "paid")


def traits(mt: ModuleType | None) -> frozenset[str]:
    """The traits of a type (see ``TRAITS``); none for a module without a type."""
    if mt is None:
        return frozenset()
    out = set()
    if mt.category is Category.STORAGE:
        out.add("storage")
    elif mt.contacts_target:
        out.add("active")
    else:
        out.add("passive")
    if mt.invasive:
        out.add("invasive")
    if mt.key.need is KeyNeed.REQUIRED:
        out.add("keyed")
    elif mt.key.need is KeyNeed.OPTIONAL:
        out.add("key_optional")
    if mt.tool:
        out.add("tool")
    if mt.speed is Speed.SLOW:
        out.add("slow")
    if mt.network is Network.TOR:
        out.add("tor")
    if mt.reliability is Reliability.UNRELIABLE:
        out.add("unreliable")
    if mt.contacts_third_party:
        out.add("third_party")
    if Contact.DNS in mt.contacts:
        out.add("dns")
    if mt.service is not None and mt.service.reach_out is ReachOut.MANY:
        out.add("many_sites")
    if mt.service is not None and mt.service.cost is Cost.PAID:
        out.add("paid")
    return frozenset(out)


def type_as_dict(mt: ModuleType) -> dict:
    """The type as plain values, for the API and the pages."""
    return {
        "kind": mt.kind,
        "category": mt.category.value,
        "contacts": sorted(c.value for c in mt.contacts),
        "reach": mt.reach.value,
        "invasive": mt.invasive,
        "key": {"need": mt.key.need.value, "options": list(mt.key.options)},
        "speed": mt.speed.value,
        "network": mt.network.value,
        "reliability": mt.reliability.value,
        "results": mt.results.value,
        "service": None if mt.service is None else {
            "name": mt.service.name, "website": mt.service.website,
            "reach_out": mt.service.reach_out.value, "cost": mt.service.cost.value},
        "tool": mt.tool,
        "traits": sorted(traits(mt)),
    }
