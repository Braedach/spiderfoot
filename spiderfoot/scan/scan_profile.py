#!/usr/bin/env python3
# -------------------------------------------------------------------------------
# Name:         scan_profile
# Purpose:      Scan templates and profiles for SpiderFoot.
#               Predefined scan configurations for common use cases,
#               supporting YAML-based profile definitions with module
#               selection, option overrides, and composable presets.
#
# Author:       Van1sh 
# Created:      2025-07-08
# Copyright:    (c) Van1sh  2025
# Licence:      MIT
# -------------------------------------------------------------------------------

from __future__ import annotations

"""
SpiderFoot Scan Templates and Profiles

Provides reusable scan configurations::

    from spiderfoot.scan.scan_profile import ProfileManager

    pm = ProfileManager()
    profile = pm.get("quick-recon")
    modules = profile.resolve_modules(all_modules)
    opts = profile.apply_overrides(global_opts)

Built-in profiles:
    - quick-recon: Fast passive scan, no API keys needed
    - full-footprint: Complete active footprinting
    - passive-only: Zero direct target interaction
    - vuln-assessment: Focus on vulnerabilities
    - social-media: Social media presence discovery
    - dark-web: Tor-based deep/dark web scan
    - infrastructure: DNS, ports, hosting analysis
    - api-powered: All modules requiring API keys
    - minimal: Bare minimum modules
    - phone-number: Phone-number intelligence (keyed modules join once their key is saved)
    - email-address: Email-address intelligence (keyed modules join once their key is saved)
    - person-name: Person-name intelligence (keyed modules join once their key is saved)
    - custom: User-defined template
"""

import copy
import json
import logging
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

log = logging.getLogger("spiderfoot.scan_profile")


# An option that holds a third-party secret. Same rule as the Modules page (frontend/src/lib/settingsMeta.ts), so a
# module the page shows as "configured" is one a profile counts as configured.
# pinned in every profile that runs nikto: an older saved copy of the global settings holds max_targets=20, which made nikto
# test only the first 20 servers a scan found (a different 20 each time), so a saved value must not override these
NIKTO_COVERAGE = {"max_targets": 0, "total_budget": 0, "request_timeout": 10, "timeout": 300}
# the same for naabu (saved global settings held max_targets=50: the 51st and later hosts of a scan were never port-scanned)
NAABU_COVERAGE = {"max_targets": 0, "total_budget": 3600}
# and for nuclei: a saved max_targets=20 (the old default) meant only the first 20 targets found were ever tested
NUCLEI_COVERAGE = {"max_targets": 0, "total_budget": 0}
# nuclei templates that are never run by these profiles: they flood, fuzz or are intrusive. A saved copy of an older or edited
# setting must not drop them (this is what keeps a detection-only profile detection only)
NUCLEI_SAFETY = {"template_exclude_tags": "dos,fuzz,intrusive"}
NUCLEI_PINS = {**NUCLEI_COVERAGE, **NUCLEI_SAFETY}


def module_key(module_name: str, info: dict | None = None) -> tuple[str, tuple[str, ...]]:
    """A module's declared key: (need, options), need being "none", "optional" or "required".

    Read from the module's entry (``info["type"]``, which the module loader fills in from the declared type) when it has
    one, else from the declared types by name. A module without a type has no key.
    """
    key = ((info or {}).get("type") or {}).get("key")
    if isinstance(key, dict):
        return str(key.get("need") or "none"), tuple(key.get("options") or ())
    from spiderfoot.module_type import type_of
    mt = type_of(module_name)
    return (mt.key.need.value, mt.key.options) if mt is not None else ("none", ())


def key_options(module_name: str, info: dict | None = None) -> tuple[str, ...]:
    """The options that hold a module's key, as its declared type names them (none for a module without a key)."""
    return module_key(module_name, info)[1]


def modules_with_credentials(modules: dict[str, dict] | None) -> set[str]:
    """Names of the modules whose key options are all filled in.

    ``modules`` is the ``__modules__`` section of the live configuration (each entry has an ``opts`` dict holding the
    saved values). A module without a key, or with a key option left blank, is not included.
    """
    configured: set[str] = set()
    for name, info in (modules or {}).items():
        opts = (info or {}).get("opts") or {}
        keys = key_options(name, info)
        if keys and all(str(opts.get(k) if opts.get(k) is not None else "").strip() for k in keys):
            configured.add(name)
    return configured


def module_traits(module_name: str, info: dict | None = None) -> frozenset[str]:
    """A module's traits (``module_type.TRAITS``): from its entry (``info["type"]``) when it has one, else by name."""
    listed = ((info or {}).get("type") or {}).get("traits")
    if isinstance(listed, (list, tuple)):
        return frozenset(listed)
    from spiderfoot.module_type import traits, type_of
    return traits(type_of(module_name))


def module_category(module_name: str, info: dict | None = None) -> str | None:
    """A module's category (``module_type.Category`` value), or None for a module without a type."""
    listed = ((info or {}).get("type") or {}).get("category")
    if isinstance(listed, str):
        return listed
    from spiderfoot.module_type import type_of
    mt = type_of(module_name)
    return mt.category.value if mt is not None else None


def module_reach(module_name: str, info: dict | None = None) -> str:
    """A module's reach: "public", "internal" or "any" (a module without a type counts as "any")."""
    listed = ((info or {}).get("type") or {}).get("reach")
    if isinstance(listed, str):
        return listed
    from spiderfoot.module_type import type_of
    mt = type_of(module_name)
    return mt.reach.value if mt is not None else "any"


# Old profile fields, read from saved profiles: flags and use cases named in the type's traits.
_FLAG_TRAITS = {"apikey": "keyed", "errorprone": "unreliable", "slow": "slow", "tool": "tool", "invasive": "invasive",
                "tor": "tor"}
_USE_CASE_TRAITS = {"Passive": "passive"}


def _traits_from_old_fields(values: list[str], table: dict[str, str]) -> list[str]:
    """Old flags or use cases as traits. Footprint and Investigate (every module had one or both) and "deprecated"
    (no module had it) have no trait and are dropped."""
    return [table[v] for v in values if v in table]


def apply_reach_rule(all_modules: dict[str, dict], selected: list[str] | set[str],
                     internal: bool) -> tuple[list[str], dict[str, Any]]:
    """``selected`` without the modules rule 2 leaves out, and a note of what was left out and why.

    ``internal`` is the External/Internal choice made on New Scan. An internal scan leaves out the modules that only
    work on public targets; an external one leaves out those that only work on an internal network. The note is
    ``{"reach": ..., "reason": ..., "modules": [...]}``.
    """
    if internal:
        reach, reason = "public", "this is an internal scan, and these modules only work on public targets"
    else:
        reach, reason = "internal", "this is an external scan, and these modules only work on an internal network"
    dropped = sorted(n for n in selected if module_reach(n, all_modules.get(n)) == reach)
    return sorted(set(selected) - set(dropped)), {"reach": reach, "reason": reason, "modules": dropped}


class ProfileCategory(str, Enum):
    """Profile categories."""
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY = "vulnerability"
    SOCIAL = "social"
    INFRASTRUCTURE = "infrastructure"
    DARKWEB = "dark_web"
    CUSTOM = "custom"


@dataclass
class ScanProfile:
    """A reusable scan configuration template."""
    name: str
    display_name: str
    description: str = ""
    category: ProfileCategory = ProfileCategory.RECONNAISSANCE
    version: str = "1.0"

    # Module selection criteria, all read from the module type (spiderfoot/module_type.py). A module is picked when
    # select_all is set or it matches the filters (every trait of include_traits, and one of include_categories if
    # any are given); exclude_traits and exclude_modules then take modules out.
    select_all: bool = False
    include_traits: list[str] = field(default_factory=list)
    exclude_traits: list[str] = field(default_factory=list)
    include_modules: list[str] = field(default_factory=list)
    # Modules that join the scan only when their API key (or other credential) has been saved. They need no
    # attention when a key is missing: the scan runs without them, with no error logged, and they start
    # contributing as soon as a key is entered on the Modules page.
    optional_modules: list[str] = field(default_factory=list)
    exclude_modules: list[str] = field(default_factory=list)
    include_categories: list[str] = field(default_factory=list)
    required_event_types: list[str] = field(default_factory=list)

    # Option overrides
    option_overrides: dict[str, Any] = field(default_factory=dict)
    module_options: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Keep the scan to the target itself: switch off, in every selected module that has them, the options that expand
    # a scan to the target's neighbours (the netblock and subnet around an address, or every address of an ASN).
    # An IP address scan with these on followed 947 netblock owners and harvested 82 third-party email addresses.
    disable_expansion: bool = False
    # Profiles that probe a target actively for weaknesses (injection, fuzzing, template attacks). A scan with one of
    # these starts only when the person starting it states, in the request, that they are authorised to test the target.
    requires_authorisation: bool = False

    # Execution settings
    max_threads: int = 0       # 0 = use global default
    timeout_minutes: int = 0   # expected duration, 0 = not stated. A scan that takes longer says so and goes on
    max_depth: int = 0         # 0 = no limit

    # Metadata
    author: str = ""
    tags: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def resolve_modules(self, all_modules: dict[str, dict],
                        configured_modules: set[str] | None = None) -> list[str]:
        """Resolve the set of modules to enable based on criteria.

        Args:
            all_modules: Dict of module_name -> module_info (as the module loader gives it; ``info["type"]`` is the
                declared type).
            configured_modules: Names of the modules whose credentials are saved (see
                :func:`modules_with_credentials`). ``optional_modules`` join only if named here;
                None means none are configured.

        Returns:
            Sorted list of module names to enable. Rule 2 (the target's reach) is applied separately, by
            :func:`apply_reach_rule`, because a profile is listed before there is a target.
        """
        selected: set[str] = set()
        want = set(self.include_traits)
        cats = set(self.include_categories)

        # With no filter, only include_modules are used.
        if self.select_all or want or cats:
            for mod_name, mod_info in all_modules.items():
                if want and not want <= module_traits(mod_name, mod_info):
                    continue
                if cats and module_category(mod_name, mod_info) not in cats:
                    continue
                selected.add(mod_name)

        # Storage modules are never picked by a filter: sfp__stor_db is added below, the others only by name.
        unwanted = set(self.exclude_traits) | {"storage"}
        selected = {n for n in selected if not (module_traits(n, all_modules[n]) & unwanted)}

        # Exclude specific modules
        selected -= set(self.exclude_modules)

        # A keyed module picked up by category, flag or use case is treated like an optional module: it joins only once
        # its key is saved. Before rc.62 every keyed module in a category ran keyless and logged an error at setup
        # ("Discord bot token is required." and the like; 8 of the 14 entries of a Social Media scan of a domain).
        selected -= self.keyed_filter_modules(all_modules, selected) - (configured_modules or set())

        # Include specific modules (always added)
        selected.update(self.include_modules)

        # Optional modules: only those whose credentials are saved, and only if they exist in this build
        selected.update(m for m in self.optional_modules
                        if m in (configured_modules or set()) and m in all_modules)

        # Always include core storage module (sfp__stor_db only, skip deprecated stores)
        for mod_name in all_modules:
            if mod_name == "sfp__stor_db":
                selected.add(mod_name)
                break
        return sorted(selected)

    @staticmethod
    def keyed_filter_modules(all_modules: dict[str, dict], candidates: set[str]) -> set[str]:
        """The modules of ``candidates`` that cannot work until their key is saved: the declared key is required."""
        return {n for n in candidates if module_key(n, all_modules.get(n))[0] == "required"}

    def optional_candidates(self, all_modules: dict[str, dict]) -> list[str]:
        """Every module this profile would add once its key is saved: ``optional_modules`` plus keyed filter picks."""
        filtered = set(self.resolve_modules(all_modules, set(all_modules))) - set(self.include_modules)
        keyed = self.keyed_filter_modules(all_modules, filtered)
        return sorted({m for m in self.optional_modules if m in all_modules} | keyed)

    def module_option_overrides(self, all_modules: dict[str, dict], selected: list[str]) -> dict[str, dict[str, Any]]:
        """Per-module option values this profile sets for a scan of ``selected`` modules.

        The profile's own ``module_options`` (for modules that are selected), plus, when ``disable_expansion`` is set,
        every neighbour-expansion option of the selected modules switched off.
        """
        chosen = set(selected)
        out: dict[str, dict[str, Any]] = {}
        if self.disable_expansion:
            for name in chosen:
                opts = (all_modules.get(name) or {}).get("opts") or {}
                off = {k: False for k in EXPANSION_OPTION_KEYS if k in opts}
                if off:
                    out[name] = off
        for name, mod_opts in self.module_options.items():
            if name in chosen:
                out.setdefault(name, {}).update(mod_opts)
        return out

    def apply_overrides(self, global_opts: dict) -> dict:
        """Apply profile option overrides to global config.

        Returns a new dict (does not mutate input).
        """
        opts = copy.deepcopy(global_opts)

        # Global option overrides
        for key, value in self.option_overrides.items():
            opts[key] = value

        # Thread override
        if self.max_threads > 0:
            opts["_maxthreads"] = self.max_threads

        # Module-specific option overrides
        modules_dict = opts.get("__modules__", {})
        for mod_name, mod_opts in self.module_options.items():
            if mod_name in modules_dict:
                mod_config = modules_dict[mod_name].get("opts", {})
                mod_config.update(mod_opts)

        return opts

    def to_dict(self) -> dict:
        """Serialize to dict for JSON/YAML export."""
        return {
            "name": self.name,
            "display_name": self.display_name,
            "description": self.description,
            "category": self.category.value,
            "version": self.version,
            "select_all": self.select_all,
            "include_traits": self.include_traits,
            "exclude_traits": self.exclude_traits,
            "include_modules": self.include_modules,
            "optional_modules": self.optional_modules,
            "exclude_modules": self.exclude_modules,
            "include_categories": self.include_categories,
            "required_event_types": self.required_event_types,
            "option_overrides": self.option_overrides,
            "module_options": self.module_options,
            "disable_expansion": self.disable_expansion,
            "requires_authorisation": self.requires_authorisation,
            "max_threads": self.max_threads,
            "timeout_minutes": self.timeout_minutes,
            "max_depth": self.max_depth,
            "author": self.author,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ScanProfile":
        """Deserialize from dict."""
        cat = data.get("category", "custom")
        try:
            category = ProfileCategory(cat)
        except ValueError:
            category = ProfileCategory.CUSTOM

        # A profile saved before the type (step 6) names flags and use cases: read them as traits. A Footprint or
        # Investigate use case meant "every module" in practice and becomes select_all.
        include_traits = list(data.get("include_traits") or [])
        exclude_traits = list(data.get("exclude_traits") or [])
        select_all = bool(data.get("select_all", False))
        old_cases = list(data.get("use_cases") or [])
        include_traits += _traits_from_old_fields(old_cases, _USE_CASE_TRAITS)
        include_traits += _traits_from_old_fields(list(data.get("include_flags") or []), _FLAG_TRAITS)
        exclude_traits += _traits_from_old_fields(list(data.get("exclude_flags") or []), _FLAG_TRAITS)
        if any(c in ("Footprint", "Investigate") for c in old_cases) and not include_traits:
            select_all = True

        return cls(
            name=data.get("name", "unnamed"),
            display_name=data.get("display_name",
                                  data.get("name", "Unnamed")),
            description=data.get("description", ""),
            category=category,
            version=data.get("version", "1.0"),
            select_all=select_all,
            include_traits=include_traits,
            exclude_traits=exclude_traits,
            include_modules=data.get("include_modules", []),
            optional_modules=data.get("optional_modules", []),
            exclude_modules=data.get("exclude_modules", []),
            include_categories=data.get("include_categories", []),
            required_event_types=data.get("required_event_types", []),
            option_overrides=data.get("option_overrides", {}),
            module_options=data.get("module_options", {}),
            disable_expansion=bool(data.get("disable_expansion", False)),
            requires_authorisation=bool(data.get("requires_authorisation", False)),
            max_threads=data.get("max_threads", 0),
            timeout_minutes=data.get("timeout_minutes", 0),
            max_depth=data.get("max_depth", 0),
            author=data.get("author", ""),
            tags=data.get("tags", []),
        )


# ---------------------------------------------------------------------------
# Profile Manager
# ---------------------------------------------------------------------------


# Module options that expand a scan beyond the target: they look up the netblock, subnet or neighbours of an address.
# Reputation feeds an ASN scan checks the AS's announced netblocks against. Each downloads its list once (cached) and
# matches it locally, so the cost does not grow with the size of the AS and no address of the AS is contacted. Modules
# that query one address at a time (the DNS blocklists, InternetDB, Shodan, Censys, GreyNoise, VirusTotal) are left out:
# across a whole AS that is tens of thousands of queries, and the keyed ones would spend the account's quota.
ASN_FEED_MODULES = (
    "sfp_blocklistde", "sfp_c2intelfeeds", "sfp_cinsscore", "sfp_emergingthreats", "sfp_greensnow", "sfp_voipbl",
    "sfp_stopforumspam", "sfp_torexits",
)

EXPANSION_OPTION_KEYS = (
    "netblocklookup", "subnetlookup", "netblockscan", "scan_netblocks", "expandasnetblocks",
    # reputation feeds that check every address in an owned netblock
    "checknetblocks",
)


# The searches the New Scan page offers, and the profile each one runs. "target_types" are the SpiderFoot target types
# a search accepts (the first is what the page reports when it recognises the typed target).
SEARCH_TYPES: list[dict[str, Any]] = [
    {"key": "domain", "label": "Domain", "profile": "full-footprint", "example": "example.com",
     "target_types": ["INTERNET_NAME"]},
    {"key": "ip", "label": "IP address", "profile": "ip-address", "example": "203.0.113.10",
     "target_types": ["IP_ADDRESS", "IPV6_ADDRESS", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER"]},
    {"key": "email", "label": "Email address", "profile": "email-address", "example": "name@example.com",
     "target_types": ["EMAILADDR"]},
    {"key": "phone", "label": "Phone number", "profile": "phone-number", "example": "+61400000000",
     "target_types": ["PHONE_NUMBER"]},
    {"key": "name", "label": "Person name", "profile": "person-name", "example": "Pat Example",
     "target_types": ["HUMAN_NAME", "USERNAME"]},
    {"key": "asn", "label": "ASN", "profile": "asn", "example": "AS64496",
     "target_types": ["BGP_AS_OWNER"]},
]


def search_type_for_target_type(target_type: str) -> dict[str, Any] | None:
    """The search that accepts a SpiderFoot target type (INTERNET_NAME, IP_ADDRESS, ...), or None."""
    for st in SEARCH_TYPES:
        if target_type in st["target_types"]:
            return st
    return None


class ProfileManager:
    """Manages scan profiles — built-in and user-defined.

    Profiles can be loaded from JSON files, registered programmatically,
    or used via the built-in presets.
    """

    def __init__(self) -> None:
        """Initialize the ProfileManager."""
        self._profiles: dict[str, ScanProfile] = {}
        self._register_builtins()

    def _register_builtins(self) -> None:
        """Register built-in scan profiles."""

        self.register(ScanProfile(
            name="quick-recon",
            display_name="Quick Reconnaissance",
            description=(
                "Fast scan using modules that need no API key and are not slow or invasive, plus one light crawl of "
                "the target's own web site (at most 30 pages, 2 levels deep) so the page analysers have something "
                "to read. That crawl is the only contact with the target."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_traits=["passive"],
            # The page analysers (pageinfo, webframework, webserver, cookie, errors, strangeheaders, social, bitcoin)
            # read crawled pages, and without a crawler they never ran (profile audit 2026-12-02).
            include_modules=["sfp_spider"],
            module_options={"sfp_spider": {"maxpages": 30, "maxlevels": 2}},
            exclude_traits=["keyed", "slow", "invasive", "tool", "tor"],
            max_threads=5,
            timeout_minutes=60,
            tags=["quick", "light", "no-api"],
        ))

        self.register(ScanProfile(
            name="full-footprint",
            display_name="Full Footprint",
            description=(
                "Every module except the Tor and unreliable ones and the two attack tools (sqlmap, dalfox). It "
                "includes the invasive port and web scanners, so it asks for authorisation. Modules that need an API "
                "key join once their key is saved."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            select_all=True,
            # The two attack tools (SQL injection and cross-site scripting) run only in profiles that ask for
            # authorisation (Web Application Test, Vulnerability Assessment).
            exclude_modules=["sfp_tool_sqlmap", "sfp_tool_dalfox"],
            module_options={"sfp_tool_nikto": dict(NIKTO_COVERAGE),
                            "sfp_tool_naabu": dict(NAABU_COVERAGE)},
            exclude_traits=["tor", "unreliable"],
            max_threads=3,
            tags=["comprehensive", "active"],
        ))

        self.register(ScanProfile(
            name="passive-only",
            display_name="Passive Only",
            description=(
                "Modules that never connect to the target: outside services, DNS lookups through the stack's DNS "
                "server, and analysis of what was found. No external tools and nothing invasive."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_traits=["passive"],
            exclude_traits=["invasive", "tool"],
            tags=["passive", "stealth", "safe"],
        ))

        self.register(ScanProfile(
            name="vuln-assessment",
            display_name="Vulnerability Assessment",
            description=(
                "Focus on discovering vulnerabilities, exposed services, "
                "and security issues."
            ),
            category=ProfileCategory.VULNERABILITY,
            required_event_types=[
                "VULNERABILITY_CVE_CRITICAL",
                "VULNERABILITY_CVE_HIGH",
                "VULNERABILITY_HIGH",
                "VULNERABILITY_CVE_MEDIUM",
                "VULNERABILITY_CVE_LOW",
                "VULNERABILITY_GENERAL",
                "VULNERABILITY_DISCLOSURE",
                "TCP_PORT_OPEN",
                "TCP_PORT_OPEN_BANNER",
            ],
            include_categories=[
                "Crawling and Scanning",
                "Reputation Systems",
            ],
            include_modules=["sfp_mail_spoofing"],                      # whether the domain can be spoofed by email
            exclude_traits=["tor", "unreliable"],
            # It runs the invasive tools (sqlmap, ffuf, dalfox, nuclei, masscan...), exactly as Web Application Test does,
            # so it needs the same confirmation and the scope guard enforced (profile audit, 2026-12-02)
            option_overrides={"_scope_guard_mode": "enforce"},
            requires_authorisation=True,
            max_threads=3,
            tags=["security", "vulnerability", "assessment", "active", "authorised-only"],
        ))

        self.register(ScanProfile(
            name="social-media",
            display_name="Social Media Discovery",
            description=(
                "Social media profiles, usernames and public presence. For a domain it also crawls the target's own web "
                "site lightly (at most 30 pages for each host, 2 levels deep), because that is where the links to its "
                "profiles are. That crawl is the only contact with the target; a scan of a name, email address or "
                "phone number has none. The more names and accounts it finds, the longer it takes."
            ),
            category=ProfileCategory.SOCIAL,
            include_categories=["Social Media", "Secondary Networks"],
            # Started on a domain, the social modules had nothing to work on: they need an email address, username or
            # name, and nothing in the profile produced one (19 of 38 modules could never fire; profile audit
            # 2026-12-02). These free modules find the people and addresses of a domain first.
            include_modules=["sfp_dnsresolve", "sfp_whois", "sfp_email", "sfp_emailformat", "sfp_pgp", "sfp_skymem",
                             "sfp_grep_app", "sfp_keybase", "sfp_arin",
                             # sfp_social reads the links on the target's own pages; without a crawler it got none
                             # (rc.5 profile tests, 2026-12-24)
                             "sfp_spider"],
            module_options={"sfp_spider": {"maxpages": 30, "maxlevels": 2, "domainscansonly": True}},
            # WiFi networks near map coordinates: in the "Secondary Networks" category, but not social media, and nothing
            # here produces coordinates
            exclude_modules=["sfp_wigle"],
            exclude_traits=["tor", "invasive"],
            tags=["social", "osint", "profiles"],
        ))

        # The three target-specific profiles below share one design. "include_modules" are the modules that need
        # no key and no external tool, and they include the follow-on modules for what the first ones discover
        # (a name or email yields usernames, which github, keybase and others then look up): a profile that lists
        # only the modules watching the target itself stops one step short. "optional_modules" are the keyed
        # modules; each joins the scan once its key is saved on the Modules page and is skipped, silently,
        # until then. tests/unit/test_scan_profiles_chain.py checks that every module named here can actually fire.
        self.register(ScanProfile(
            name="phone-number",
            display_name="Phone Number Intelligence",
            description=(
                "Carrier, region, country and infostealer-breach lookups for a phone-number target. The modules that "
                "need no key run always. Carrier, line-type "
                "and leak lookups (numverify, abstractapi, neutrinoapi, Twilio, IntelX and others) join automatically "
                "once their API key is saved on the Modules page."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_modules=[
                "sfp_phone",          # phonenumbers lib: carrier/region/timezone/validity
                "sfp_countryname",    # country from phone/IP/etc.
                "sfp_hudsonrock",     # Hudson Rock Cavalier: free infostealer-breach intel
                "sfp_onionsearch",    # dark-web search engines for the number (through Tor; needs Settings > Tor on)
                "sfp_searxng",        # web search for the number, through YOUR SearXNG (off until set up in Settings > Web Search)
                # identity tool (in the active-scanner image; acts only in a scan about a person): which of Microsoft, Amazon,
                # Instagram and Zoho the number is registered on (Facebook is an option on the module, off by default)
                "sfp_tool_phonsint",
                # sfp_callername is not listed: callername.com is now a parked domain (checked 2026-11-14)
            ],
            optional_modules=[
                "sfp_numverify", "sfp_abstractapi", "sfp_neutrinoapi", "sfp_twilio", "sfp_textmagic",   # carrier / line type
                "sfp_ipqualityscore", "sfp_seon",                                                       # reputation / fraud
                "sfp_intelx", "sfp_haveibeenpwned", "sfp_leakcheck",                                    # leaks
                "sfp_sociallinks", "sfp_tiktok_osint", "sfp_c99",                                       # accounts
            ],
            exclude_traits=["unreliable"],
            max_threads=3,
            timeout_minutes=15,
            tags=["phone", "osint"],
        ))

        self.register(ScanProfile(
            name="email-address",
            display_name="Email Address Intelligence",
            description=(
                "Validity, pattern, breach, leaked-credential and account lookups for an email-address target, "
                "including the follow-on lookups for the usernames and social profiles it yields. The modules that "
                "need no key run always. Breach, reputation and reverse-lookup modules (emailrep, Citadel, IntelX, "
                "Have I Been Pwned and others) join automatically once their API key is saved on the Modules page."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_modules=[
                "sfp_email",        # core extractor - finds more addresses in gathered data
                "sfp_emailformat",  # guesses a company's email naming pattern from its domain
                "sfp_debounce",     # disposable-email check (debounce.io)
                "sfp_pgp",          # PGP keyserver lookup
                "sfp_gravatar",     # Gravatar presence check
                "sfp_hudsonrock",   # Hudson Rock Cavalier: free infostealer-breach intel
                "sfp_grep_app",     # search grep.app for leaked email mentions in public code
                "sfp_accounts",     # check the local-part as a username across 500+ sites
                "sfp_wikileaks",    # search Wikileaks for mentions
                "sfp_myspace",      # Myspace profile for the address
                # follow-on: the usernames and profile URLs found above
                "sfp_github", "sfp_keybase", "sfp_venmo", "sfp_wikipediaedits", "sfp_slideshare",
                # identity tools (in the active-scanner image; act only in a scan about a person)
                "sfp_tool_user_scanner",  # which of ~200 sites the address is registered on
                "sfp_tool_maigret",       # the usernames found, looked up on up to 11,000 sites
                "sfp_ahmia", "sfp_torch", "sfp_onionsearch",  # dark-web search for the address (through Tor; needs Settings > Tor on)
                "sfp_searxng",             # web search for the address, through YOUR SearXNG (off until set up in Settings > Web Search)
                "sfp_pastebin", "sfp_socialprofiles",  # PasteBin pages and social profiles, through the same SearXNG
                # not listed (checked 2026-11-14): sfp_trumail (its API now says Trumail joined Emailable),
                # sfp_searchcode (API answers 404), sfp_twitter (profile pages need a login)
            ],
            optional_modules=[
                "sfp_emailrep", "sfp_citadel", "sfp_ipqualityscore", "sfp_nameapi", "sfp_botscout",   # reputation
                "sfp_intelx", "sfp_haveibeenpwned", "sfp_leakcheck", "sfp_dehashed", "sfp_apileak",   # leaks
                "sfp_binaryedge", "sfp_seon",
                "sfp_fullcontact", "sfp_rocketreach", "sfp_sociallinks", "sfp_c99",                   # who owns it
                "sfp_tiktok_osint", "sfp_youtube",
                "sfp_whoisfreaks", "sfp_viewdns", "sfp_zetalytics", "sfp_securitytrails",             # domains it registered
                "sfp_whoisology", "sfp_whoxy",
            ],
            exclude_traits=["unreliable"],
            max_threads=3,
            timeout_minutes=20,
            tags=["email", "osint"],
        ))

        self.register(ScanProfile(
            name="person-name",
            display_name="Person Name Intelligence",
            description=(
                "Account, registry and leak-mention lookups for a person-name target. Only a handful of modules in the "
                "whole catalog read a name directly and need no key, so the name's real yield comes from what they "
                "find: the usernames checked across 500+ sites are looked up on GitHub, Keybase, Venmo and "
                "Wikipedia, and the profiles found are followed. People-search modules ("
                "whoisfreaks, sociallinks and others) join automatically once their API key is saved on the Modules page."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_modules=[
                "sfp_accounts",   # checks the name as a username across 500+ sites
                "sfp_arin",       # ARIN registry contact-information lookup
                "sfp_wikileaks",  # search Wikileaks for mentions
                # follow-on: the usernames and profile URLs found above
                "sfp_github", "sfp_keybase", "sfp_venmo", "sfp_wikipediaedits", "sfp_hudsonrock",
                "sfp_slideshare", "sfp_myspace",
                "sfp_tool_maigret",  # the usernames found, looked up on up to 11,000 sites (person scans only)
                "sfp_ahmia", "sfp_torch", "sfp_onionsearch",  # dark-web search for the name (through Tor; needs Settings > Tor on)
                "sfp_searxng",             # web search for the name, through YOUR SearXNG (off until set up in Settings > Web Search)
                "sfp_socialprofiles",      # the name on Facebook and LinkedIn, through the same SearXNG
                "sfp_sec_edgar", "sfp_brokercheck",  # the name in two US registers: SEC filers, FINRA brokers
            ],
            optional_modules=[
                "sfp_tiktok_osint", "sfp_whoisfreaks", "sfp_sociallinks", "sfp_c99", "sfp_youtube",
            ],
            exclude_traits=["unreliable"],
            max_threads=3,
            timeout_minutes=15,
            tags=["name", "osint"],
        ))

        self.register(ScanProfile(
            name="dark-web",
            display_name="Dark Web Scan",
            description=(
                "Search dark web / Tor hidden services for mentions "
                "of the target. Uses the Tor setting (Settings > Tor)."
            ),
            category=ProfileCategory.DARKWEB,
            include_traits=["tor"],
            # Intelligence X searches the dark web, paste sites and leaks; it joins once its key is saved
            optional_modules=["sfp_intelx"],
            max_threads=2,
            tags=["darkweb", "tor", "deep-web"],
        ))

        self.register(ScanProfile(
            name="infrastructure",
            display_name="Infrastructure Analysis",
            description=(
                "The DNS and passive DNS modules: names, records, resolution history and the hosts and providers "
                "they point at. It does not scan ports or read certificates; use Network Service Test for those."
            ),
            category=ProfileCategory.INFRASTRUCTURE,
            include_categories=["DNS", "Passive DNS"],
            required_event_types=[
                "IP_ADDRESS",
                "INTERNET_NAME",
                "TCP_PORT_OPEN",
                "NETBLOCK_OWNER",
                "BGP_AS_OWNER",
                "SSL_CERTIFICATE_ISSUED",
                "PROVIDER_DNS",
                "PROVIDER_HOSTING",
            ],
            exclude_traits=["tor", "unreliable"],
            tags=["infrastructure", "dns", "network"],
        ))

        self.register(ScanProfile(
            name="api-powered",
            display_name="API-Powered Scan",
            description=(
                "Only modules requiring API keys — comprehensive "
                "results from premium data sources."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_traits=["keyed"],
            # Its key is optional (website breaches are free to list), so the trait does not pick it; with a key saved
            # it is one of the premium sources this profile is for
            optional_modules=["sfp_haveibeenpwned"],
            exclude_traits=["tor", "unreliable"],
            tags=["api", "premium", "comprehensive"],
        ))

        self.register(ScanProfile(
            name="minimal",
            display_name="Minimal Scan",
            description=(
                "Bare minimum modules for quick validation. "
                "DNS resolution and basic web checks only."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_modules=[
                "sfp_dnsresolve",
                "sfp_spider",
                "sfp_webframework",
            ],
            max_threads=2,
            timeout_minutes=10,
            tags=["minimal", "quick", "test"],
        ))

        self.register(ScanProfile(
            name="investigate",
            display_name="Investigation Mode",
            description=(
                "Every module except the unreliable ones, including the Tor and dark-web searches and every invasive "
                "tool, so it asks for authorisation. Modules that need an API key join once their key is saved."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            select_all=True,
            exclude_traits=["unreliable"],
            tags=["investigate", "targeted", "deep"],
        ))

        self.register(ScanProfile(
            name="tools-only",
            display_name="External Tools Only",
            description=(
                "Run all external recon tools against the target. "
                "Includes both pre-installed tools (nmap, nuclei, "
                "testssl.sh, whatweb, dnstwist, etc.) and active "
                "scan tools (httpx, subfinder, dnsx, naabu, "
                "gobuster, katana, nikto, gitleaks, and more). "
                "Requires the active scan worker container."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_traits=["tool"],
            include_modules=[
                # ── Pre-installed base-image tools ──
                "sfp_tool_dnstwist",
                "sfp_tool_gobuster",
                "sfp_tool_nbtscan",
                "sfp_tool_onesixtyone",
                "sfp_tool_snallygaster",
                "sfp_tool_testsslsh",
                "sfp_tool_trufflehog",
                "sfp_tool_wafw00f",
                "sfp_tool_whatweb",
                # ── Pre-existing modules (no tool_ prefix) ──
                "sfp_httpx",
                "sfp_nuclei",
                "sfp_subfinder",
                # ── Active worker DNS & subdomain tools ──
                "sfp_tool_dnsx",
                "sfp_tool_massdns",
                # ── Active worker URL / crawling tools ──
                "sfp_tool_gau",
                "sfp_tool_katana",
                # ── Active worker fuzzing / parameter tools ──
                "sfp_tool_ffuf",
                "sfp_tool_arjun",
                # ── Active worker screenshots ──
                "sfp_tool_gowitness",
                # ── Active worker vulnerability scanning ──
                "sfp_tool_nikto",
                "sfp_tool_dalfox",
                "sfp_cve_kev_epss",    # which of the CVEs the tools report are being exploited
                # ── Active worker secret analysis ──
                "sfp_tool_gitleaks",
                # ── Active worker port scanning ──
                "sfp_tool_naabu",
                "sfp_tool_masscan",
                # ── Active worker SSL/TLS ──
                "sfp_tool_tlsx",
                "sfp_tool_sslyze",
                "sfp_tool_sslscan",
                # ── Core helpers (DNS resolution to feed tools) ──
                "sfp_dnsresolve",
                "sfp_spider",
            ],
            module_options={"sfp_tool_nbtscan": {"nbtscan_path": "/usr/bin/nbtscan"},
                            "sfp_tool_nikto": dict(NIKTO_COVERAGE),
                            "sfp_nuclei": dict(NUCLEI_PINS),
                            "sfp_tool_naabu": dict(NAABU_COVERAGE),
                            # pinned: an older saved copy of the global settings holds stable=True and 180 s, which made
                            # every arjun run time out (a normal run takes about 20 seconds)
                            "sfp_tool_arjun": {"stable": False, "run_timeout": 300}},
            exclude_traits=["unreliable"],
            max_threads=4,
            timeout_minutes=240,
            tags=["tools", "active", "recon", "external", "comprehensive"],
        ))

        # ── Web application test (added 2026-11-16) ─────────────────────────────────────────────────────────────────────
        # Active testing of one web application: crawl it, find its parameters and hidden paths, then test them for
        # injection, cross-site scripting and known weaknesses. Nothing here is passive, so the profile refuses to start
        # unless the request says the person is authorised to test the target, and the scope guard is set to ENFORCE
        # (the other profiles only log): the active modules may contact the target's own hosts and nothing else.
        # Not included on purpose: SQL-injection tools and exploit frameworks (each needs its own review of where its
        # code comes from before it is shipped).
        self.register(ScanProfile(
            name="web-app-test",
            display_name="Web Application Test",
            description=(
                "ACTIVE testing of one web application: it crawls the site, finds its parameters and hidden paths, "
                "and tests them for cross-site scripting, SQL injection (detection only), server-side request forgery (only where the answer shows it), "
                "known vulnerabilities, misconfigurations and weak TLS. "
                "Only for a target you are authorised to test: the scan will not start until you confirm that. "
                "The scope guard is enforced, so the active tools contact the target's own hosts and nothing else."
            ),
            category=ProfileCategory.VULNERABILITY,
            include_modules=[
                "sfp_dnsresolve", "sfp_spider", "sfp_httpx",                                   # find and crawl the application
                "sfp_tool_whatweb", "sfp_tool_wafw00f", "sfp_tool_gowitness",                   # fingerprint, WAF, screenshots
                "sfp_tool_katana", "sfp_tool_ffuf", "sfp_tool_arjun",                           # crawl, hidden paths, parameters
                "sfp_tool_dalfox", "sfp_tool_sqlmap", "sfp_tool_nikto", "sfp_nuclei", "sfp_tool_snallygaster",  # test for weaknesses
                "sfp_sslcert", "sfp_tool_sslyze", "sfp_tool_testsslsh",                         # TLS
                "sfp_cve_by_version",                                                           # known CVEs for versions seen or declared
                "sfp_cve_kev_epss",                                                         # which of them attackers use
                "sfp_ipapico", "sfp_ipinfo",            # where the application is hosted, for the GeoMap (ipinfo once its key is saved)
            ],
            option_overrides={"_scope_guard_mode": "enforce"},
            # nuclei's cheap first pass, widened for application testing: API and GraphQL exposure (introspection,
            # swagger/openapi documents), CORS and JWT weaknesses, open redirects and CRLF injection, CMS checks
            # (Joomla, Drupal, Magento; WordPress and other CMSs are picked by the automatic pass once detected),
            # exposed files and misconfigurations, and server-side request forgery (ssrf). nuclei runs without a callback
            # server (-ni), so only the ssrf templates that see the flaw in the answer itself run; blind SSRF is not tested.
            # The default exclusion of dos, fuzz and intrusive templates stays,
            # and default-login (credential guessing) is not included: this profile detects, it does not try logins.
            module_options={"sfp_tool_nikto": dict(NIKTO_COVERAGE),
                            "sfp_tool_naabu": dict(NAABU_COVERAGE),
                            "sfp_nuclei": {**NUCLEI_PINS, "baseline_tags": (
                "ssl,graphql,swagger,openapi,api,cors,jwt,redirect,crlf,joomla,drupal,magento,exposure,misconfig,ssrf")},
                            # pinned: an older saved copy of the global settings holds stable=True and 180 s, which made
                            # every arjun run time out (a normal run takes about 20 seconds)
                            "sfp_tool_arjun": {"stable": False, "run_timeout": 300}},
            exclude_traits=["tor", "unreliable"],
            requires_authorisation=True,
            max_threads=2,
            timeout_minutes=240,
            tags=["web", "dast", "active", "authorised-only"],
        ))

        # ── Network service test (added 2026-11-19, opt-in, authorised targets only) ──────────────────────────────
        self.register(ScanProfile(
            name="network-service-test",
            display_name="Network Service Test",
            description=(
                "ACTIVE, read-only checks of the network services on one host: open ports and service versions, "
                "and what SSH, FTP, SMB, mail, remote access, database, LDAP, DNS, HTTP and SNMP services reveal about "
                "themselves (weak algorithms, anonymous access, missing signing, open resolvers), plus TLS strength. "
                "It never tries logins, runs exploits, fuzzes or tests denial of service. Only for a target you are "
                "authorised to test: the scan will not start until you confirm that. The scope guard is enforced, "
                "so the tools contact the target's own addresses and nothing else."
            ),
            category=ProfileCategory.VULNERABILITY,
            include_modules=[
                "sfp_dnsresolve",
                "sfp_nmap", "sfp_tool_naabu",                                      # ports, service versions, curated checks
                "sfp_cve_kev_epss",                                            # which CVEs found are exploited
                "sfp_tool_nbtscan",                                                # NetBIOS names
                "sfp_tool_tlsx", "sfp_tool_sslscan", "sfp_tool_sslyze", "sfp_tool_testsslsh",   # TLS
            ],
            option_overrides={"_scope_guard_mode": "enforce"},
            module_options={"sfp_tool_naabu": dict(NAABU_COVERAGE),
                            "sfp_nmap": {"service_checks": True, "service_detection": True,
                                         "port_range": "--top-ports 1000"},
                            "sfp_tool_nbtscan": {"nbtscan_path": "/usr/bin/nbtscan"}},
            exclude_traits=["tor", "unreliable"],
            disable_expansion=True,
            requires_authorisation=True,
            max_threads=2,
            timeout_minutes=240,
            tags=["network", "active", "authorised-only"],
        ))

        # ── Search by IP address and by ASN (added 2026-11-16, docs/design/scope-guard.md) ─────────────────────────
        # The scope guard keeps the active modules on the address itself and on names that resolve to it. These two
        # profiles also stop the scan from expanding to neighbours, which is what an IP scan under "Full Footprint"
        # did: it followed 947 netblock owners and harvested the contact details of 82 unrelated people.
        self.register(ScanProfile(
            name="ip-address",
            display_name="IP Address Intelligence",
            description=(
                "Ownership, network, reputation, open ports and services, TLS and web fingerprints and known "
                "weaknesses for ONE address (an IPv4 or IPv6 address, or a netblock you own). Active tools stay on the "
                "address and on names that resolve to it; neighbouring netblocks and subnets are not followed. "
                "Reputation, ownership and passive-DNS lookups that need no key run always; the keyed ones "
                "(Shodan, GreyNoise, AbuseIPDB, VirusTotal and others) join once their API key is saved on the "
                "Modules page."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_modules=[
                # ownership and network
                "sfp_dnsresolve", "sfp_countryname", "sfp_ipapico_modern", "sfp_hosting", "sfp_ripe", "sfp_whois",
                "sfp_internetdb",          # ports, hostnames and known CVEs from Shodan's free InternetDB
                "sfp_cve_kev_epss",    # which of the CVEs found are being exploited (CISA KEV, EPSS)
                "sfp_phishstats",          # phishing pages hosted on the address
                # reputation: blocklists, threat feeds, Tor exit nodes
                "sfp_blocklistde", "sfp_c2intelfeeds", "sfp_cinsscore",
                "sfp_customfeed",          # IPsum by default, or the feed set in its url option
                "sfp_dronebl", "sfp_emergingthreats", "sfp_fortinet", "sfp_greensnow", "sfp_isc", "sfp_maltiverse",
                "sfp_monosans", "sfp_spamcop", "sfp_spamhaus", "sfp_stopforumspam", "sfp_torexits",
                "sfp_uceprotect", "sfp_voipbl", "sfp_vxvault", "sfp_zoneh",
                # names seen on the address (data only: never contacted unless they resolve to it)
                "sfp_rapiddns", "sfp_hackertarget", "sfp_mnemonic",
                # active, held to the address by the scope guard
                "sfp_nmap", "sfp_tool_naabu", "sfp_httpx", "sfp_spider", "sfp_tool_whatweb", "sfp_tool_wafw00f",
                "sfp_sslcert", "sfp_tool_tlsx", "sfp_tool_sslscan", "sfp_tool_testsslsh", "sfp_nuclei",
                "sfp_tool_nikto", "sfp_tool_snallygaster", "sfp_intfiles", "sfp_filemeta",
                # FortiGate, Cisco ASA / FTD and IOS XE recognised in the results, with CISA's exploited flaws (passive)
                "sfp_edge_gateway",
                # Ollama, model APIs, Open WebUI, Langflow, MCP and others in the results, with CISA's exploited flaws
                "sfp_ai_exposure",
                # reading what the address's own web server says
                "sfp_webserver", "sfp_webframework", "sfp_pageinfo", "sfp_email", "sfp_company",
            ],
            optional_modules=[
                # abuse.ch and ThreatFox need a (free) abuse.ch Auth-Key since 2026: keyed, so they join once it is saved
                "sfp_abusech", "sfp_threatfox",
                "sfp_shodan", "sfp_censys", "sfp_greynoise", "sfp_abuseipdb", "sfp_virustotal", "sfp_alienvault",
                "sfp_ipinfo_modern", "sfp_onyphe", "sfp_binaryedge", "sfp_netlas", "sfp_zoomeye",
                "sfp_fofa", "sfp_ipqualityscore", "sfp_pulsedive", "sfp_securitytrails", "sfp_spur", "sfp_xforce",
                "sfp_hybrid_analysis", "sfp_leakix", "sfp_googlewebrisk", "sfp_scamalytics",
            ],
            exclude_traits=["unreliable", "tor"],
            module_options={"sfp_tool_nikto": dict(NIKTO_COVERAGE),
                            "sfp_tool_naabu": dict(NAABU_COVERAGE),
                            "sfp_nuclei": dict(NUCLEI_PINS)},
            disable_expansion=True,
            max_threads=4,
            timeout_minutes=60,
            tags=["ip", "network", "recon"],
        ))

        self.register(ScanProfile(
            name="asn",
            display_name="ASN Intelligence",
            description=(
                "Who operates an autonomous system and what it announces: registry ownership, contacts and country, "
                "and whether its announced netblocks appear on public reputation and blocklist feeds (matched "
                "against downloaded feeds, not by querying each address). No active contact with any address: "
                "scanning an ASN's address space "
                "needs the explicit \"active contact authorised for this ASN\" setting, a per-scan decision, and "
                "even then stays within a hard address cap. No ASN has been tested live; see "
                "docs/design/scope-guard.md."
            ),
            category=ProfileCategory.RECONNAISSANCE,
            include_modules=[
                "sfp_ripe", "sfp_whois", "sfp_company", "sfp_countryname", "sfp_email",
                *ASN_FEED_MODULES,
            ],
            # abuse.ch (URLhaus and Feodo Tracker) matches the same way, but needs its free Auth-Key
            optional_modules=["sfp_abusech"],
            exclude_traits=["unreliable", "tor", "invasive", "tool"],
            disable_expansion=True,
            # The target of an ASN scan is the AS itself, so listing the netblocks that AS announces is the scan, not a
            # wander to someone else's network, and checking those netblocks against the reputation feeds is the
            # point of it ("does this AS host abuse?"). Every other expansion stays off.
            module_options={"sfp_ripe": {"expandasnetblocks": True},
                            **{m: {"checknetblocks": True} for m in (*ASN_FEED_MODULES, "sfp_abusech")}},
            max_threads=2,
            timeout_minutes=30,
            tags=["asn", "registry", "passive"],
        ))

    # ------------------------------------------------------------------
    # CRUD
    # ------------------------------------------------------------------

    def register(self, profile: ScanProfile) -> None:
        """Register or update a profile."""
        self._profiles[profile.name] = profile

    def get(self, name: str) -> ScanProfile | None:
        """Get a profile by name."""
        return self._profiles.get(name)

    def delete(self, name: str) -> bool:
        """Delete a profile. Returns True if found."""
        return self._profiles.pop(name, None) is not None

    def list_profiles(self, category: ProfileCategory | None = None
                      ) -> list[ScanProfile]:
        """List all profiles, optionally filtered by category."""
        profiles = self._profiles.values()
        if category:
            profiles = [p for p in profiles
                        if p.category == category]
        return sorted(profiles, key=lambda p: p.name)

    def list_names(self) -> list[str]:
        """List all profile names."""
        return sorted(self._profiles.keys())

    # ------------------------------------------------------------------
    # Import / Export
    # ------------------------------------------------------------------

    def save_to_file(self, name: str, filepath: str) -> bool:
        """Save a profile to a JSON file."""
        profile = self.get(name)
        if not profile:
            return False

        try:
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(profile.to_dict(), f, indent=2)
            return True
        except (TypeError, OSError) as e:
            log.error("Failed to save profile %s: %s", name, e)
            return False

    def load_from_file(self, filepath: str) -> ScanProfile | None:
        """Load a profile from a JSON file."""
        try:
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            profile = ScanProfile.from_dict(data)
            self.register(profile)
            return profile
        except (json.JSONDecodeError, OSError, ValueError) as e:
            log.error("Failed to load profile from %s: %s",
                      filepath, e)
            return None

    def load_directory(self, dir_path: str) -> int:
        """Load all .json profile files from a directory.

        Returns number of profiles loaded.
        """
        if not os.path.isdir(dir_path):
            return 0

        count = 0
        for filename in os.listdir(dir_path):
            if filename.endswith(".json"):
                filepath = os.path.join(dir_path, filename)
                if self.load_from_file(filepath):
                    count += 1

        log.info("Loaded %d profiles from %s", count, dir_path)
        return count

    def export_all(self) -> list[dict]:
        """Export all profiles as dicts."""
        return [p.to_dict() for p in self.list_profiles()]


# ---------------------------------------------------------------------------
# Module-level convenience
# ---------------------------------------------------------------------------

_manager: ProfileManager | None = None


def get_profile_manager() -> ProfileManager:
    """Get or create the global ProfileManager singleton."""
    global _manager
    if _manager is None:
        _manager = ProfileManager()
    return _manager
