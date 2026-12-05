"""Profile audit (2026-12-02): each profile must only run what its name promises.

- A module that contacts the hosts in its events (scope_policy.active_modules(), from the declared types) must not carry the "Passive" use case,
  or "Passive Only" runs it. sfp_cloudfront and sfp_intfiles did.
- A profile that runs invasive modules must require the authorisation confirmation and enforce the scope guard, unless
  the owner has accepted it (listed below).
"""
import glob
import importlib
import os

import pytest

from spiderfoot.scan.scan_profile import get_profile_manager
from spiderfoot.scan.scope_policy import active_modules

ACTIVE_MODULES = active_modules()

# Profiles that run invasive tools without the confirmation. The owner decided to keep them so (2026-12-02); see
# the profile-audit PR. Domain (full-footprint) and IP Address are the New Scan defaults.
# Accepted by the owner on 2026-12-02: these profiles run invasive tools without the confirmation, by design.
OWNER_ACCEPTED_WITHOUT_CONFIRMATION = {"full-footprint", "investigate", "ip-address", "tools-only"}


def _modules():
    out = {}
    for f in sorted(glob.glob(os.path.join(os.path.dirname(__file__), "..", "..", "modules", "sfp_*.py"))):
        name = os.path.basename(f)[:-3]
        cls = getattr(importlib.import_module("modules." + name), name)
        meta = getattr(cls, "meta", {}) or {}
        out[name] = {"meta": meta, "opts": dict(getattr(cls, "opts", {}) or {}), "labels": meta.get("flags", []),
                     "flags": meta.get("flags", []), "cats": meta.get("categories", [])}
    return out


MODULES = _modules()


@pytest.mark.parametrize("name", sorted(ACTIVE_MODULES))
def test_active_modules_are_not_passive(name):
    if name in MODULES:
        from spiderfoot.module_type import traits, type_of
        assert "passive" not in traits(type_of(name)), f"{name} contacts hosts"


def test_passive_only_runs_no_active_module():
    p = get_profile_manager().get("passive-only")
    resolved = p.resolve_modules(MODULES, set(MODULES))
    assert not (set(resolved) & ACTIVE_MODULES), sorted(set(resolved) & ACTIVE_MODULES)


def test_profiles_with_invasive_tools_require_authorisation():
    invasive = {n for n, v in MODULES.items() if "invasive" in (v["flags"] or [])}
    for p in get_profile_manager().list_profiles():
        if p.name in OWNER_ACCEPTED_WITHOUT_CONFIRMATION:
            continue
        resolved = set(p.resolve_modules(MODULES, set(MODULES)))
        if resolved & invasive:
            assert getattr(p, "requires_authorisation", False), f"{p.name} runs {sorted(resolved & invasive)}"
            assert p.option_overrides.get("_scope_guard_mode") == "enforce", p.name


def _reachable(profile_name, target_types):
    """Modules of a profile that can receive at least one event, starting from the target types."""
    p = get_profile_manager().get(profile_name)
    resolved = p.resolve_modules(MODULES, set(MODULES))
    classes = {}
    for n in resolved:
        cls = getattr(importlib.import_module("modules." + n), n)()
        classes[n] = (set(cls.watchedEvents()), set(cls.producedEvents()))
    avail, reached, changed = set(target_types) | {"ROOT"}, set(), True
    while changed:
        changed = False
        for n, (w, prod) in classes.items():
            if n not in reached and ("*" in w or w & avail):
                reached.add(n)
                avail |= prod
                changed = True
    return set(resolved), reached


@pytest.mark.parametrize("profile", ["social-media", "quick-recon"])
def test_every_module_can_fire_on_a_domain(profile):
    """Social Media Discovery (19 of 38) and Quick Reconnaissance (8) had modules that could never run on a domain."""
    resolved, reached = _reachable(profile, ["INTERNET_NAME"])
    assert resolved - reached == set(), sorted(resolved - reached)
