"""Profile audit (2026-12-02): each profile must only run what its name promises.

- A module that contacts the hosts in its events (scope_policy.ACTIVE_MODULES) must not carry the "Passive" use case,
  or "Passive Only" runs it. sfp_cloudfront and sfp_intfiles did.
- A profile that runs invasive modules must require the authorisation confirmation and enforce the scope guard, unless
  it is listed below as waiting for the owner's decision (so it cannot be forgotten).
"""
import glob
import importlib
import os

import pytest

from spiderfoot.scan.scan_profile import get_profile_manager
from spiderfoot.scan.scope_policy import ACTIVE_MODULES

# Profiles that run invasive tools without the confirmation today. Each is an open decision for the owner, recorded in
# the profile-audit PR: Domain (full-footprint) and IP Address are the New Scan defaults.
PENDING_OWNER_DECISION = {"full-footprint", "investigate", "ip-address", "tools-only"}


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
        assert "Passive" not in (MODULES[name]["meta"].get("useCases") or []), f"{name} contacts hosts"


def test_passive_only_runs_no_active_module():
    p = get_profile_manager().get("passive-only")
    resolved = p.resolve_modules(MODULES, set(MODULES))
    assert not (set(resolved) & ACTIVE_MODULES), sorted(set(resolved) & ACTIVE_MODULES)


def test_profiles_with_invasive_tools_require_authorisation():
    invasive = {n for n, v in MODULES.items() if "invasive" in (v["flags"] or [])}
    for p in get_profile_manager().list_profiles():
        if p.name in PENDING_OWNER_DECISION:
            continue
        resolved = set(p.resolve_modules(MODULES, set(MODULES)))
        if resolved & invasive:
            assert getattr(p, "requires_authorisation", False), f"{p.name} runs {sorted(resolved & invasive)}"
            assert p.option_overrides.get("_scope_guard_mode") == "enforce", p.name
