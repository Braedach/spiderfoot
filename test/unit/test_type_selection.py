"""Step 6 of docs/modules/classification.md: traits, and the planner built from the declared types."""
from __future__ import annotations

import os

from spiderfoot.ai.scan_config import AIScanConfigurator, module_catalog
from spiderfoot.module_type import TRAITS, declared_types, traits

MODULES = os.path.join(os.path.dirname(__file__), "..", "..", "modules")


def test_every_trait_of_every_module_is_a_known_trait():
    for name, mt in declared_types().items():
        assert traits(mt) <= set(TRAITS), name


def test_every_module_is_exactly_one_of_passive_active_or_storage():
    for name, mt in declared_types().items():
        assert len(traits(mt) & {"passive", "active", "storage"}) == 1, name


def test_the_traits_follow_the_type():
    types = declared_types()
    assert {"active", "invasive", "tool"} <= traits(types["sfp_nmap"])
    assert "storage" in traits(types["sfp__stor_db"])
    assert "keyed" in traits(types["sfp_shodan"])
    assert traits(None) == frozenset()


def test_the_planner_catalogue_is_built_from_the_types_without_value_scores():
    catalogue = module_catalog()
    types = declared_types()
    assert len(catalogue) > 200
    for name, entry in catalogue.items():
        assert os.path.exists(os.path.join(MODULES, f"{name}.py")), name
        assert not any(k.startswith("value_") for k in entry), name
        assert entry["invasive"] == types[name].invasive
        assert "storage" not in traits(types[name]) and "unreliable" not in traits(types[name])


def test_a_recon_plan_runs_no_invasive_or_tor_module():
    rec = AIScanConfigurator().recommend("example.com", "domain", "recon")
    catalogue = module_catalog()
    assert rec.module_count > 0
    for m in rec.modules:
        assert not catalogue[m["module"]]["invasive"] and not catalogue[m["module"]]["tor"], m["module"]


def test_a_vulnerability_plan_runs_invasive_modules_and_warns():
    rec = AIScanConfigurator().recommend("example.com", "domain", "vulnerability")
    assert any(module_catalog()[m["module"]]["invasive"] for m in rec.modules)
    assert any("invasive module" in w for w in rec.warnings)


def test_high_stealth_is_passive_only():
    rec = AIScanConfigurator().recommend("example.com", "domain", "full_audit", "high")
    assert all(module_catalog()[m["module"]]["passive"] for m in rec.modules)
