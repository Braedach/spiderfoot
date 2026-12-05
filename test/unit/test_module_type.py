"""The module type (docs/modules/classification.md, section 3): fixed fields, fixed values, checked when built."""
from __future__ import annotations

import ast
import glob
import os

import pytest

from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, ModuleTypeError, Network, Reach, ReachOut, Reliability, Results,
    Service, Speed, apply_to_meta, traits,
)

SHODAN_LIKE = dict(
    category=Category.SEARCH_ENGINES, contacts={Contact.THIRD_PARTY}, reach=Reach.PUBLIC, invasive=False,
    key=Key(KeyNeed.REQUIRED, ("api_key",)), speed=Speed.NORMAL, network=Network.DIRECT,
    reliability=Reliability.NORMAL, results=Results.GENERAL,
    service=Service("Example Search", "https://search.example.com/", ReachOut.ONE, Cost.FREE_WITH_KEY),
)


def make(**changes):
    return ModuleType(**{**SHODAN_LIKE, **changes})


# ------------------------------------------------------------------------------------------------ valid types


def test_a_complete_declaration_is_accepted_and_contacts_become_a_frozenset():
    mt = make()
    assert mt.contacts == frozenset({Contact.THIRD_PARTY}) and mt.kind == "Passive"


def test_kind_is_worked_out_from_the_type():
    assert make(contacts={Contact.TARGET}, service=None).kind == "Active"
    assert make(contacts={Contact.TARGET}, service=None, invasive=True).kind == "Invasive"
    assert make(category=Category.STORAGE, contacts={Contact.NONE}, service=None).kind == "Storage"
    assert make(contacts=[Contact.TARGET, Contact.THIRD_PARTY]).contacts_target


# ------------------------------------------------------------------------------------------------ rejected


@pytest.mark.parametrize("changes", [
    {"category": "Search Engines"},             # a string, not the enumeration
    {"reach": "public"},
    {"speed": "slow"},
    {"network": "tor"},
    {"reliability": "errorprone"},
    {"results": "general"},
    {"invasive": "no"},
    {"contacts": set()},
    {"contacts": "third_party"},
    {"contacts": {"third_party"}},
    {"contacts": {Contact.NONE, Contact.TARGET}},
    {"key": "api_key"},
], ids=lambda c: next(iter(c)))
def test_a_wrong_value_fails_when_the_type_is_built(changes):
    with pytest.raises(ModuleTypeError):
        make(**changes)


def test_a_missing_field_fails():
    fields = dict(SHODAN_LIKE)
    del fields["reach"]
    with pytest.raises(TypeError):
        ModuleType(**fields)


def test_contradictions_fail():
    with pytest.raises(ModuleTypeError, match="invasive"):
        make(invasive=True)                                          # invasive but never contacts the target
    with pytest.raises(ModuleTypeError, match="service"):
        make(service=None)                                           # third party with no service named
    with pytest.raises(ModuleTypeError, match="service"):
        make(contacts={Contact.TARGET})                              # a service but no third party
    with pytest.raises(ModuleTypeError, match="Storage"):
        make(category=Category.STORAGE)                              # storage contacts nothing


def test_a_key_names_the_option_that_holds_it():
    with pytest.raises(ModuleTypeError):
        Key(KeyNeed.REQUIRED)
    with pytest.raises(ModuleTypeError):
        Key(KeyNeed.NONE, ("api_key",))
    with pytest.raises(ModuleTypeError):
        Key("required", ("api_key",))
    assert Key(KeyNeed.OPTIONAL, ("api_key", "api_secret")).options == ("api_key", "api_secret")


def test_a_service_has_a_name_a_web_address_and_fixed_values():
    with pytest.raises(ModuleTypeError):
        Service("", "https://example.com/")
    with pytest.raises(ModuleTypeError):
        Service("Example", "example.com")
    with pytest.raises(ModuleTypeError):
        Service("Example", "https://example.com/", cost="paid")
    with pytest.raises(ModuleTypeError):
        Service("Example", "https://example.com/", reach_out="many")


def test_there_are_the_eleven_categories_and_storage():
    assert len(Category) == 12 and Category.STORAGE.value == "Storage"


# ------------------------------------------------------------------------------------------------ meta and traits


def test_meta_keeps_only_description_and_fills_the_data_source():
    meta = apply_to_meta(make(speed=Speed.SLOW), {
        "name": "Example", "summary": "Looks things up.", "flags": ["apikey"], "useCases": ["Footprint"],
        "categories": ["DNS"], "group": ["Passive"], "labels": ["slow"],
        "dataSource": {"references": ["https://search.example.com/docs"]}})
    assert meta == {"name": "Example", "summary": "Looks things up.",
                    "dataSource": {"references": ["https://search.example.com/docs"],
                                   "website": "https://search.example.com/", "model": "FREE_AUTH_LIMITED"}}


def test_a_modules_own_data_source_values_are_kept():
    meta = apply_to_meta(make(), {"name": "x", "dataSource": {"website": "https://old.example.com/",
                                                               "model": "FREE_AUTH_UNLIMITED"}})
    assert meta["dataSource"] == {"website": "https://old.example.com/", "model": "FREE_AUTH_UNLIMITED"}


def test_the_traits_of_a_tool_that_probes_the_target():
    mt = make(contacts={Contact.TARGET}, service=None, invasive=True, tool="nmap", key=Key(),
              reliability=Reliability.UNRELIABLE, network=Network.TOR)
    assert traits(mt) == {"active", "invasive", "tool", "unreliable", "tor"}
    assert "dataSource" not in apply_to_meta(mt, {"name": "Nmap"})


def test_an_optional_key_is_not_keyed():
    assert "keyed" in traits(make())
    assert traits(make(key=Key(KeyNeed.OPTIONAL, ("api_key",)))) >= {"key_optional"}
    assert "keyed" not in traits(make(key=Key(KeyNeed.OPTIONAL, ("api_key",))))


def test_meta_refuses_anything_but_a_module_type():
    with pytest.raises(ModuleTypeError):
        apply_to_meta({"flags": []}, {"name": "x"})


# ------------------------------------------------------------------------------------------------ every module


MODULES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "modules")


# Test fixtures that live in modules/ but are not scan modules
NOT_TYPED = {"sfp_example"}


def _declares_module_type(path: str) -> bool:
    tree = ast.parse(open(path, encoding="utf-8").read())
    return any(isinstance(n, (ast.Assign, ast.AnnAssign)) and any(
        isinstance(t, ast.Name) and t.id == "module_type" for t in (n.targets if isinstance(n, ast.Assign) else [n.target]))
        for cls in ast.walk(tree) if isinstance(cls, ast.ClassDef) for n in cls.body)


def test_every_module_that_declares_a_type_declares_a_valid_one():
    """Every module declares a valid type (plan step 3)."""
    import importlib.util

    for path in sorted(glob.glob(os.path.join(MODULES_DIR, "sfp_*.py"))):
        name = os.path.basename(path)[:-3]
        if name in NOT_TYPED:
            continue
        assert _declares_module_type(path), f"{name} declares no module_type (docs/modules/classification.md, section 7)"
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)                 # a bad declaration raises here
        assert isinstance(getattr(getattr(mod, name), "module_type"), ModuleType), name
