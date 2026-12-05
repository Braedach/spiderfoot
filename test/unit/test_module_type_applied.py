"""Plan step 3: every module's meta comes from its type, and the hand-kept lists equal the queries that replace them.

docs/modules/classification.md (section 5) and classification-review.md hold the approved differences listed here.
"""
from __future__ import annotations

import importlib.util
import os

import pytest

from spiderfoot.agents import hit_scoring as hs
from spiderfoot.agents import report_digest as rd
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
    apply_to_meta,
)
from spiderfoot.scan.scope_policy import ACTIVE_MODULES, IDENTITY_MODULES, PERSON_TARGETS

MODULES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "modules")

# Approved in the review (decisions D and I): they reach the target but are not on the active list yet (step 4 moves
# the list to the type, and the scope guard then gates them too)
NEW_ACTIVE = {"sfp_binstring", "sfp_crossref", "sfp_dnsbrute", "sfp_dnscommonsrv", "sfp_dnsneighbor", "sfp_tool_dnsx",
              "sfp_tool_massdns"}
# Approved in the review (decision G): an identifier check's answer is a record about the person, so the report adds it
NEW_RECORDS = {"sfp_myspace"}


def _classes() -> dict[str, type]:
    out = {}
    for f in sorted(os.listdir(MODULES_DIR)):
        if not (f.startswith("sfp_") and f.endswith(".py")) or f == "sfp_example.py":
            continue
        name = f[:-3]
        spec = importlib.util.spec_from_file_location(name, os.path.join(MODULES_DIR, f))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out[name] = getattr(mod, name)
    return out


@pytest.fixture(scope="module")
def classes():
    return _classes()


def _where(classes, test) -> set[str]:
    return {n for n, c in classes.items() if test(c.module_type)}


def _many(t: ModuleType) -> bool:
    return t.service is not None and t.service.reach_out is ReachOut.MANY


def test_meta_classification_comes_from_the_type(classes):
    for name, cls in classes.items():
        meta = cls.meta
        assert meta["categories"] == [cls.module_type.category.value], name
        assert not {"group", "labels"} & set(meta), name
        assert ("Passive" in meta["useCases"]) == (cls.module_type.category is not Category.STORAGE
                                                   and not cls.module_type.contacts_target), name


def test_the_active_list_is_the_modules_that_contact_the_target(classes):
    assert _where(classes, lambda t: t.contacts_target) == ACTIVE_MODULES | NEW_ACTIVE


def test_every_invasive_module_contacts_the_target_and_is_on_the_active_list(classes):
    assert _where(classes, lambda t: t.invasive) <= ACTIVE_MODULES


def test_the_identity_list_is_many_site_modules_that_take_a_person(classes):
    assert {n for n, c in classes.items() if _many(c.module_type)
            and set(c().watchedEvents()) & PERSON_TARGETS} == IDENTITY_MODULES


def test_the_report_lists_are_the_results_field(classes):
    assert _where(classes, lambda t: t.results is not Results.GENERAL) == rd.RECORD_MODULES | NEW_RECORDS
    assert _where(classes, lambda t: t.results is Results.IDENTIFIER_CHECK) == (
        hs.IDENTIFIER_CHECKS | hs.PHONE_IDENTIFIER_CHECKS)
    assert _where(classes, lambda t: t.results is not Results.GENERAL and _many(t)) == hs.RECORD_MODULES


def test_a_key_option_is_a_real_option_of_the_module(classes):
    for name, cls in classes.items():
        for opt in cls.module_type.key.options:
            assert opt in cls.opts, f"{name}: key option {opt} is not one of its options"


def test_a_tool_module_names_its_program(classes):
    for name, cls in classes.items():
        if name.startswith("sfp_tool_"):
            assert cls.module_type.tool, name


# ------------------------------------------------------------------------------------------------ apply_to_meta

DNS_ONLY = ModuleType(category=Category.DNS, contacts={Contact.DNS}, reach=Reach.ANY, invasive=False, key=Key(),
                      speed=Speed.NORMAL, network=Network.DIRECT, reliability=Reliability.NORMAL,
                      results=Results.GENERAL)


def test_a_dns_lookup_is_passive_and_keeps_its_own_use_cases():
    meta = apply_to_meta(DNS_ONLY, {"name": "x", "summary": "y", "useCases": ["Footprint", "Passive"],
                                    "flags": ["stale"], "categories": ["Old"], "labels": ["z"]})
    assert meta == {"name": "x", "summary": "y", "useCases": ["Footprint", "Passive"], "flags": [],
                    "categories": ["DNS"]}


def test_a_misspelt_group_is_read_as_use_cases():
    assert apply_to_meta(DNS_ONLY, {"group": ["Investigate"]})["useCases"] == ["Investigate", "Passive"]


def test_an_optional_key_is_not_flagged_as_needing_one():
    from dataclasses import replace
    opt = replace(DNS_ONLY, key=Key(KeyNeed.OPTIONAL, ("api_key",)))
    req = replace(DNS_ONLY, key=Key(KeyNeed.REQUIRED, ("api_key",)))
    assert "apikey" not in apply_to_meta(opt, {})["flags"]
    assert "apikey" in apply_to_meta(req, {})["flags"]


def test_storage_is_never_passive_and_a_service_fills_the_data_source():
    from dataclasses import replace
    stor = replace(DNS_ONLY, category=Category.STORAGE, contacts={Contact.NONE})
    assert apply_to_meta(stor, {})["useCases"] == []
    svc = replace(DNS_ONLY, contacts={Contact.THIRD_PARTY},
                  service=Service("S", "https://s.example.com/", ReachOut.ONE, Cost.PAID))
    assert apply_to_meta(svc, {"dataSource": {"website": "https://kept.example.com/"}})["dataSource"] == {
        "website": "https://kept.example.com/", "model": "COMMERCIAL_ONLY"}


def test_dns_combines_with_other_contacts_but_not_with_none():
    from dataclasses import replace
    from spiderfoot.module_type import ModuleTypeError
    assert replace(DNS_ONLY, contacts={Contact.DNS, Contact.TARGET}).kind == "Active"
    assert DNS_ONLY.kind == "Passive"
    with pytest.raises(ModuleTypeError):
        replace(DNS_ONLY, contacts={Contact.DNS, Contact.NONE})
