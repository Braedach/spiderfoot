"""Every module's meta comes from its type, and the queries that replaced the hand-kept lists (plan steps 3 and 4).

docs/modules/classification.md and classification-review.md record what each query returns and why.
"""
from __future__ import annotations

import importlib.util
import os

import pytest

from spiderfoot.agents.hit_scoring import identifier_checks, profile_record_modules
from spiderfoot.agents.report_digest import record_modules
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
    apply_to_meta, declared_types,
)
from spiderfoot.scan.scope_policy import active_modules

MODULES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "modules")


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


def test_the_types_read_from_source_are_the_types_the_classes_declare(classes):
    assert declared_types() == {n: c.module_type for n, c in classes.items()}


def test_the_active_modules_are_those_that_contact_the_target_and_include_every_invasive_one(classes):
    active = active_modules()
    assert active == _where(classes, lambda t: t.contacts_target)
    assert _where(classes, lambda t: t.invasive) <= active
    # the review's additions (decisions D and I) and a sample of the old hand-kept list
    assert {"sfp_binstring", "sfp_crossref", "sfp_dnsbrute", "sfp_tool_massdns", "sfp_nmap", "sfp_spider",
            "sfp_sslcert", "sfp_intfiles"} <= active
    assert not {"sfp_dnsresolve", "sfp_shodan", "sfp_email"} & active


def test_the_report_queries_return_what_the_old_lists_named(classes):
    assert record_modules() == {"sfp_phone", "sfp_tool_maigret", "sfp_tool_user_scanner", "sfp_tool_phonsint",
                                "sfp_hudsonrock", "sfp_gravatar", "sfp_venmo", "sfp_github", "sfp_keybase",
                                "sfp_emailformat", "sfp_debounce", "sfp_myspace"}
    assert identifier_checks() == {"sfp_tool_user_scanner", "sfp_gravatar", "sfp_myspace", "sfp_venmo",
                                   "sfp_keybase", "sfp_tool_phonsint"}
    assert profile_record_modules() == {"sfp_tool_maigret", "sfp_tool_user_scanner", "sfp_tool_phonsint"}


def test_the_many_site_modules_that_take_a_person_are_the_identity_tools(classes):
    from spiderfoot.scan.scope_policy import PERSON_TARGETS
    assert {n for n, c in classes.items() if _many(c.module_type)
            and set(c().watchedEvents()) & PERSON_TARGETS} == {
        "sfp_accounts", "sfp_tool_maigret", "sfp_tool_user_scanner", "sfp_tool_phonsint"}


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
