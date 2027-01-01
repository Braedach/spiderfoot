"""A module that is switched off does not run. Some ship switched off, and the Modules page says who may use them."""
import pytest

from spiderfoot import SpiderFootHelpers, module_switch

PLAIN = {"meta": {"name": "a"}}
OFF = {"meta": {"disabledByDefault": True}}
MODULES = {"sfp_a": PLAIN, "sfp_b": OFF, "sfp__stor_db": OFF}


def test_defaults():
    assert module_switch.split(["sfp_b", "sfp_a", "sfp__stor_db"], MODULES, {}) == (["sfp_a", "sfp__stor_db"], ["sfp_b"])


def test_a_saved_choice_wins_over_the_default():
    chosen = module_switch.switches({"sfp_a:_switch": "off", "sfp_b:_switch": "on", "sfp_a:api_key": "x"})
    assert module_switch.split(["sfp_a", "sfp_b"], MODULES, chosen) == (["sfp_b"], ["sfp_a"])


def test_storage_cannot_be_switched_off():
    assert module_switch.is_on("sfp__stor_db", PLAIN, {"sfp__stor_db": "off"})


def test_an_unreadable_database_leaves_the_defaults():
    class Db:
        def configGet(self):
            raise OSError("down")

    assert module_switch.read(Db()) == {}


def test_save_writes_one_row_per_module():
    written = {}

    class Db:
        def configSet(self, values):
            written.update(values)

    module_switch.save(Db(), ["sfp_a", "sfp_b"], False)
    assert written == {"sfp_a:_switch": "off", "sfp_b:_switch": "off"}


@pytest.fixture(scope="module")
def catalog():
    return SpiderFootHelpers.loadModulesAsDict("modules", ["sfp_template.py"])


def test_open_bug_bounty_ships_switched_off_and_says_why(catalog):
    assert not module_switch.is_on("sfp_openbugbounty", catalog["sfp_openbugbounty"], {})


def test_every_module_that_ships_switched_off_says_who_may_use_it(catalog):
    for name, info in catalog.items():
        if module_switch.off_by_default(info):
            assert info["meta"].get("requirements"), name
