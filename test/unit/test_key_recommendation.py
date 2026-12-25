"""The "Recommended" filter: which modules carry a key recommendation, and what it must say."""
import ast
import glob
import os

from spiderfoot.module_type import KeyNeed, read_declared_types
from spiderfoot.plugins.module_contract import DataSourceModel

MODULES_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "modules")


def _class_values(path: str) -> dict:
    """The plain class attributes of the module, read from its source without importing it."""
    name = os.path.basename(path)[:-3]
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    values = {}
    for cls in tree.body:
        if isinstance(cls, ast.ClassDef) and cls.name == name:
            for node in cls.body:
                if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                    try:
                        values[node.targets[0].id] = ast.literal_eval(node.value)
                    except ValueError:
                        pass        # built from names or calls (module_type): not needed here
    return values


def _recommended() -> dict:
    found = {}
    for path in sorted(glob.glob(os.path.join(MODULES_DIR, "sfp_*.py"))):
        with open(path, encoding="utf-8") as fh:
            marked = "keyRecommendation" in fh.read()
        if marked:
            found[os.path.basename(path)[:-3]] = _class_values(path)
    return found


RECOMMENDED = _recommended()


def test_there_are_recommended_modules_and_each_is_readable():
    assert RECOMMENDED
    for name, values in RECOMMENDED.items():
        assert "keyRecommendation" in values["meta"]["dataSource"], name


def test_only_modules_that_can_use_a_key_are_recommended():
    types = read_declared_types(MODULES_DIR)
    assert [n for n in RECOMMENDED if types[n].key.need is KeyNeed.NONE] == []


def test_a_closed_service_is_not_recommended():
    assert [n for n, values in RECOMMENDED.items() if values.get("service_closed")] == []


def test_every_recommendation_gives_its_basis_reason_and_plan():
    for name, values in RECOMMENDED.items():
        advice = DataSourceModel(**values["meta"]["dataSource"]).keyRecommendation
        assert advice.reason.endswith(".") and advice.plan.endswith("."), name
        assert len(advice.reason) <= 200 and len(advice.plan) <= 160, f"{name}: keep it to a line"
