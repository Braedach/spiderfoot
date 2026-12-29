"""The Docker and Podman stack files describe the same stack.

Their headers differ; their services and networks do not. A change made in one and not in the other fails here.
"""

import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(name):
    with open(os.path.join(ROOT, "deploy", name), encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_stacks_are_the_same():
    assert _load("stack-docker.yml") == _load("stack-podman.yml")


def test_juiceshop_needs_the_testing_profile():
    assert _load("stack-docker.yml")["services"]["sf-juiceshop"]["profiles"] == ["testing"]
