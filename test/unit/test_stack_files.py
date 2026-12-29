"""The Docker and Podman stack files describe the same stack.

A change made in one and not in the other fails here. The deliberate differences are the default sf-dns subnet
and how llm-net is made external (podman-compose cannot read a templated value).
"""

import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load(name, subnet_prefix):
    with open(os.path.join(ROOT, "deploy", name), encoding="utf-8") as f:
        return yaml.safe_load(f.read().replace(subnet_prefix, "DNS_PREFIX."))


def _stacks():
    return _load("stack-docker.yml", "172.30.253."), _load("stack-podman.yml", "10.89.253.")


def test_services_are_the_same():
    docker, podman = _stacks()
    assert docker["services"] == podman["services"]


def test_networks_are_the_same():
    docker, podman = _stacks()
    assert docker["networks"]["llm-net"].pop("external") == "${SF_LLM_NETWORK_EXTERNAL:-false}"
    assert podman["networks"]["llm-net"].pop("external") is False
    assert docker["networks"] == podman["networks"]


def test_podman_file_has_no_templated_external():
    # podman-compose 1.3.0 crashes on one
    _, podman = _stacks()
    assert all(isinstance(n.get("external", False), bool) for n in podman["networks"].values() if n)


def test_juiceshop_needs_the_testing_profile():
    for stack in _stacks():
        assert stack["services"]["sf-juiceshop"]["profiles"] == ["testing"]
