"""The IaC generator's own output passes the generator's own checks (and the checks still catch real faults)."""
from __future__ import annotations

import pytest
import yaml

from spiderfoot.iac.schema_validation import (
    validate_ansible_playbook,
    validate_ansible_role_file,
    validate_iac_bundle,
)
from spiderfoot.iac.target_replication import CloudProvider, TargetProfileExtractor, TargetReplicator

MINIMAL = [("DOMAIN_NAME", "example.com"), ("IP_ADDRESS", "203.0.113.7")]
RICH = MINIMAL + [
    ("TCP_PORT_OPEN", "203.0.113.7:443"), ("TCP_PORT_OPEN", "203.0.113.7:22"), ("TCP_PORT_OPEN", "203.0.113.7:3306"),
    ("WEBSERVER_BANNER", "nginx/1.18.0"), ("WEBSERVER_TECHNOLOGY", "PHP"), ("OPERATING_SYSTEM", "Ubuntu 22.04"),
    ("SOFTWARE_USED", "Apache/2.4.41"),
]


def _bundle(events, provider):
    ex = TargetProfileExtractor()
    for t, d in events:
        ex.ingest({"type": t, "data": d, "module": "m", "source": "ROOT"})
    return TargetReplicator(ex.build(), provider=provider).generate()


@pytest.mark.parametrize("provider", list(CloudProvider))
@pytest.mark.parametrize("events", [MINIMAL, RICH], ids=["minimal", "rich"])
def test_generated_bundle_passes_its_own_validation(provider, events):
    bundle = _bundle(events, provider)
    bad = [(r.file_name, r.errors) for r in validate_iac_bundle(bundle) if not r.valid]
    assert bad == []


@pytest.mark.parametrize("events", [MINIMAL, RICH], ids=["minimal", "rich"])
def test_generated_yaml_is_not_indented_by_the_template(events):
    """textwrap.dedent did nothing when a multi-line block was interpolated, so YAML began with 8 spaces."""
    ansible = _bundle(events, CloudProvider.AWS)["ansible"]
    for name in ("playbook.yml", "group_vars/all.yml"):
        assert ansible[name].startswith("---\n"), name
        assert isinstance(yaml.safe_load(ansible[name]), (list, dict))
    plays = yaml.safe_load(ansible["playbook.yml"])
    assert plays[0]["hosts"] == "replica"
    assert yaml.safe_load(ansible["group_vars/all.yml"])["target_domain"] == "example.com"


def test_variable_declared_in_another_tf_file_counts():
    bundle = {"terraform": {
        "main.tf": 'resource "null_resource" "a" {\n  triggers = { n = var.project_name }\n}\n',
        "variables.tf": 'variable "project_name" {\n  type = string\n}\n',
    }}
    assert [r for r in validate_iac_bundle(bundle) if r.file_name == "main.tf" and r.errors] == []


def test_truly_undeclared_variable_is_still_an_error():
    bundle = {"terraform": {
        "main.tf": 'resource "null_resource" "a" {\n  triggers = { n = var.nope }\n}\n',
        "variables.tf": 'variable "project_name" {\n  type = string\n}\n',
    }}
    errors = [e for r in validate_iac_bundle(bundle) for e in r.errors]
    assert any("var.nope" in e for e in errors)


def test_role_files_are_judged_as_what_they_are():
    tasks = "---\n- name: Install\n  ansible.builtin.apt:\n    name: nginx\n"
    assert validate_ansible_role_file(tasks, "roles/web/tasks/main.yml").valid
    assert validate_ansible_role_file("---\nweb_version: '1'\n", "roles/web/defaults/main.yml").valid
    assert validate_ansible_role_file("---\ntarget: x\n", "group_vars/all.yml").valid
    # still a fault:
    assert not validate_ansible_role_file("web_version: '1'\n", "roles/web/tasks/main.yml").valid
    assert not validate_ansible_role_file("- a\n- b\n", "roles/web/defaults/main.yml").valid
    assert not validate_ansible_role_file("- name: x\n  bad: [\n", "roles/web/tasks/main.yml").valid
    assert not validate_ansible_role_file("- name: x\n  when: true\n", "roles/web/handlers/main.yml").valid


def test_a_real_playbook_without_hosts_is_still_invalid():
    res = validate_ansible_playbook("- name: x\n  tasks: []\n", "playbook.yml")
    assert not res.valid and any("hosts" in e for e in res.errors)
