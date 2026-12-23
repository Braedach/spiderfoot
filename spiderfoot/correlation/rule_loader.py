# -------------------------------------------------------------------------------
# Name:         Modular SpiderFoot Correlation Engine
# Purpose:      Common functions for enriching events with contextual information.
#
# Author:      Agostino Panico @poppopjmp
#
# Created:     30/06/2025
# Copyright:   (c) Agostino Panico 2025
# Licence:     MIT
# -------------------------------------------------------------------------------
from __future__ import annotations

"""Loads and validates YAML-based correlation rules against a JSON schema."""

import os

import jsonschema
import yaml


class _RuleYamlLoader(yaml.SafeLoader):
    """YAML loader for rule files: keeps every ``collect`` block of a rule that repeats the key.

    Plain YAML keeps only the last of several equal keys, so such a rule silently ran with one of its blocks.
    """

    def construct_mapping(self, node, deep=False):
        blocks = [v for k, v in node.value if getattr(k, "value", None) == "collect"]
        mapping = super().construct_mapping(node, deep=deep)
        if len(blocks) > 1:
            mapping["collect"] = [self.construct_object(b, deep=True) for b in blocks]
        return mapping


def parse_rule(text: str) -> dict:
    """Parse the text of a correlation rule file."""
    return yaml.load(text, Loader=_RuleYamlLoader)  # noqa: S506 - a SafeLoader


def is_rule_file(name: str) -> bool:
    """``template.yaml`` is an example to copy, not a rule."""
    return name.endswith('.yaml') and name != 'template.yaml'


RULE_SCHEMA = {
    "type": "object",
    "properties": {
        "meta": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "risk": {"type": "string"},
                "author": {"type": "string"},
                "url": {"type": "string"},
                "version": {"type": "string"},
                "scope": {"type": "string", "enum": ["scan", "workspace", "global"]}
            },
            "required": ["name", "description", "risk"]
        },
        "collections": {"type": ["object", "array"]},
        "headline": {"type": "string"},
        "enabled": {"type": "boolean"},
        "id": {"type": "string"},
        "version": {"type": "string"}
    },
    "required": ["meta", "collections", "headline"]
}

class RuleLoader:
    """Loads and validates YAML correlation rules from a directory."""
    def __init__(self, rule_dir: str) -> None:
        """Initialize the rule loader with the given rules directory."""
        self.rule_dir = rule_dir
        self.rules = []
        self.errors = []

    def load_rules(self) -> list:
        """Load and validate all YAML rule files from the configured directory."""
        for fname in sorted(os.listdir(self.rule_dir)):
            if not is_rule_file(fname):
                continue
            path = os.path.join(self.rule_dir, fname)
            with open(path, encoding='utf-8') as f:
                try:
                    raw = f.read()
                    rule = parse_rule(raw)
                    jsonschema.validate(instance=rule, schema=RULE_SCHEMA)
                    rule['rawYaml'] = raw
                    rule['filename'] = fname
                    self.rules.append(rule)
                except Exception as e:
                    self.errors.append((fname, str(e)))
        return self.rules

    def get_errors(self) -> list:
        """Return the list of errors encountered during rule loading."""
        return self.errors

    def get_rules(self) -> list:
        """Return the list of successfully loaded and validated rules."""
        return self.rules
