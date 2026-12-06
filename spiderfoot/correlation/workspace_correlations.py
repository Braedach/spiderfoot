"""Cross-scan correlations: the workspace-scope rules, run across all of a workspace's scans.

An ordinary scan only sees its own results, so a rule that asks "was this found in more than one scan?" can not be
answered there. These rules (``scope: workspace`` in the rule file) are skipped when a scan runs its correlations and
are run here instead, over every scan linked to a workspace. The findings belong to the workspace: they are returned
to the caller (the workspace stores them) and never written against any one scan.
"""
from __future__ import annotations

import logging
import os
from typing import Any

from spiderfoot.correlation.rule_executor import DefaultRuleExecutionStrategy

log = logging.getLogger("spiderfoot.correlation.workspace")

_RISK_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
MAX_FINDINGS_PER_RULE = 200


def is_workspace_rule(rule: dict) -> bool:
    """True for a rule that compares scans with each other (``scope: workspace``)."""
    return str((rule.get("meta") or {}).get("scope", "")).strip().lower() == "workspace"


def load_rules() -> list[dict]:
    """Load the correlation rules the way a scan's "run correlations" does."""
    rules_dir = os.environ.get("SF_CORRELATION_RULES_DIR", "correlations")
    if not os.path.isdir(rules_dir):
        return []
    try:
        from spiderfoot.correlation.rule_loader import RuleLoader
        return RuleLoader(rules_dir).load_rules()
    except ImportError:
        from spiderfoot import SpiderFootHelpers
        return SpiderFootHelpers.loadCorrelationRulesRaw(rules_dir) or []


def workspace_rule_ids(rules: list[dict] | None = None) -> set[str]:
    """The ids of the workspace-scope rules."""
    return {str(r.get("id")) for r in (rules if rules is not None else load_rules()) if is_workspace_rule(r)}


def _title(rule: dict, group_key: Any, count: int, etype: str) -> str:
    headline = rule.get("headline", "Correlation found")
    try:
        return headline.format(data=group_key, count=count, type=etype)
    except (KeyError, IndexError):
        return f"{headline} — {group_key}"


def _run_rule(strategy: DefaultRuleExecutionStrategy, dbh: Any, rule: dict, scan_ids: list[str]) -> list[dict]:
    events = strategy._collect_events(dbh, rule, scan_ids)
    if not events:
        return []
    groups = strategy._aggregate_events(events, rule.get("aggregation", {}))
    analysis = rule.get("analysis") or []
    outlier = next((a for a in analysis if a.get("method") == "outlier"), None)
    others = [a for a in analysis if a.get("method") != "outlier"]
    total = sum(len(v) for v in groups.values()) or 1
    groups = strategy._analyze_groups(groups, others, rule)

    meta = rule.get("meta") or {}
    found: list[dict] = []
    for key, evs in groups.items():
        involved = sorted({e.get("scan_id") for e in evs if e.get("scan_id")})
        if outlier is not None:
            if len(evs) / total * 100 > float(outlier.get("maximum_percent", 10)):
                continue
        elif len(involved) < 2:
            continue                                        # "found in multiple scans" needs more than one scan
        found.append({
            "id": f"{rule.get('id', 'rule')}:{key}",
            "rule_id": rule.get("id", "unknown"),
            "rule_name": meta.get("name", "Unknown rule"),
            "rule_descr": meta.get("description", ""),
            "rule_risk": str(meta.get("risk", "INFO")).upper(),
            "title": _title(rule, key, len(evs), evs[0].get("type", "") if evs else ""),
            "data": str(key),
            "event_count": len(evs),
            "scan_ids": involved,
            "scope": "workspace",
        })
    found.sort(key=lambda f: (-f["event_count"], f["title"]))
    return found[:MAX_FINDINGS_PER_RULE]


def run_workspace_correlations(dbh: Any, rules: list[dict], scan_ids: list[str]) -> list[dict]:
    """Run every workspace-scope rule across ``scan_ids`` and return the findings, most serious first.

    Fewer than two scans give nothing: there is nothing to compare.
    """
    scan_ids = list(dict.fromkeys(scan_ids))
    if len(scan_ids) < 2:
        return []
    strategy = DefaultRuleExecutionStrategy()
    findings: list[dict] = []
    for rule in rules:
        if not is_workspace_rule(rule) or not rule.get("enabled", True):
            continue
        try:
            findings.extend(_run_rule(strategy, dbh, rule, scan_ids))
        except Exception as e:                              # one broken rule must not stop the others
            log.warning("Workspace rule %s failed: %s", rule.get("id", "unknown"), e)
    findings.sort(key=lambda f: -_RISK_ORDER.get(f["rule_risk"], 1))
    return findings
