"""Every module name written in the code is a module that exists (docs/modules/classification.md, step 2).

A list that names a removed or misspelt module selects nothing and says nothing, and nobody notices: 39 such names
were found in nine lists. This test reads every string in spiderfoot/ that is exactly a module name.
"""
from __future__ import annotations

import ast
import glob
import os
import re

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")
EXISTING = {os.path.basename(p)[:-3] for p in glob.glob(os.path.join(ROOT, "modules", "sfp_*.py"))}
NAME = re.compile(r"^sfp_[a-z0-9_]+$")

# Names that are not module names: synthetic modules the plugin test harness builds.
NOT_MODULES = {"sfp_test", "sfp_harness"}

# Removed by the owner's decision 1 (step 6); until then their dead names are known and not added to.
PENDING_REMOVAL = {
    "spiderfoot/scan/distributed.py": {"sfp_asn", "sfp_bgp", "sfp_cloudflare", "sfp_cve_search", "sfp_dns",
                                       "sfp_dnspassive", "sfp_linkedin", "sfp_netblock", "sfp_robots", "sfp_vulndb"},
    "spiderfoot/scan/concurrency.py": {"sfp_dnscommonfqdn", "sfp_linkedin", "sfp_portscan_basic", "sfp_ssl"},
    "spiderfoot/plugins/marketplace.py": {"sfp_amass", "sfp_censys_deep", "sfp_masscan", "sfp_shodan_monitor",
                                          "sfp_wappalyzer"},
}


def _names_in(path: str):
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and NAME.match(node.value):
            yield node.lineno, node.value


def _is_module(name: str) -> bool:
    # A prefix such as "sfp__stor" (every storage module) names existing modules too.
    return name in EXISTING or any(m.startswith(name) for m in EXISTING)


def test_every_module_name_in_the_code_exists():
    dead = []
    for path in sorted(glob.glob(os.path.join(ROOT, "spiderfoot", "**", "*.py"), recursive=True)):
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        allowed = PENDING_REMOVAL.get(rel, set()) | NOT_MODULES
        dead += [f"{rel}:{line} {name}" for line, name in _names_in(path) if name not in allowed and not _is_module(name)]
    assert not dead, "module names that do not exist:\n" + "\n".join(dead)


def test_the_pending_removal_list_shrinks_and_never_hides_a_real_module():
    for rel, names in PENDING_REMOVAL.items():
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue                                    # removed: drop its entry above
        found = {name for _, name in _names_in(path)}
        assert names <= found, f"{rel}: no longer names {sorted(names - found)}; remove them from PENDING_REMOVAL"
        assert not (names & EXISTING), f"{rel}: {sorted(names & EXISTING)} exist and need no exemption"
