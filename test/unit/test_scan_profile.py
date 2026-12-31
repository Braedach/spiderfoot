#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for spiderfoot.scan_profile."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from spiderfoot.scan.scan_profile import (
    ProfileCategory,
    ProfileManager,
    ScanProfile,
    get_profile_manager,
)


def _mod(name, traits, category, reach="public", key="none", options=()):
    """A module entry as the loader gives it: the declared type carries what profiles select on."""
    return {
        "meta": {"name": name},
        "type": {"traits": sorted(traits), "category": category, "reach": reach,
                 "key": {"need": key, "options": list(options)}},
    }


# Mock modules for testing
MOCK_MODULES = {
    "sfp_dns": _mod("DNS Resolver", {"passive", "dns"}, "DNS", reach="any"),
    "sfp_shodan": _mod("Shodan", {"passive", "third_party", "keyed"}, "Crawling and Scanning", key="required",
                       options=("api_key",)),
    "sfp_spider": _mod("Web Spider", {"active", "slow"}, "Crawling and Scanning", reach="any"),
    "sfp_torch": _mod("Torch", {"passive", "third_party", "tor", "unreliable"}, "Secondary Networks"),
    "sfp_twitter": _mod("Twitter", {"passive", "third_party", "keyed"}, "Social Media", key="required",
                        options=("api_key",)),
    "sfp_nmap": _mod("Nmap", {"active", "invasive", "tool"}, "Crawling and Scanning", reach="any"),
    "sfp_nbtscan": _mod("NetBIOS scan", {"active", "tool"}, "Crawling and Scanning", reach="internal"),
    "sfp__stor_db": _mod("Storage", {"storage"}, "Storage", reach="any"),
    "sfp__stor_jsonl": _mod("JSON lines storage", {"storage"}, "Storage", reach="any"),
}


class TestScanProfile(unittest.TestCase):
    """Test ScanProfile."""

    def test_defaults(self):
        p = ScanProfile(name="test", display_name="Test")
        self.assertEqual(p.name, "test")
        self.assertEqual(p.include_traits, [])
        self.assertFalse(p.select_all)
        self.assertEqual(p.max_threads, 0)

    def test_resolve_modules_by_trait(self):
        p = ScanProfile(
            name="test", display_name="Test",
            include_traits=["passive"])
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertIn("sfp_dns", modules)
        self.assertNotIn("sfp_nmap", modules)  # Not Passive

    def test_resolve_modules_exclude_traits(self):
        p = ScanProfile(
            name="test", display_name="Test",
            include_traits=["passive"],
            exclude_traits=["keyed"])
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertIn("sfp_dns", modules)
        # sfp_twitter has apikey flag
        self.assertNotIn("sfp_twitter", modules)

    def test_resolve_modules_include_specific(self):
        p = ScanProfile(
            name="test", display_name="Test",
            include_modules=["sfp_dns", "sfp_spider"])
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertIn("sfp_dns", modules)
        self.assertIn("sfp_spider", modules)

    def test_resolve_modules_exclude_specific(self):
        p = ScanProfile(
            name="test", display_name="Test",
            include_traits=["passive"],
            exclude_modules=["sfp_dns"])
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertNotIn("sfp_dns", modules)

    def test_resolve_modules_always_includes_storage(self):
        p = ScanProfile(
            name="test", display_name="Test",
            include_modules=["sfp_dns"])
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertIn("sfp__stor_db", modules)

    def test_resolve_modules_include_categories(self):
        p = ScanProfile(
            name="test", display_name="Test",
            include_categories=["Social Media"])
        modules = p.resolve_modules(MOCK_MODULES, {"sfp_twitter"})
        self.assertIn("sfp_twitter", modules)
        self.assertNotIn("sfp_twitter", p.resolve_modules(MOCK_MODULES))   # keyed: waits for its key
        self.assertNotIn("sfp_dns", modules)

    def test_apply_overrides(self):
        p = ScanProfile(
            name="test", display_name="Test",
            option_overrides={"_debug": True},
            max_threads=10)
        opts = p.apply_overrides({"_debug": False, "_maxthreads": 3})
        self.assertTrue(opts["_debug"])
        self.assertEqual(opts["_maxthreads"], 10)

    def test_apply_overrides_no_mutate(self):
        p = ScanProfile(
            name="test", display_name="Test",
            option_overrides={"_debug": True})
        original = {"_debug": False}
        p.apply_overrides(original)
        self.assertFalse(original["_debug"])

    def test_to_dict(self):
        p = ScanProfile(
            name="test", display_name="Test Profile",
            include_traits=["passive"], tags=["quick"])
        d = p.to_dict()
        self.assertEqual(d["name"], "test")
        self.assertEqual(d["include_traits"], ["passive"])
        self.assertNotIn("use_cases", d)
        self.assertIn("quick", d["tags"])

    def test_from_dict(self):
        data = {
            "name": "custom",
            "display_name": "Custom Profile",
            "include_traits": ["passive"],
            "exclude_traits": ["slow"],
            "max_threads": 5,
        }
        p = ScanProfile.from_dict(data)
        self.assertEqual(p.name, "custom")
        self.assertEqual(p.include_traits, ["passive"])
        self.assertEqual(p.exclude_traits, ["slow"])
        self.assertEqual(p.max_threads, 5)

    def test_roundtrip(self):
        original = ScanProfile(
            name="test", display_name="Test",
            include_traits=["passive"],
            exclude_traits=["slow"],
            select_all=False,
            max_threads=4,
            tags=["my-tag"])
        restored = ScanProfile.from_dict(original.to_dict())
        self.assertEqual(restored.name, original.name)
        self.assertEqual(restored.include_traits, original.include_traits)
        self.assertEqual(restored.exclude_traits, original.exclude_traits)
        self.assertEqual(restored.max_threads, original.max_threads)


class TestProfileManager(unittest.TestCase):
    """Test ProfileManager."""

    def setUp(self):
        self.pm = ProfileManager()

    def test_builtin_profiles(self):
        names = self.pm.list_names()
        self.assertIn("quick-recon", names)
        self.assertIn("full-footprint", names)
        self.assertIn("passive-only", names)
        self.assertIn("vuln-assessment", names)
        self.assertIn("social-media", names)
        self.assertIn("dark-web", names)
        self.assertIn("infrastructure", names)
        self.assertIn("api-powered", names)
        self.assertIn("minimal", names)
        self.assertIn("investigate", names)
        self.assertIn("phone-number", names)
        self.assertIn("email-address", names)
        self.assertIn("person-name", names)

    def test_phone_number_profile_is_key_free(self):
        p = self.pm.get("phone-number")
        self.assertIsNotNone(p)
        self.assertEqual(
            set(p.include_modules),
            {"sfp_phone", "sfp_countryname", "sfp_hudsonrock", "sfp_onionsearch", "sfp_searxng", "sfp_tool_phonsint"},
        )
        self.assertNotIn("sfp_callername", p.include_modules)       # its domain is parked
        # sfp_gravatar only reads email addresses: it can never run on a phone number
        self.assertNotIn("sfp_gravatar", p.include_modules)
        self.assertIn("sfp_numverify", p.optional_modules)

    def test_person_name_profile_is_key_free(self):
        p = self.pm.get("person-name")
        self.assertIsNotNone(p)
        self.assertEqual(
            set(p.include_modules),
            {"sfp_accounts", "sfp_arin", "sfp_wikileaks",
             "sfp_github", "sfp_keybase", "sfp_venmo", "sfp_wikipediaedits", "sfp_hudsonrock",
             "sfp_slideshare", "sfp_myspace", "sfp_tool_maigret", "sfp_ahmia", "sfp_torch", "sfp_onionsearch", "sfp_searxng",
             "sfp_socialprofiles", "sfp_sec_edgar", "sfp_brokercheck"},
        )

    def test_email_address_profile_is_key_free(self):
        p = self.pm.get("email-address")
        self.assertIsNotNone(p)
        self.assertEqual(
            set(p.include_modules),
            {"sfp_email", "sfp_emailformat", "sfp_debounce",
             "sfp_pgp", "sfp_gravatar", "sfp_hudsonrock", "sfp_grep_app",
             "sfp_accounts", "sfp_wikileaks", "sfp_myspace",
             "sfp_github", "sfp_keybase", "sfp_venmo", "sfp_wikipediaedits",
             "sfp_slideshare", "sfp_tool_user_scanner", "sfp_tool_maigret", "sfp_ahmia", "sfp_torch", "sfp_onionsearch", "sfp_searxng",
             "sfp_pastebin", "sfp_socialprofiles"},
        )
        for dead in ("sfp_trumail", "sfp_searchcode", "sfp_twitter"):     # services gone or login-walled
            self.assertNotIn(dead, p.include_modules)
        self.assertIn("sfp_emailrep", p.optional_modules)

    def test_get_profile(self):
        p = self.pm.get("quick-recon")
        self.assertIsNotNone(p)
        self.assertEqual(p.name, "quick-recon")

    def test_get_unknown(self):
        self.assertIsNone(self.pm.get("nonexistent"))

    def test_register_custom(self):
        p = ScanProfile(name="my-custom", display_name="Custom")
        self.pm.register(p)
        self.assertIsNotNone(self.pm.get("my-custom"))

    def test_delete(self):
        self.assertTrue(self.pm.delete("quick-recon"))
        self.assertIsNone(self.pm.get("quick-recon"))
        self.assertFalse(self.pm.delete("nonexistent"))

    def test_list_by_category(self):
        vuln = self.pm.list_profiles(ProfileCategory.VULNERABILITY)
        self.assertTrue(any(p.name == "vuln-assessment" for p in vuln))

    def test_quick_recon_excludes_invasive(self):
        p = self.pm.get("quick-recon")
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertNotIn("sfp_nmap", modules)       # tool
        self.assertNotIn("sfp_shodan", modules)      # apikey
        self.assertNotIn("sfp_torch", modules)       # tor

    def test_dark_web_includes_tor(self):
        p = self.pm.get("dark-web")
        modules = p.resolve_modules(MOCK_MODULES)
        self.assertIn("sfp_torch", modules)

    def test_api_powered_requires_apikey(self):
        p = self.pm.get("api-powered")
        modules = p.resolve_modules(MOCK_MODULES, {"sfp_shodan"})   # a keyed module joins once its key is saved
        self.assertIn("sfp_shodan", modules)
        self.assertNotIn("sfp_twitter", modules)   # its key is not saved
        self.assertNotIn("sfp_dns", modules)  # No apikey flag

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.json")
            self.pm.register(ScanProfile(
                name="saveme", display_name="Save Me",
                tags=["test"]))

            self.assertTrue(self.pm.save_to_file("saveme", path))
            self.assertTrue(os.path.exists(path))

            # Load into fresh manager
            pm2 = ProfileManager()
            loaded = pm2.load_from_file(path)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.name, "saveme")

    def test_load_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Save two profiles
            for name in ["p1", "p2"]:
                p = ScanProfile(name=name, display_name=name.upper())
                path = os.path.join(tmpdir, f"{name}.json")
                with open(path, "w") as f:
                    json.dump(p.to_dict(), f)

            pm2 = ProfileManager()
            count = pm2.load_directory(tmpdir)
            self.assertEqual(count, 2)

    def test_export_all(self):
        exported = self.pm.export_all()
        self.assertTrue(len(exported) >= 10)
        self.assertTrue(all("name" in p for p in exported))

    def test_singleton_convenience(self):
        pm = get_profile_manager()
        self.assertIsInstance(pm, ProfileManager)
        self.assertIsNotNone(pm.get("quick-recon"))


if __name__ == "__main__":
    unittest.main()


class TestSelectionByType(unittest.TestCase):
    """Step 6 of docs/modules/classification.md: profiles select on the declared type."""

    def test_select_all_takes_every_module_but_storage(self):
        p = ScanProfile(name="t", display_name="T", select_all=True, exclude_traits=["tor"])
        modules = p.resolve_modules(MOCK_MODULES, set(MOCK_MODULES))
        self.assertIn("sfp_nmap", modules)
        self.assertNotIn("sfp_torch", modules)
        self.assertIn("sfp__stor_db", modules)          # always added
        self.assertNotIn("sfp__stor_jsonl", modules)    # storage only by name

    def test_include_traits_needs_every_trait(self):
        p = ScanProfile(name="t", display_name="T", include_traits=["active", "tool"])
        self.assertEqual(p.resolve_modules(MOCK_MODULES), ["sfp__stor_db", "sfp_nbtscan", "sfp_nmap"])

    def test_a_saved_old_profile_is_read_as_traits(self):
        p = ScanProfile.from_dict({"name": "old", "use_cases": ["Passive"], "include_flags": ["apikey"],
                                   "exclude_flags": ["errorprone", "tor", "deprecated"]})
        self.assertEqual(p.include_traits, ["passive", "keyed"])
        self.assertEqual(p.exclude_traits, ["unreliable", "tor"])
        self.assertFalse(p.select_all)

    def test_an_old_footprint_profile_selects_all(self):
        p = ScanProfile.from_dict({"name": "old", "use_cases": ["Footprint"], "exclude_flags": ["slow"]})
        self.assertTrue(p.select_all)
        self.assertEqual(p.exclude_traits, ["slow"])

    def test_the_builtin_profiles_name_only_known_traits_and_categories(self):
        from spiderfoot.module_type import TRAITS, Category
        cats = {c.value for c in Category}
        for p in ProfileManager().list_profiles():
            self.assertLessEqual(set(p.include_traits) | set(p.exclude_traits), set(TRAITS), p.name)
            self.assertLessEqual(set(p.include_categories), cats, p.name)

    def test_full_footprint_leaves_out_the_attack_tools(self):
        p = ProfileManager().get("full-footprint")
        self.assertIn("sfp_tool_sqlmap", p.exclude_modules)
        self.assertIn("sfp_tool_dalfox", p.exclude_modules)


class TestReachRule(unittest.TestCase):
    """Rule 2: the modules follow the External/Internal choice made on New Scan."""

    def _apply(self, internal, selected=("sfp_dns", "sfp_shodan", "sfp_nbtscan")):
        from spiderfoot.scan.scan_profile import apply_reach_rule
        return apply_reach_rule(MOCK_MODULES, list(selected), internal)

    def test_an_external_scan_leaves_out_internal_only_modules(self):
        kept, note = self._apply(False)
        self.assertEqual(kept, ["sfp_dns", "sfp_shodan"])
        self.assertEqual(note["modules"], ["sfp_nbtscan"])
        self.assertIn("external scan", note["reason"])

    def test_an_internal_scan_leaves_out_public_only_modules(self):
        kept, note = self._apply(True)
        self.assertEqual(kept, ["sfp_dns", "sfp_nbtscan"])
        self.assertEqual(note["modules"], ["sfp_shodan"])
        self.assertIn("internal scan", note["reason"])


class TestScanScope(unittest.TestCase):
    """The choice is stored with the scan (_scan_scope); scans stored without it are judged as before."""

    def test_the_stored_choice_decides(self):
        from spiderfoot.scan.scope_policy import scan_is_internal
        self.assertTrue(scan_is_internal({"_scan_scope": "internal"}, "INTERNET_NAME", "example.com"))
        self.assertFalse(scan_is_internal({"_scan_scope": "external"}, "IP_ADDRESS", "10.20.30.40"))

    def test_a_scan_without_the_choice_is_judged_from_the_target(self):
        from spiderfoot.scan.scope_policy import scan_is_internal
        self.assertTrue(scan_is_internal({}, "NETBLOCK_OWNER", "10.20.30.0/24"))
        self.assertFalse(scan_is_internal({}, "INTERNET_NAME", "example.com"))

    def test_a_rerun_keeps_the_choice(self):
        from spiderfoot.api.routers.scan import _config_from_scan
        cfg = _config_from_scan({"__modules__": {}}, {"_scan_scope": "internal", "_modulesenabled": "sfp_dns"})
        self.assertEqual(cfg["_scan_scope"], "internal")

    def test_the_scope_guard_takes_the_choice(self):
        from types import SimpleNamespace
        from spiderfoot.scan.scope_policy import ScopePolicy
        target = SimpleNamespace(targetType="INTERNET_NAME", targetValue="nas.example.com")
        self.assertTrue(ScopePolicy(target, internal=True).internal)
        self.assertFalse(ScopePolicy(SimpleNamespace(targetType="IP_ADDRESS", targetValue="10.20.30.40"),
                                     internal=False).internal)
