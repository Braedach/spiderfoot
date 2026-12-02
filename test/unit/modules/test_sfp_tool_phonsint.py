"""sfp_tool_phonsint: fixtures have the structure of a real phonsint 0.1.0 JSON report (checked 2026-11-30: the keys and the
status labels come from running phonsint in a container; the values here are synthetic)."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from unittest.mock import MagicMock

import modules.sfp_tool_phonsint as mod
from modules.sfp_tool_phonsint import sfp_tool_phonsint
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase

NUMBER = "+14155550100"


def _row(status, site, category, url, extra=None, media=None, reason=None):
    return {"status": status, "reason": reason, "phone": NUMBER, "site_name": site, "category": category, "url": url,
            "extra": extra or {}, "media": media or {}}


REPORT = [
    _row("Registered", "Microsoft", "Auth", "https://account.microsoft.com", extra={"display_name": "A. Person"}),
    _row("Registered", "Instagram", "Social", "https://www.instagram.com", extra={"recovery_method": "Phone Number"},
         media={"avatar": "https://cdn.example/photo.jpg"}),
    _row("Registered", "Zoho", "Crm", "https://accounts.zoho.com", extra={"user_id": "123", "datacenter": "accounts.zoho.eu"}),
    _row("Not Registered", "Amazon", "Shopping", "https://www.amazon.com"),
    _row("Error", "Facebook", "Social", "https://www.facebook.com", reason="Facebook rate limit reached (HTTP 429)"),
    _row("Skipped", "Loud Site", "Social", "https://loud.example", reason="Loud module skipped (use --allow-loud)"),
]


class TestPhonsintModule(TestModuleBase):

    def _module(self, report=REPORT, returncode=0, **opts):
        m = sfp_tool_phonsint()
        m.__name__ = "sfp_tool_phonsint"
        m.setup(SpiderFoot(self.default_options), opts)
        self.events, self.errors, self.infos, self.calls = [], [], [], []
        m.notifyListeners = self.events.append
        m.error = self.errors.append
        m.info = self.infos.append
        m.checkForStop = lambda: False
        self.target_type = "PHONE_NUMBER"
        m.getTarget = lambda: MagicMock(targetType=self.target_type)
        m._find_binary = lambda: "/opt/venv-tools/bin/phonsint"

        def fake_run(cmd, **kw):
            self.calls.append((cmd, kw))
            if report is not None:
                json.dump(report, open(cmd[cmd.index("-o") + 1], "w"))
            return MagicMock(returncode=returncode, stdout="", stderr="")

        # each call restores what it replaced (a shared self._orig was overwritten by a second call in the same test,
        # which left a fake subprocess.run installed for the rest of the run)
        orig = mod.subprocess.run
        mod.subprocess.run = fake_run
        self.addCleanup(setattr, mod.subprocess, "run", orig)
        self._orig = orig
        return m

    def _ev(self, data=NUMBER):
        return SpiderFootEvent("PHONE_NUMBER", data, "sfp_x", None)

    def _of(self, etype):
        return [e.data for e in self.events if e.eventType == etype]

    # ---- options and command
    def test_opts_and_descriptions_match(self):
        self.assertEqual(set(sfp_tool_phonsint().opts), set(sfp_tool_phonsint().optdescs))

    def test_by_default_it_runs_facebook_but_never_the_loud_switch(self):
        cmd = self._module()._build_cmd("phonsint", NUMBER, "/tmp/o.json")
        self.assertEqual(cmd[:3], ["phonsint", "-p", NUMBER])
        sites = cmd[cmd.index("-m") + 1].split(",")
        self.assertEqual(sites, ["microsoft", "zoho", "amazon", "instagram", "facebook"])
        for forbidden in ("--allow-loud", "--all"):
            self.assertNotIn(forbidden, cmd)
        self.assertEqual(cmd[cmd.index("-f") + 1], "json")

    def test_facebook_can_be_switched_off(self):
        cmd = self._module(include_facebook=False)._build_cmd("phonsint", NUMBER, "/tmp/o.json")
        sites = cmd[cmd.index("-m") + 1].split(",")
        self.assertNotIn("facebook", sites)
        self.assertNotIn("--allow-loud", cmd)

    def test_allow_loud_is_not_an_option_at_all(self):
        self.assertNotIn("allow_loud", sfp_tool_phonsint().opts)

    def test_a_configured_proxy_goes_through_the_standard_variables(self):
        m = self._module(_socks1type="5", _socks2addr="px.example", _socks3port="1080")
        m.handleEvent(self._ev())
        env = self.calls[0][1]["env"]
        self.assertEqual(env["HTTPS_PROXY"], "socks5h://px.example:1080")
        self.assertEqual(env["ALL_PROXY"], "socks5h://px.example:1080")
        m2 = self._module(use_proxy=False, _socks1type="5", _socks2addr="px.example", _socks3port="1080")
        m2.handleEvent(self._ev())
        self.assertNotEqual(self.calls[-1][1]["env"].get("ALL_PROXY"), "socks5h://px.example:1080")

    def test_the_tool_runs_in_its_own_empty_home_without_a_terminal(self):
        m = self._module()
        m.handleEvent(self._ev())
        kw = self.calls[0][1]
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual(kw["env"]["NO_COLOR"], "1")
        self.assertTrue(kw["env"]["HOME"].startswith(tempfile.gettempdir()))

    # ---- what the report becomes
    def test_only_registered_sites_become_accounts(self):
        m = self._module()
        m.handleEvent(self._ev())
        accounts = self._of("ACCOUNT_EXTERNAL_OWNED")
        self.assertEqual(len(accounts), 3)
        self.assertIn("Microsoft (Category: auth)\n<SFURL>https://account.microsoft.com</SFURL>", accounts)
        self.assertIn("Instagram (Category: social)\n<SFURL>https://www.instagram.com</SFURL>", accounts)
        self.assertIn("Zoho (Category: crm)\n<SFURL>https://accounts.zoho.com</SFURL>", accounts)
        self.assertFalse([a for a in accounts if "Amazon" in a or "Facebook" in a or "Loud" in a])
        self.assertEqual(self.errors, [])

    def test_a_site_that_could_not_be_asked_is_never_not_registered(self):
        """The reverse of the old ignorant behaviour: an error is 'not checked', said plainly in the scan log."""
        m = self._module()
        m.handleEvent(self._ev())
        said = " ".join(self.infos)
        self.assertIn("Not checked, so no conclusion", said)
        self.assertIn("Facebook", said)
        self.assertIn("HTTP 429", said)
        self.assertIn("1 not registered", said)
        self.assertIn("2 could not be checked", said)          # the error and the skipped row

    def test_split_treats_anything_unclear_as_not_checked(self):
        rows = [_row("Registered", "A", "x", ""), _row("Not Registered", "B", "x", ""), _row("Weird", "C", "x", ""),
                _row("", "D", "x", "")]
        registered, unchecked, absent = sfp_tool_phonsint._split(rows)
        self.assertEqual([r["site_name"] for r in registered], ["A"])
        self.assertEqual([r["site_name"] for r in absent], ["B"])
        self.assertEqual([r["site_name"] for r in unchecked], ["C", "D"])

    def test_disclosed_details_are_kept_and_labelled_third_party(self):
        m = self._module()
        m.handleEvent(self._ev())
        raw = {json.loads(r)["site"]: json.loads(r) for r in self._of("RAW_RIR_DATA")}
        self.assertEqual(raw["Microsoft"]["details"], {"display_name": "A. Person"})
        self.assertEqual(raw["Zoho"]["details"]["datacenter"], "accounts.zoho.eu")
        self.assertIn("third-party personal information", raw["Microsoft"]["note"])

    def test_the_number_echoed_back_as_a_display_name_is_not_a_detail(self):
        """Seen on a real run: Microsoft returned the number itself as the display name."""
        rows = [_row("Registered", "Microsoft", "Auth", "https://a.example", extra={"display_name": "+1 415 555 0100"})]
        m = self._module(report=rows)
        m.handleEvent(self._ev())
        self.assertEqual(len(self._of("ACCOUNT_EXTERNAL_OWNED")), 1)
        self.assertEqual(self._of("RAW_RIR_DATA"), [])

    def test_profile_photo_links_are_never_stored(self):
        m = self._module()
        m.handleEvent(self._ev())
        everything = json.dumps([e.data for e in self.events])
        self.assertNotIn("photo.jpg", everything)
        self.assertNotIn("avatar", everything)

    def test_unlisted_detail_keys_are_dropped(self):
        rows = [_row("Registered", "Microsoft", "Auth", "https://a.example", extra={"display_name": "X", "internal_token": "secret"})]
        m = self._module(report=rows)
        m.handleEvent(self._ev())
        self.assertNotIn("secret", " ".join(self._of("RAW_RIR_DATA")))

    # ---- which numbers
    def test_each_number_is_checked_once_and_junk_is_skipped(self):
        m = self._module()
        for value in (NUMBER, "+1 (415) 555-0100", "4155550100", "-14155550100", "+0123456", "+12", "+1415555010011111",
                      "call me", "+1415555;rm -rf /"):
            m.handleEvent(self._ev(value))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][0][2], NUMBER)

    def test_normalise(self):
        self.assertEqual(sfp_tool_phonsint._normalise("+61 4 0000 0000"), "+61400000000")
        self.assertEqual(sfp_tool_phonsint._normalise("(+44) 7911-123456"), "+447911123456")
        self.assertIsNone(sfp_tool_phonsint._normalise("0400000000"))      # no country: never guessed
        self.assertIsNone(sfp_tool_phonsint._normalise(None))

    def test_the_number_of_numbers_is_capped(self):
        m = self._module(max_numbers=2)
        for i in range(6):
            m.handleEvent(self._ev(f"+1415555010{i}"))
        self.assertEqual(len(self.calls), 2)

    # ---- failures
    def test_a_missing_binary_is_reported_once_and_stops_the_module(self):
        m = self._module()
        m._find_binary = lambda: None
        m.handleEvent(self._ev())
        m.handleEvent(self._ev("+14155550101"))
        self.assertEqual(len(self.errors), 1)
        self.assertTrue(m.errorState)

    def test_no_report_is_an_error(self):
        m = self._module(report=None, returncode=1)
        m.handleEvent(self._ev())
        self.assertIn("produced no report", self.errors[0])

    def test_a_timeout_is_reported(self):
        m = self._module()
        mod.subprocess.run = lambda cmd, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 1))
        m.handleEvent(self._ev())
        self.assertIn("timed out", self.errors[0])

    def test_an_unreadable_report_is_an_error(self):
        m = self._module()

        def bad(cmd, **kw):
            open(cmd[cmd.index("-o") + 1], "w").write("not json")
            return MagicMock(returncode=0, stdout="", stderr="")
        mod.subprocess.run = bad
        m.handleEvent(self._ev())
        self.assertIn("Could not read phonsint's report", self.errors[0])

    def test_the_dict_form_of_a_report_is_understood_too(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"results": REPORT}, fh)
        try:
            self.assertEqual(len(sfp_tool_phonsint._parse_report(fh.name)), len(REPORT))
        finally:
            os.unlink(fh.name)

    # ---- whose numbers it will look up
    def test_it_does_nothing_in_a_scan_that_is_not_about_a_person(self):
        """In a domain scan the numbers found are other people's (staff on a company website)."""
        m = self._module()
        for target in ("INTERNET_NAME", "DOMAIN_NAME", "IP_ADDRESS", "NETBLOCK_OWNER", "BGP_AS_OWNER"):
            self.target_type = target
            m.handleEvent(self._ev())
        self.assertEqual(self.calls, [])

    def test_every_person_target_type_is_allowed(self):
        for target in ("HUMAN_NAME", "EMAILADDR", "USERNAME", "PHONE_NUMBER"):
            m = self._module()
            self.target_type = target
            m.handleEvent(self._ev())
            self.assertEqual(len(self.calls), 1, target)

    def test_the_restriction_can_be_turned_off(self):
        m = self._module(person_targets_only=False)
        self.target_type = "INTERNET_NAME"
        m.handleEvent(self._ev())
        self.assertEqual(len(self.calls), 1)

    def test_an_unknown_target_is_treated_as_not_a_person(self):
        m = self._module()
        m.getTarget = lambda: (_ for _ in ()).throw(RuntimeError("no scan"))
        m.handleEvent(self._ev())
        self.assertEqual(self.calls, [])
