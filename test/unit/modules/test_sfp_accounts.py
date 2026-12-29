from __future__ import annotations

"""Tests for sfp_accounts module."""

import pytest
import unittest

from modules.sfp_accounts import sfp_accounts
from spiderfoot.sflib import SpiderFoot
from test.unit.utils.test_module_base import TestModuleBase
from test.unit.utils.test_helpers import safe_recursion


class TestModuleAccounts(TestModuleBase):

    def test_opts(self):
        module = sfp_accounts()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_accounts()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_accounts()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_accounts()
        self.assertIsInstance(module.producedEvents(), list)

    def test_checkSites_normal_case_still_works(self):
        """Baseline regression check: checkSites()'s new overall deadline
        (added 2026-11-13 - see sfp_s3bucket's test for the full incident
        this guards against, the same pattern applied via sequential
        thread.join() here instead of a threading.enumerate() busy-wait)
        must not change behaviour for the common case where every check
        returns quickly.
        """
        sf = SpiderFoot(self.default_options)
        module = sfp_accounts()
        module.setup(sf, {'_fetchtimeout': 5, 'batch_size': 2})

        module.checkSite = lambda name, site: None  # returns immediately

        result = module.checkSites(
            'testuser', sites=[{'name': 'site-a'}, {'name': 'site-b'}])

        self.assertEqual(result, [])

    def test_checkSites_slow_but_progressing_run_is_not_cut_short(self):
        """20 threads legitimately take longer than a flat total deadline to work through hundreds of
        sites; the old 30 s total deadline cut every username short and skipped the rest. As long as
        checks keep completing, the run must finish."""
        import time
        sf = SpiderFoot(self.default_options)
        module = sfp_accounts()
        module.setup(sf, {'_fetchtimeout': 0, 'batch_size': 2})
        module.STALL_FLOOR = 1
        done = []

        def slow_check(name, site):
            time.sleep(0.3)           # each check is quick, but 8 of them over 2 threads take ~1.2 s > STALL_FLOOR
            done.append(site['name'])

        module.checkSite = slow_check
        module.error = lambda *a, **k: self.fail("a progressing run must not be abandoned")
        module.checkSites('testuser', sites=[{'name': f's{i}'} for i in range(8)])
        self.assertEqual(len(done), 8)

    def test_checkSites_abandons_when_nothing_makes_progress(self):
        """A genuinely hung check must still not block the scan forever."""
        import threading
        import time
        sf = SpiderFoot(self.default_options)
        module = sfp_accounts()
        module.setup(sf, {'_fetchtimeout': 0, 'batch_size': 1})
        module.STALL_FLOOR = 1
        release = threading.Event()
        module.checkSite = lambda name, site: release.wait(30)
        errors = []
        module.error = lambda msg, *a, **k: errors.append(msg)
        start = time.monotonic()
        module.checkSites('testuser', sites=[{'name': 'hung'}])
        release.set()
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(len(errors), 1)
        self.assertIn('stopped making progress', errors[0])

    def setUp(self):
        """Set up before each test."""
        super().setUp()
        # Register event emitters if they exist
        if hasattr(self, 'module'):
            self.register_event_emitter(self.module)

    def tearDown(self):
        """Clean up after each test."""
        super().tearDown()


# ---------------------------------------------------------------------------------------------------------------
# Name-scan false positives (2026-11-16): a site's search page was reported as an account ("Scribd ... /search?query=
# jane.mary.example&verbatim=true"), and a dotted name produced impossible nested subdomains.

from spiderfoot.sflib import SpiderFoot as _SF
from modules.sfp_accounts import sfp_accounts as _Accounts

_SEARCH_SITE = {"name": "ExampleDocs", "cat": "hobby", "uri_check": "https://docs.example/search?query={account}&verbatim=true",
                "e_code": 200, "e_string": "results", "m_code": 404, "m_string": "no results"}
_SUBDOMAIN_SITE = {"name": "ExampleBlogs", "cat": "blog", "uri_check": "https://{account}.blogs.example/",
                   "e_code": 200, "e_string": "welcome", "m_code": 404, "m_string": "gone"}
_PROFILE_SITE = {"name": "ExampleSocial", "cat": "social", "uri_check": "https://social.example/u/{account}",
                 "e_code": 200, "e_string": "profile", "m_code": 404, "m_string": "gone"}


class TestAccountsFalsePositives(TestModuleBase):

    def _module(self, content="profile results welcome"):
        m = _Accounts()
        m.__name__ = "sfp_accounts"
        m.opts = dict(_Accounts.opts, _fetchtimeout=5, _useragent="t", musthavename=False)
        m.siteResults = {}
        import threading
        m.lock = threading.Lock()
        self.fetched = []

        def fake(url, **kw):
            self.fetched.append(url)
            return {"code": "200", "content": content}
        m.fetch_url = fake
        m.debug = lambda *a, **k: None
        return m

    def test_a_dotted_name_is_not_checked_as_a_subdomain(self):
        m = self._module()
        m.checkSite("jane.mary.example", _SUBDOMAIN_SITE)
        assert not self.fetched and not m.siteResults                       # no request, no result

    def test_a_plain_name_is_still_checked_as_a_subdomain(self):
        m = self._module()
        m.checkSite("janeexample", _SUBDOMAIN_SITE)
        assert self.fetched == ["https://janeexample.blogs.example/"]
        assert list(m.siteResults.values()) == [True]

    def test_a_dotted_name_is_still_checked_on_ordinary_profile_urls(self):
        m = self._module()
        m.checkSite("jane.example", _PROFILE_SITE)
        assert self.fetched == ["https://social.example/u/jane.example"]

    def test_a_search_page_check_still_reports_but_says_how_weak_the_evidence_is(self):
        m = self._module()
        m.checkSite("jane.mary.example", _SEARCH_SITE)
        (text, found), = m.siteResults.items()
        assert found is True
        assert "ExampleDocs (Category: hobby)" in text and "<SFURL>" in text
        assert "weak evidence" in text and "search page" in text

    def test_a_profile_check_carries_no_weakness_note(self):
        m = self._module()
        m.checkSite("janeexample", _PROFILE_SITE)
        (text, found), = m.siteResults.items()
        assert found is True and "weak evidence" not in text

    def test_the_weak_check_pattern_matches_search_urls_only(self):
        weak = _Accounts.WEAK_CHECK
        for url in ("https://x.example/search?query={account}", "https://x.example/?q={account}",
                    "https://x.example/find?search={account}", "https://x.example/search/{account}"):
            assert weak.search(url), url
        for url in ("https://x.example/u/{account}", "https://{account}.x.example/", "https://x.example/research/{account}",
                    "https://x.example/profile?id={account}"):
            assert not weak.search(url), url


class TestAccountsUnreachableSites(TestModuleBase):
    """A site that did not answer was not checked: the scan log says so (12 Dec 2026)."""

    def _module(self, answers):
        m = _Accounts()
        m.__name__ = "sfp_accounts"
        m.opts = dict(_Accounts.opts, _fetchtimeout=5, _useragent="t", musthavename=False)
        m.siteResults, m.unreachable, m.unreachableReported, m.silent = {}, set(), set(), {}
        import threading
        m.lock = threading.Lock()
        m.fetch_url = lambda url, **kw: answers[url.split("//")[1].split("/")[0]]
        m.debug = lambda *a, **k: None
        m.warnings = []
        m.warning = m.warnings.append
        return m

    @staticmethod
    def _site(host):
        return {"name": host, "cat": "social", "uri_check": f"https://{host}/u/{{account}}",
                "e_code": 200, "e_string": "profile", "m_code": 404, "m_string": "gone"}

    def test_a_timeout_or_a_503_is_reported_but_a_404_is_not(self):
        answers = {"up.example": {"code": "200", "content": "profile of janeexample"},
                   "gone.example": {"code": "404", "content": "gone"},
                   "empty404.example": {"code": "404", "content": ""},
                   "slow.example": {"code": None, "content": None, "status": "Timeout"},
                   "down.example": {"code": "503", "content": "no healthy upstream"},
                   "none.example": None}
        m = self._module(answers)
        found = m.checkSites("janeexample", sites=[self._site(h) for h in answers])
        assert len(found) == 1 and "up.example" in found[0]
        assert m.unreachable == {"slow.example", "down.example", "none.example"}
        (line,) = m.warnings
        assert line.startswith("3 of 6 account sites gave no usable answer, so accounts there were not checked")
        assert "down.example, none.example, slow.example" in line

    def test_a_site_is_named_only_the_first_time(self):
        answers = {"slow.example": {"code": None, "content": None}, "up.example": {"code": "200", "content": "profile"}}
        m = self._module(answers)
        sites = [self._site(h) for h in answers]
        m.checkSites("firstuser", sites=sites)
        m.checkSites("seconduser", sites=sites)
        assert "Not seen before: slow.example" in m.warnings[0]
        assert m.warnings[1] .startswith("1 of 2 account sites gave no usable answer, so accounts there were not checked yet. They")

    def test_nothing_is_said_when_every_site_answers(self):
        m = self._module({"up.example": {"code": "200", "content": "profile"}})
        m.checkSites("janeexample", sites=[self._site("up.example")])
        assert m.warnings == []

    def test_a_long_list_is_cut_short(self):
        answers = {f"s{i:02}.example": {"code": None, "content": None} for i in range(20)}
        m = self._module(answers)
        m.checkSites("janeexample", sites=[self._site(h) for h in answers])
        assert "s14.example and 5 more" in m.warnings[0]
