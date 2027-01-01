"""ffuf does not ask the whole list twice for one site, and stops on a folder that answers every path."""
from __future__ import annotations

import urllib.parse
import uuid
from unittest.mock import patch

import pytest

from modules.sfp_tool_ffuf import _steady_print, sfp_tool_ffuf
from spiderfoot import SpiderFootEvent


class Site(sfp_tool_ffuf):
    """A module whose web and whose ffuf runs are made up: ``pages(url)`` answers, ``found`` is what matches."""

    def __init__(self, pages, found=(), **options):
        super().__init__()
        self.__name__ = "sfp_tool_ffuf"
        self.opts = {**type(self).opts, **options}
        self.results, self._subdirs = {}, {}
        self._sites, self._copied = {}, {}
        self.pages, self.found = pages, found
        self.asked, self.runs, self.emitted, self.said = [], [], [], []

    def _get(self, url):
        self.asked.append(url)
        return self.pages(url)

    def _find_binary(self):
        return "ffuf"

    def _fuzz(self, binary, base_url, wordlist):
        with open(wordlist, encoding="utf-8") as handle:
            self.runs.append((base_url, handle.read().split()))
        self._complete = True
        return [{"url": base_url.replace("FUZZ", word), "status": 200, "length": 1} for word in self.found]

    def notifyListeners(self, event):
        self.emitted.append(event.data)

    def info(self, message):
        self.said.append(message)

    def visit(self, url):
        self.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", url, "sfp_spider", SpiderFootEvent("ROOT", "x", "", None)))


@pytest.fixture(autouse=True)
def one_address(tmp_path):
    words = tmp_path / "words.txt"
    words.write_text("admin\nlogin\nother\n")
    with patch.dict(sfp_tool_ffuf.opts, {"wordlist": str(words)}), \
            patch("modules.sfp_tool_ffuf.target_rate.addresses", return_value=["10.0.0.1"]):
        yield


def login_page(url):
    """As a proxy's sign-in page on every name: a new token in each answer, and every path leads to it."""
    if urllib.parse.urlsplit(url).path != "/login.html":
        return 307, "/login.html", ""
    return 200, "", f'<meta name="x.token" content="{uuid.uuid4().hex}"><h1>Sign in</h1>' + "<p>text</p>" * 30


def test_a_copy_is_only_asked_for_what_the_first_site_had():
    module = Site(login_page, found=("admin",))
    module.visit("http://one.example.com:81/")
    module.visit("http://two.example.com:81/")
    assert module.runs[0] == ("http://one.example.com:81/FUZZ", ["admin", "login", "other"])
    assert module.runs[1] == ("http://two.example.com:81/FUZZ", ["admin"])
    assert "http://two.example.com:81/admin" in module.emitted
    assert module._runs == 1        # the copy does not use up the limit of sites


def test_a_copy_of_a_folder_without_matches_is_not_fuzzed():
    module = Site(login_page)
    module.visit("http://one.example.com:81/")
    module.visit("http://two.example.com:81/")
    assert len(module.runs) == 1
    assert any("had no matches" in line for line in module.said)


@pytest.mark.parametrize("pages", [
    lambda url: (200, "", f"<h1>{urllib.parse.urlsplit(url).netloc.split('.')[0]}</h1>"),     # different front pages
    lambda url: (403, "", "denied"),                                                          # nothing to go by
    lambda url: None,
])
def test_sites_that_can_not_be_told_to_be_copies_are_fuzzed_in_full(pages):
    module = Site(pages, found=("admin",))
    module.visit("http://one.example.com:81/")
    module.visit("http://two.example.com:81/")
    assert [len(words) for _, words in module.runs] == [3, 3]


def test_copies_are_fuzzed_in_full_with_a_sign_in_or_when_turned_off():
    for options in ({"skip_copies": False}, {}):
        module = Site(login_page, found=("admin",), **options)
        with patch("modules.sfp_tool_ffuf.auth_headers.flag_args", return_value=["-H", "a"] if not options else []):
            module.visit("http://one.example.com:81/")
            module.visit("http://two.example.com:81/")
        assert [len(words) for _, words in module.runs] == [3, 3]


def test_plain_http_that_only_forwards_is_fuzzed_over_https_once():
    def pages(url):
        if url.startswith("http://"):
            return 307, "https://" + url[7:], ""
        return 404, "", "no"

    module = Site(pages)
    module.visit("http://a.example.com/")
    module.visit("https://a.example.com/")
    assert [url for url, _ in module.runs] == ["https://a.example.com/FUZZ"]


@pytest.mark.parametrize("location", ["https://a.example.com/", "https://elsewhere.example.org/{path}", "/login"])
def test_http_that_sends_paths_anywhere_else_is_fuzzed(location):
    def pages(url):
        if url.startswith("http://"):
            return 307, location.format(path=urllib.parse.urlsplit(url).path[1:]), ""
        return 404, "", "no"

    module = Site(pages)
    module.visit("http://a.example.com/")
    assert module.runs[0][0] == "http://a.example.com/FUZZ"


def test_a_redirect_off_the_site_is_not_followed():
    module = Site(lambda url: (307, "https://www.example.org/", ""))
    assert module._page("https://a.example.com/x")[0] == 307
    assert module.asked == ["https://a.example.com/x"]


def test_pages_that_change_throughout_have_no_print():
    assert _steady_print("a b c d e f g", "h i j k l m n") is None
    assert _steady_print("", "") is None


def test_a_folder_that_matches_everything_is_not_asked_further(tmp_path):
    words = tmp_path / "many.txt"
    words.write_text("".join(f"w{n}\n" for n in range(1000)))
    module = Site(lambda url: None)
    module.opts.update({"wordlist": str(words), "catchall_threshold": 50, "_targetrate": 0})
    batches = []

    def run_once(binary, base_url, wordlist, extensions, rate, seconds):
        with open(wordlist, encoding="utf-8") as handle:
            batch = handle.read().split()[:100]
        batches.append(batch)
        audit = type("Audit", (), {"asked": len(batch), "answered": set(batch), "refused": set(), "wait": 0.0})()
        return [{"url": base_url.replace("FUZZ", word), "status": 200} for word in batch], audit

    module._run_once = run_once
    with patch("modules.sfp_tool_ffuf.refused_paths.fits", side_effect=lambda left, rate: min(left, 100)):
        results = sfp_tool_ffuf._fuzz(module, "ffuf", "https://a.example.com/FUZZ", str(words))
    assert len(batches) == 1 and len(results) == 100
    assert module._refused.unchecked == {}
    assert any("not asking for the other 900" in line for line in module.said)


def test_a_copy_under_another_host_name_is_listed_as_not_checked():
    module = Site(login_page, found=("admin",))
    module.visit("http://one.example.com:81/")
    module.visit("http://two.example.com:81/")
    module.visit("http://three.example.com:81/")
    assert module.not_checked.startswith("ffuf did not fuzz 2 folder(s) in full")
    assert "http://two.example.com:81/, http://three.example.com:81/" in module.not_checked
    assert "one.example.com" not in module.not_checked


def test_a_copy_that_is_not_asked_at_all_is_listed_too():
    module = Site(login_page)
    module.visit("http://one.example.com:81/")
    module.visit("http://two.example.com:81/")
    assert len(module.runs) == 1
    assert "http://two.example.com:81/" in module.not_checked


def test_sites_fuzzed_in_full_are_not_listed():
    module = Site(lambda url: (200, "", f"<h1>{urllib.parse.urlsplit(url).netloc.split('.')[0]}</h1>"))
    module.visit("http://one.example.com:81/")
    module.visit("http://two.example.com:81/")
    assert len(module.runs) == 2
    assert not getattr(module, "not_checked", "")
