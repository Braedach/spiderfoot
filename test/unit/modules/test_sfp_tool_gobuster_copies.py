"""gobuster skips a folder as a copy only for the same host name, and testing more hosts stays inside the scope."""
from __future__ import annotations

import pytest

from modules.sfp_tool_gobuster import sfp_tool_gobuster
from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.scan.scope_policy import ScopePolicy

PAGE = "<html><h1>Welcome</h1><p>the same default page everywhere</p></html>"


class Module(sfp_tool_gobuster):
    def __init__(self, tmp_path, works=True):
        super().__init__()
        self.__name__ = "sfp_tool_gobuster"
        tool = tmp_path / "gobuster"
        tool.write_text("")
        self.opts = {**type(self).opts, "gobuster_path": str(tool), "wordlist": str(tool)}
        self.results, self._dir_prints, self._runs = {}, {}, 0
        self.works, self.ran = works, []

    def fetch_url(self, url, **kwargs):
        return {"code": "200", "content": PAGE}

    def _detect_soft_404(self, url):
        return None

    def _brute_force(self, cmd, url, wordlist):
        self.ran.append(url)
        return [] if self.works else None

    def notifyListeners(self, event):
        pass

    def visit(self, url):
        self.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", url, "sfp_spider", SpiderFootEvent("ROOT", "x", "", None)))


@pytest.mark.parametrize("second", ["http://b.example.com/", "https://b.example.com:8443/", "http://203.0.113.10/"])
def test_another_host_with_the_same_page_is_brute_forced(tmp_path, second):
    module = Module(tmp_path)
    module.visit("http://a.example.com/")
    module.visit(second)
    assert module.ran == ["http://a.example.com/", second]


@pytest.mark.parametrize("second", ["https://a.example.com/", "http://a.example.com:8080/", "http://A.example.com:81/"])
def test_the_same_host_over_another_scheme_or_port_is_a_copy(tmp_path, second):
    module = Module(tmp_path)
    module.visit("http://a.example.com/")
    module.visit(second)
    assert module.ran == ["http://a.example.com/"]
    assert module._runs == 1        # the copy does not use up the limit


def test_a_folder_that_was_not_brute_forced_does_not_stand_for_its_copies(tmp_path):
    module = Module(tmp_path, works=False)
    module.visit("http://a.example.com/")
    module.visit("https://a.example.com/")
    assert module.ran == ["http://a.example.com/", "https://a.example.com/"]


def test_the_page_comparison_of_an_out_of_scope_host_is_refused_by_the_scope_guard():
    target = SpiderFootTarget("example.com", "INTERNET_NAME")
    target.scopePolicy = ScopePolicy(target, "enforce", resolver=lambda name: [])
    module = sfp_tool_gobuster()
    module.__name__ = "sfp_tool_gobuster"
    module.getTarget = lambda: target
    assert module._scope_egress_blocked("http://elsewhere.invalid/")["status"] == "scope-guard"
