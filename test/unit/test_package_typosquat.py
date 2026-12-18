"""The Package Typosquats module, with the npm, PyPI and OSV answers mocked."""
from __future__ import annotations

import json

from spiderfoot import SpiderFootEvent, SpiderFootTarget
from spiderfoot.sflib import SpiderFoot

from modules.sfp_package_typosquat import candidates, lookalike_reason, misspellings, normalise, sfp_package_typosquat

NPM_SEARCH = {"objects": [
    {"package": {"name": "examplecorp-sdk", "version": "1.0.0", "description": "SDK", "date": "2026-11-02T00:00:00Z",
                 "publisher": {"username": "mallory"}, "maintainers": [{"username": "mallory"}],
                 "links": {"npm": "https://www.npmjs.com/package/examplecorp-sdk"}}},
    {"package": {"name": "examplecorp", "version": "3.1.0", "description": "Official client",
                 "publisher": {"username": "examplecorp-bot"}, "maintainers": [{"username": "examplecorp-bot"}],
                 "links": {"homepage": "https://github.com/examplecorp/examplecorp-js"}}},
    {"package": {"name": "@examplecorp/ui", "version": "0.2.0", "publisher": {"username": "someone"},
                 "links": {"homepage": "https://www.examplecorp.com/ui"}}},
    {"package": {"name": "unrelated-thing", "version": "1.0.0"}},
]}

HOLDING = {"name": "exampelcorp", "dist-tags": {"latest": "0.0.1-security"},
           "time": {"created": "2025-03-01T00:00:00Z"},
           "versions": {"0.0.1-security": {"description": "security holding package"}}}

PYPI = {"info": {"summary": "Helpers", "version": "0.1", "author": "eve", "home_page": "",
                 "project_urls": {"Source": "https://github.com/eve/examplecorp-utils"}},
        "releases": {"0.1": [{"upload_time": "2026-10-01T12:00:00"}]}}


def _module(osv=None, **opts):
    m = sfp_package_typosquat()
    m.__name__ = "sfp_package_typosquat"
    m.setup(SpiderFoot({"_useragent": "t"}), {**opts, "_useragent": "t", "_fetchtimeout": 5})
    m.setTarget(SpiderFootTarget("examplecorp.com", "INTERNET_NAME"))
    m.calls, m.events, m.posts = [], [], []

    def fetch(url, method="GET", data=None, **kw):
        m.calls.append(url)
        if url.startswith("https://api.osv.dev/v1/querybatch"):
            m.posts.append(json.loads(data))
            if osv is None:
                return {"code": "503", "content": ""}
            queries = json.loads(data)["queries"]
            return {"code": "200", "content": json.dumps({"results": [
                {"vulns": [{"id": i} for i in osv.get((q["package"]["ecosystem"], q["package"]["name"]), [])]}
                for q in queries]})}
        if url.startswith("https://api.osv.dev/v1/vulns/"):
            return {"code": "200", "content": json.dumps({"summary": "Malicious code in exampelcorp (npm)"})}
        if "/-/v1/search" in url:
            return {"code": "200", "content": json.dumps(NPM_SEARCH)}
        if url == "https://registry.npmjs.org/exampelcorp":
            return {"code": "200", "content": json.dumps(HOLDING)}
        if url == "https://pypi.org/pypi/examplecorp-utils/json":
            return {"code": "200", "content": json.dumps(PYPI)}
        return {"code": "404", "content": "{}"}

    m.fetch_url = fetch
    m.notifyListeners = m.events.append
    return m


def _run(m, data="examplecorp.com"):
    m.handleEvent(SpiderFootEvent("DOMAIN_NAME", data, "t", SpiderFootEvent("ROOT", "examplecorp.com", "", None)))
    return m.events


def _of(events, kind):
    return [e.data for e in events if e.eventType == kind]


def test_names_and_misspellings():
    assert normalise("Example_Corp.SDK") == "example-corp-sdk"
    spelt = misspellings("acme")
    assert "acm" in spelt and "amce" in spelt and "accme" in spelt and "acne" in spelt and "a-cme" in spelt
    assert "acme" not in spelt
    names = [n for n, _ in candidates("examplecorp", 500)]
    assert names[0] == "examplecorp" and "examplecorp-sdk" in names and "py-examplecorp" in names
    assert len(names) == len({normalise(n) for n in names})
    assert len(candidates("examplecorp", 10)) == 10
    assert all(why != "misspelling of the brand" for _, why in candidates("examplecorp", 500, typos=False))


def test_search_results_are_kept_only_when_they_copy_the_brand():
    assert lookalike_reason("examplecorp-sdk", "examplecorp") == "brand with a suffix or prefix"
    assert lookalike_reason("@examplecorp/ui", "examplecorp") == "published under the brand's npm scope"
    assert lookalike_reason("exampelcorp", "examplecorp") == "misspelling of the brand"
    assert lookalike_reason("examplecorporation", "examplecorp") is None
    assert lookalike_reason("@someone/examplecorp", "examplecorp") == "the brand under another npm scope"
    assert lookalike_reason("unrelated-thing", "examplecorp") is None


def test_lookalikes_and_malware_are_reported():
    m = _module(osv={("npm", "exampelcorp"): ["MAL-2025-1234"]})
    out = _run(m)
    similar = _of(out, "SIMILAR_ACCOUNT_EXTERNAL")
    assert ("npm package examplecorp-sdk (brand with a suffix or prefix 'examplecorp')\n"
            "<SFURL>https://www.npmjs.com/package/examplecorp-sdk</SFURL>") in similar
    assert any(s.startswith("PyPI package examplecorp-utils") for s in similar)
    assert any(s.startswith("npm package exampelcorp (misspelling") for s in similar)
    # the scoped package links to the target's own domain, so it is taken as the target's own
    assert not any("@examplecorp/ui" in s for s in similar)
    vulns = _of(out, "VULNERABILITY_GENERAL")
    assert len(vulns) == 1
    assert vulns[0].startswith("Known-malicious npm package exampelcorp, lookalike of 'examplecorp': MAL-2025-1234 "
                               "(Malicious code in exampelcorp (npm)). The registry has taken it down")
    assert "<SFURL>https://osv.dev/vulnerability/MAL-2025-1234</SFURL>" in vulns[0]
    raw = "\n".join(_of(out, "RAW_RIR_DATA"))
    assert "Maintainers: mallory" in raw and "First published: 2026-10-01" in raw


def test_osv_is_asked_once_for_every_name_in_both_registries():
    m = _module(osv={})
    _run(m)
    assert len(m.posts) == 1
    asked = {(q["package"]["ecosystem"], q["package"]["name"]) for q in m.posts[0]["queries"]}
    assert ("npm", "examplecorp") in asked and ("PyPI", "examplecorp") in asked and ("PyPI", "py-examplecorp") in asked
    assert ("npm", "@examplecorp/ui") in asked


def test_an_npm_holding_package_is_reported_when_osv_does_not_answer():
    m = _module(osv=None)
    out = _run(m)
    vulns = _of(out, "VULNERABILITY_GENERAL")
    assert vulns == ["Malicious npm package exampelcorp, lookalike of 'examplecorp': npm removed it for security "
                     "reasons and holds the name\n<SFURL>https://www.npmjs.com/package/exampelcorp</SFURL>"]
    assert not m.errorState


def test_own_accounts_are_not_reported():
    out = _run(_module(osv={}, own_accounts="examplecorp-bot, Mallory"))
    similar = _of(out, "SIMILAR_ACCOUNT_EXTERNAL")
    assert not any(s.startswith("npm package examplecorp ") or "examplecorp-sdk" in s for s in similar)


def test_each_brand_is_checked_once_and_short_brands_are_skipped():
    m = _module(osv={}, check_pypi=False)
    _run(m)
    first = len(m.calls)
    _run(m, "examplecorp.com.au")
    assert len(m.calls) == first
    assert not any("pypi.org" in c for c in m.calls)
    short = _module(osv={})
    _run(short, "abc.com")
    assert short.calls == []


def test_extra_brands_from_the_options():
    m = _module(osv={}, brands="Widgetly", check_npm=False)
    _run(m)
    assert "https://pypi.org/pypi/widgetly/json" in m.calls and "https://pypi.org/pypi/examplecorp/json" in m.calls


def test_the_module_type():
    from spiderfoot.module_type import traits
    found = traits(sfp_package_typosquat.module_type)
    assert "passive" in found and "third_party" in found and "keyed" not in found and "invasive" not in found


def test_it_joins_the_passive_and_footprint_profiles():
    from test.unit.test_edge_gateway import _resolved
    resolved = _resolved()
    for name in ("passive-only", "quick-recon", "full-footprint", "investigate"):
        assert "sfp_package_typosquat" in resolved[name], name


def test_the_most_telling_lookalikes_are_reported_first():
    m = _module(osv={("npm", "exampelcorp"): ["MAL-2025-1234"]}, max_results=2)
    similar = _of(_run(m), "SIMILAR_ACCOUNT_EXTERNAL")
    assert [s.split(" (")[0] for s in similar] == ["npm package exampelcorp", "npm package examplecorp"]
