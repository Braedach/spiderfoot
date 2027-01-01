"""sfp_tool_arjun reads both arjun output formats and does not default to the 15-minute stable mode."""
import json
from unittest.mock import MagicMock, patch

import pytest

from spiderfoot import SpiderFootEvent
from modules.sfp_tool_arjun import sfp_tool_arjun


def make():
    m = sfp_tool_arjun()
    m.sf = MagicMock()
    m.opts = dict(sfp_tool_arjun.opts)
    m.results = {}
    m._runs = 0
    m._set_paths = {}
    m._skipped, m._skipped_said, m._front_pages, m._tested, m._host_used = {}, {}, {}, {}, {}
    m.errorState = False
    m.notifyListeners = MagicMock()
    m.checkForStop = MagicMock(return_value=False)
    m.__name__ = "sfp_tool_arjun"
    return m


def run_with_output(payload):
    m = make()

    def fake_run(cmd, **kw):
        with open(cmd[cmd.index("-oJ") + 1], "w") as f:
            json.dump(payload, f)
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch.object(sfp_tool_arjun, "_find_binary", return_value="/bin/arjun"), \
            patch("modules.sfp_tool_arjun.subprocess.run", side_effect=fake_run) as run:
        m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", "http://h/search.jsp", "sfp_spider", None))
    return m, run


@pytest.mark.parametrize("payload", [
    {"http://h/search.jsp": {"headers": {"A": "b"}, "method": "GET", "params": ["query"]}},   # arjun 2.x
    {"http://h/search.jsp": ["query"]},                                                         # older arjun
])
def test_both_output_formats_produce_a_form_url(payload):
    m, _ = run_with_output(payload)
    urls = [c.args[0].data for c in m.notifyListeners.call_args_list if c.args[0].eventType == "URL_FORM"]
    assert urls == ["http://h/search.jsp?query=FUZZ"]


def test_stable_mode_is_off_by_default():
    m, run = run_with_output({})
    assert "--stable" not in run.call_args.args[0]


@pytest.mark.parametrize("url", ["http://h/app.js", "http://h/style.css?v=2", "http://h/logo.GIF", "http://h/a.xls"])
def test_static_files_are_not_tested(url):
    m = make()
    with patch.object(sfp_tool_arjun, "_find_binary", return_value="/bin/arjun"), \
            patch("modules.sfp_tool_arjun.subprocess.run") as run:
        m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", url, "sfp_spider", None))
    run.assert_not_called()


def test_the_active_profiles_pin_arjun_to_fast_mode():
    from spiderfoot.scan.scan_profile import ProfileManager
    pm = ProfileManager()
    for name in ("web-app-test", "tools-only"):
        assert pm.get(name).module_options["sfp_tool_arjun"] == {"stable": False, "run_timeout": 300}


def test_the_globals_noise_parameter_is_never_reported():
    m, _ = run_with_output({"http://h/search.jsp": {"params": ["GLOBALS"]}})
    assert not any(c.args[0].eventType == "URL_FORM" for c in m.notifyListeners.call_args_list)


def test_the_same_parameters_on_many_paths_of_one_host_are_treated_as_a_catch_all():
    m = make()
    done = MagicMock(returncode=0, stdout="", stderr="")
    emitted = []
    with patch.object(sfp_tool_arjun, "_find_binary", return_value="/bin/arjun"):
        for path in ("a", "b", "c", "d"):
            url = f"http://h/{path}"

            def fake_run(cmd, url=url, **kw):
                with open(cmd[cmd.index("-oJ") + 1], "w") as f:
                    json.dump({url: {"params": ["token"]}}, f)
                return done

            with patch("modules.sfp_tool_arjun.subprocess.run", side_effect=fake_run):
                m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", url, "sfp_spider", None))
    forms = [c.args[0].data for c in m.notifyListeners.call_args_list if c.args[0].eventType == "URL_FORM"]
    assert len(forms) == 2                      # the first two are kept, the third and later are dropped


def handed_to_arjun(urls, front_page=None, **opts):
    """The addresses arjun is run on, out of those found."""
    m = make()
    m.opts.update(opts)
    m.info = MagicMock()
    m.fetch_url = MagicMock(side_effect=lambda url, **kw: {"code": "200", "content": front_page(url) if front_page else ""})
    ran = []

    def fake_run(cmd, **kw):
        ran.append(cmd[cmd.index("-u") + 1])
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch.object(sfp_tool_arjun, "_find_binary", return_value="/bin/arjun"), \
            patch("modules.sfp_tool_arjun.subprocess.run", side_effect=fake_run):
        for url in urls:
            m.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", url, "sfp_spider", None))
    return m, ran


@pytest.mark.parametrize("url", ["http://h/_app/immutable/chunks/clear", "http://h/assets/built/%url%",
                                 "http://h/images/.git/logs", "http://h/render/https:/www.example.com",
                                 "http://h/a/{{id}}"])
def test_build_files_and_broken_addresses_are_not_tested(url):
    assert handed_to_arjun([url])[1] == []


@pytest.mark.parametrize("url", ["http://h/assets/search.php", "http://h/images/view?id=1", "http://h/static/login",
                                 "http://h/assets", "http://h/docs/api"])
def test_what_may_take_parameters_is_still_tested(url):
    assert handed_to_arjun([url])[1] == [url]


def test_one_documentation_page_in_many_languages_and_forms_is_tested_once():
    urls = ["http://h/docs/de/setup", "http://h/docs/fr/setup", "https://h/docs/zh-TW/setup/",
            "http://h/docs/de/other", "http://h/login", "https://h/login/"]
    assert handed_to_arjun(urls)[1] == ["http://h/docs/de/setup", "http://h/docs/de/other", "http://h/login"]


def test_a_proxys_page_on_an_extra_port_is_tested_on_one_host_only():
    def front_page(url):
        token = "a" * 20 + url.split("//")[1].split(".")[0]
        return f'<meta name="csrf" content="{token}">' + "<p>Sign in</p>" * 60
    urls = ["http://one.lan:81/login.html", "http://one.lan:81/reset", "http://two.lan:81/login.html",
            "http://two.lan:81/reset", "http://two.lan/search"]
    m, ran = handed_to_arjun(urls, front_page)
    assert ran == ["http://one.lan:81/login.html", "http://one.lan:81/reset", "http://two.lan/search"]
    assert m.fetch_url.call_count == 2          # one front page for each host and extra port
    m.finish()
    assert "2 (same application on the same port of another host)" in m.info.call_args.args[0]


def test_an_address_with_parameters_is_tested_after_its_bare_build_path_was_left_out():
    urls = ["http://h/_next/static/view", "http://h/_next/static/view?id=1", "http://h/_next/static/view?id=2"]
    assert handed_to_arjun(urls)[1] == [urls[1]]                # ?id=2 is the same endpoint as ?id=1
    assert handed_to_arjun(urls[::-1])[1] == [urls[2]]


def test_a_second_host_with_the_same_front_page_is_still_tested_where_it_has_parameters_or_scripts():
    page = lambda url: "<p>Welcome</p>" * 60           # the same page on both hosts
    urls = ["http://a.lan:8080/", "http://a.lan:8080/about", "http://b.lan:8080/search.php?q=1",
            "http://b.lan:8080/list?x=1",
            "http://b.lan:8080/run.jsp", "http://b.lan:8080/about"]
    m, ran = handed_to_arjun(urls, page)
    assert ran == ["http://a.lan:8080/", "http://a.lan:8080/about", "http://b.lan:8080/search.php?q=1",
                   "http://b.lan:8080/list?x=1", "http://b.lan:8080/run.jsp"]    # only the plain page is a copy
    m.finish()
    assert "1 (same application on the same port of another host)" in m.info.call_args.args[0]


def test_an_address_kept_despite_a_matching_front_page_still_counts_against_the_limits():
    page = lambda url: "<p>Welcome</p>" * 60
    urls = ["http://a.lan:8080/", "http://b.lan:8080/p1.php", "http://b.lan:8080/p2.php", "http://b.lan:8080/p3.php"]
    m, ran = handed_to_arjun(urls, page, max_targets_per_host=2)
    assert ran == ["http://a.lan:8080/", "http://b.lan:8080/p1.php", "http://b.lan:8080/p2.php"]
    assert handed_to_arjun(urls, page, max_targets=2)[1] == ["http://a.lan:8080/", "http://b.lan:8080/p1.php"]


def test_a_query_address_is_tested_after_its_plain_page_was_left_out_as_a_copy():
    page = lambda url: "<p>Welcome</p>" * 60
    urls = ["http://a.lan:81/search", "http://b.lan:81/search", "http://b.lan:81/search", "http://b.lan:81/search?q=1"]
    m, ran = handed_to_arjun(urls, page)
    assert ran == ["http://a.lan:81/search", "http://b.lan:81/search?q=1"]
    m.finish()
    assert "1 (same application on the same port of another host)" in m.info.call_args.args[0]     # counted once


def test_different_applications_on_the_same_port_are_all_tested():
    urls = ["http://one.lan:8080/a", "http://two.lan:8080/a"]
    assert handed_to_arjun(urls, lambda url: url * 60)[1] == urls
    assert handed_to_arjun(urls, lambda url: "Unauthorized")[1] == urls     # too short to call them the same


def test_one_host_cannot_use_up_the_total():
    urls = [f"http://a.lan/p{n}" for n in range(5)] + ["http://b.lan/p"]
    m, ran = handed_to_arjun(urls, max_targets_per_host=2)
    assert ran == ["http://a.lan/p0", "http://a.lan/p1", "http://b.lan/p"]
    assert "3 target(s) on 1 host(s)" in m.not_checked


def test_the_default_limits():
    assert (sfp_tool_arjun.opts["max_targets"], sfp_tool_arjun.opts["max_targets_per_host"]) == (250, 50)


@pytest.mark.parametrize("url", ["http://h/api/v1/assets/search", "http://h/api/images/upload",
                                 "http://h/assets/login", "http://h/images/view", "http://h/api/v1/assets/export.json",
                                 "http://h/api/images/v1.0", "http://h/img/avatar/j.smith"])
def test_routes_named_like_asset_folders_are_tested(url):
    assert handed_to_arjun([url])[1] == [url]


@pytest.mark.parametrize("url", ["http://h/assets/app.4f2a.mjs", "http://h/img/photos/a.avif", "http://h/fonts/x.eot"])
def test_files_in_asset_folders_are_not_tested(url):
    assert handed_to_arjun([url])[1] == []


def test_a_matching_front_page_alone_does_not_make_another_host_a_copy():
    page = lambda url: "<p>Please sign in</p>" * 60
    urls = ["https://one.lan:8443/api/users", "https://two.lan:8443/api/orders", "https://two.lan:8443/admin/export",
            "https://two.lan:8443/api/users"]
    assert handed_to_arjun(urls, page)[1] == urls[:3]


def test_a_page_past_a_limit_does_not_stand_for_the_same_page_on_another_host():
    page = lambda url: "<p>Welcome</p>" * 60
    urls = ["http://a.lan:81/x", "http://a.lan:81/y", "http://b.lan:81/y"]
    assert handed_to_arjun(urls, page, max_targets_per_host=1)[1] == ["http://a.lan:81/x", "http://b.lan:81/y"]
