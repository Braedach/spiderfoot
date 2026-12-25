"""A refusal that a service sends as an ordinary answer (HTTP 200) must not look like "nothing found"."""
from __future__ import annotations

import importlib
import json
import time
from unittest.mock import MagicMock

import pytest

from modules.sfp_adblock import sfp_adblock
from modules.sfp_citadel import sfp_citadel
from modules.sfp_greensnow import sfp_greensnow
from modules.sfp_hackertarget import sfp_hackertarget
from modules.sfp_haveibeenpwned import sfp_haveibeenpwned
from spiderfoot import SpiderFoot, SpiderFootEvent, SpiderFootTarget
from spiderfoot.module_type import Contact, ReachOut, read_declared_types
from spiderfoot.plugins import quota_guard, refusal, shared_answers, shared_rate
from spiderfoot.scan import module_outcomes as mo
from test.unit.test_web_search_coverage import ok, scan

IP, OTHER_IP = ("IP_ADDRESS", "192.0.2.10"), ("IP_ADDRESS", "192.0.2.11")
TARGET = ("192.0.2.10", "IP_ADDRESS")
USED_UP = "API count exceeded - Increase Quota with Membership"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    monkeypatch.setattr(sfp_hackertarget, "shared_gap", 0.0)
    shared_rate.reset()
    yield
    shared_rate.reset()


def end(name, module):
    found = mo.outcome(name, module)
    return found["state"], found.get("reason"), found.get("detail", "")


# -- Reading an answer ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind, body", [
    ("quota", USED_UP),
    ("quota", {"error": "Daily request limit exceeded for this account"}),
    ("quota", {"success": False, "error": {"code": 104, "info": "Your monthly usage limit has been reached."}}),
    ("quota", {"status": 0, "reason": "Insufficient credits"}),
    ("rate-limited", {"status": "0", "message": "NOTOK", "result": "Max rate limit reached"}),
    ("rate-limited", {"errors": [{"message": "Too many requests, slow down"}]}),
    ("rate-limited", {"error": True, "reason": "RateLimited", "message": "Too many requests"}),
    ("key-refused", {"result": {"code": 101, "msg": "Invalid API Key"}}),
    ("key-refused", {"message": "Unauthorized"}),
    ("key-refused", "<html><head><title>Just a moment...</title></head><body></body></html>"),
])
def test_refusals_are_recognised(kind, body):
    found = refusal.read(ok(body))
    assert found and found[0] == kind and found[1]


@pytest.mark.parametrize("body", [
    "", "one.example\ntwo.example", "No DNS A records found", {"error": "Not found"}, {"message": "ok", "count": 0},
    {"status": "success", "data": []}, {"message": "No results for this key"}, [{"error": "rate limit exceeded"}],
    {"message": "Rate limit exceeded", "results": [{"ip": "192.0.2.1"}]},                       # results came with it
    {"posts": [{"title": "Invalid API key", "text": "quota exceeded"}]}, {"name": "quota exceeded"},
    "<html><head><title>Example shop</title></head><body>Too many requests is an HTTP status</body></html>",
    "# list\n" + "192.0.2.1\n" * 50, {"credits_remaining": 0, "message": "found"},
    # Results that are about such words
    "rate-limit-exceeded.example.com\nquota-exceeded.example.net", "invalid-api-key.example.com", "rate-limited.example",
    "quota-exceeded.example.com\nToo many requests", {"result": "rate-limit-exceeded.example.com"},
    {"title": "Invalid API key", "author": "pat", "date": "2025-12-01", "url": "https://paste.example/1"},
    {"title": "Quota exceeded"} | {"id": 7}, {"sha": "abc", "message": "Fix quota exceeded error"},
    {"name": "limiter", "description": "API rate limit exceeded handler", "stars": 3},
    {"info": {"name": "x", "description": "Raised when the rate limit is exceeded", "version": "1"}, "releases": {}, "urls": []},
    {"email": "pat@example.com", "reason": "mailbox over quota", "result": "risky"},
    {"status": "failed", "reason": "Mailbox quota exceeded"}, {"title": "Access denied", "ip": "192.0.2.1", "server": "nginx"},
    {"ip": "192.0.2.1", "country": "AU", "asn": "AS1", "message": "Monthly quota exceeded for enrichment"},
    {"error": "Monthly quota exceeded for enrichment", "country": "AU", "asn": "AS1"},
    {"error": "rate limit exceeded", "result": "", "records": [{"password": "x"}]},
    "<html><head><title>too many requests - search results</title></head><body></body></html>",
    "<html><head><title>Access denied: how to fix an invalid API key</title></head><body></body></html>",
    # Short answers
    "[]", "{}", "null", "0", "true", "1", '"ok"', "OK", "n/a", "AS15169", "192.0.2.1", "{broken", {"error": None}, {"error": ""},
    {"error": 0, "message": ""}, {"valid": False}, {"status": "error", "message": "no records"}, {"score": 0},
])
def test_real_answers_are_not_taken_for_a_refusal(body):
    assert refusal.read(ok(body)) is None


def test_only_an_answer_with_http_200_is_read():
    assert refusal.read({"code": "429", "content": USED_UP}) is None and refusal.read(None) is None


# -- What the scan does with it -------------------------------------------------------------------------------------------

def test_a_passing_refusal_is_asked_again_and_costs_nothing():
    answers = [ok({"message": "Too many requests"})]
    uncached = type("sfp_greensnow", (sfp_greensnow,), {"cache_get": lambda *_: None})
    module = scan(uncached, lambda url: answers.pop() if answers else ok("192.0.2.10\n"), IP, target=TARGET)
    assert end("sfp_greensnow", module)[:2] == ("ran", None)
    assert "MALICIOUS_IPADDR" in [t for t, _ in module.sent]


class Pastes(sfp_greensnow):
    """Fetches documents of one service and reports each."""

    __name__ = "sfp_greensnow"

    def handleEvent(self, event):
        res = self.fetch_url(f"https://pastes.example/{event.data}", timeout=5)
        if res["content"]:
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", f"{event.data}: {res['content']}", self.__name__, event))


@pytest.mark.parametrize("odd", ["quota exceeded, invalid API key", "too many requests, says the log", "Invalid API key"])
@pytest.mark.parametrize("many", [False, True])
def test_documents_about_such_words_cost_no_result_and_stop_nothing(odd, many):
    """Short documents that no reader can tell from a refusal: they still reach the module, and so does all else."""
    names = [f"d{n}" for n in range(6)]
    pages = {name: ok(f"{odd} in document {chr(97 + n)}" if many or n == 2 else f"page {n}") for n, name in enumerate(names)}
    module = scan(Pastes, lambda url: pages[url.rsplit("/", 1)[1]], *[("IP_ADDRESS", name) for name in names])
    assert not module.errorState
    assert sorted(data for _, data in module.sent) == [f"{name}: {pages[name]['content']}" for name in names]


def test_one_odd_page_does_not_stop_the_module_however_often_it_is_asked_for():
    asked = []
    module = scan(Pastes, lambda url: asked.append(url) or ok("quota exceeded"), ("IP_ADDRESS", "d1"))
    assert len(asked) > 1 and not module.errorState and end("sfp_greensnow", module)[:2] == ("partial", "quota")
    assert module.sent == [("RAW_RIR_DATA", "d1: quota exceeded")]


def test_a_quota_stops_the_module_when_it_is_said_twice():
    asked = []
    module = scan(sfp_citadel, lambda url: asked.append(url) or ok({"error": "true", "message": "DAILY LIMIT REACHED"}),
                  ("EMAILADDR", "pat@example.com"), ("EMAILADDR", "sam@example.com"), ("EMAILADDR", "kim@example.com"))
    state, reason, _ = end("sfp_citadel", module)
    assert (state, reason, len(asked)) == ("stopped", "quota", 2) and not module.sent
    assert any("DAILY LIMIT REACHED" in line for line in module.lines)


def test_a_refused_list_is_neither_kept_nor_used():
    kept = {}
    answers = [ok("Too many requests")]

    class Kept(sfp_adblock):
        cache_get = staticmethod(lambda key, ttl=0: None)

        def cache_put(self, key, value, ttl=0):
            kept[key] = value

    Kept.__name__ = "sfp_adblock"
    module = scan(Kept, lambda url: answers.pop() if answers else ok("||ads.example^"),
                  ("LINKED_URL_EXTERNAL", "http://ads.example/x.js"))
    assert list(kept.values()) == ["||ads.example^"] and [t for t, _ in module.sent] == ["URL_ADBLOCKED_EXTERNAL"]


def test_the_shared_cache_takes_no_refusal():
    module = sfp_greensnow()
    module.sf = MagicMock()
    assert module.cache_put("list", "Too many requests") is False and not module.sf.cachePut.called


@pytest.mark.parametrize("cls", [sfp_citadel, sfp_haveibeenpwned])
def test_a_message_is_not_a_list_of_breaches(cls):
    module = scan(cls, lambda url: ok({"error": "something else", "message": "come back"}),
                  ("EMAILADDR", "pat@example.com"), ("DOMAIN_NAME", "example.com"), api_key="k" * 20)
    assert "EMAILADDR_COMPROMISED" not in [t for t, _ in module.sent]


# -- HackerTarget ---------------------------------------------------------------------------------------------------------

def allowance(body, used, allowed=21):
    return {**ok(body), "headers": {"X-API-Count": str(used), "X-API-Quota": str(allowed)}}


def hackertarget(answer, *events, **opts):
    asked = []
    module = scan(sfp_hackertarget, lambda url: asked.append(url) or (answer(url) if callable(answer) else answer),
                  *(events or (IP,)), target=opts.pop("target", TARGET), verify=False, **opts)
    return module, asked


def test_the_used_up_allowance_comes_from_the_headers_not_from_known_words():
    module, asked = hackertarget(allowance("please come back tomorrow", 21), IP, OTHER_IP)
    state, reason, _ = end("sfp_hackertarget", module)
    assert (state, reason, len(asked)) == ("stopped", "quota", 1)
    assert any("21 of 21 requests" in line and "please come back tomorrow" in line for line in module.lines)


def test_the_last_request_of_the_day_keeps_its_answer():
    module, _ = hackertarget(allowance("one.example", 21))
    assert module.sent == [("CO_HOSTED_SITE", "one.example")] and end("sfp_hackertarget", module)[0] == "ran"


@pytest.mark.parametrize("line", ["please come back tomorrow", "blocked", "Rate limit exceeded"])
def test_any_line_that_is_no_host_name_is_a_message(line):
    module, asked = hackertarget(allowance(line, 3))
    state, reason, detail = end("sfp_hackertarget", module)
    assert (state, reason, len(asked)) == ("partial", "refused", 2) and "192.0.2.10" in detail and line in detail
    assert not module.sent and any(line in said for said in module.lines)


def test_a_message_that_passes_costs_nothing():
    answers = [ok("busy")]
    module, _ = hackertarget(lambda url: answers.pop() if answers else ok("one.example"))
    assert end("sfp_hackertarget", module)[:2] == ("ran", None) and module.sent == [("CO_HOSTED_SITE", "one.example")]


def test_a_netblock_does_not_spend_the_day_on_refusals_and_repeats_no_answer():
    first = {"q=192.0.2.0"}
    module, asked = hackertarget(lambda url: ok("one.example") if any(url.endswith(q) for q in first) else ok("busy"),
                                 ("NETBLOCK_OWNER", "192.0.2.0/28"), target=("192.0.2.0/28", "NETBLOCK_OWNER"))
    assert len(asked) == 1 + 2 * sfp_hackertarget.REFUSALS_IN_A_ROW         # not 16, and the answered one only once
    assert end("sfp_hackertarget", module)[2].startswith("15 request(s) got no usable answer")


def test_a_domain_is_asked_about_once():
    _, asked = hackertarget(ok("; Transfer failed."), *[("DOMAIN_NAME_PARENT", "example.com")] * 3)
    assert len(asked) == 1


def test_an_answer_is_used_again_by_the_next_scan_with_its_date(monkeypatch):
    kept = {}
    monkeypatch.setattr(shared_answers, "keep", lambda m, q, text, hours: kept.update({q: (text, 1766600000.0)}))
    monkeypatch.setattr(shared_answers, "recall", lambda m, q, hours: kept.get(q) if hours else None)
    assert len(hackertarget(ok("one.example"))[1]) == 1
    module, asked = hackertarget(ok("one.example"))
    assert not asked and module.sent == [("CO_HOSTED_SITE", "one.example")]
    assert any("2025-12-24 18:13 UTC" in line for line in module.lines)
    assert len(hackertarget(ok("one.example"), reuse_hours=0)[1]) == 1
    kept.clear()
    for refused in (ok("busy"), ok(USED_UP), allowance("come back", 21), {**ok("one.example"), "code": "429"}, ok("")):
        hackertarget(refused)
        hackertarget(refused, reuse_hours=0)
    assert not kept                                                         # a refusal is never kept


def test_a_fresh_lookup_can_be_forced_and_renews_the_kept_answer():
    stored, hosts = {}, ["old.example"]

    def run(hours):
        class Kept(sfp_hackertarget):
            def setup(self, sfc, userOpts=None):
                sfc.cachePut, sfc.cacheGet = stored.__setitem__, lambda label, hours: stored.get(label)
                super().setup(sfc, userOpts)
        Kept.__name__ = "sfp_hackertarget"
        module = scan(Kept, lambda url: ok(hosts[0]), IP, target=TARGET, verify=False, reuse_hours=hours)
        return [data for _, data in module.sent]

    assert run(24) == ["old.example"]
    hosts[0] = "new.example"
    assert run(24) == ["old.example"] and run(0) == ["new.example"] and run(24) == ["new.example"]


def test_a_host_named_after_a_refusal_is_a_host():
    module, asked = hackertarget(ok("quota-exceeded.example\nrate-limit-reached.example"))
    assert len(asked) == 1 and end("sfp_hackertarget", module)[0] == "ran"
    assert [data for _, data in module.sent] == ["quota-exceeded.example", "rate-limit-reached.example"]


def test_kept_answers_expire():
    stored = {}
    module = MagicMock()
    module.sf.cachePut = stored.__setitem__
    module.sf.cacheGet = lambda label, hours: stored.get(label)
    shared_answers.keep(module, "q", "text", 24)
    assert shared_answers.recall(module, "q", 24)[0] == "text" and shared_answers.recall(module, "other", 24) is None
    label, entry = next(iter(stored.items()))
    stored[label] = json.dumps({**json.loads(entry), "at": time.time() - 25 * 3600})
    assert shared_answers.recall(module, "q", 24) is None and shared_answers.recall(module, "q", 0) is None


def test_the_optional_key_goes_in_a_header_and_not_in_the_address():
    sent = []
    module = sfp_hackertarget()
    module.sf = MagicMock()
    module.setup(module.sf, {"_useragent": "t", "_fetchtimeout": 5, "api_key": " secret-key "})
    module.fetch_url = lambda url, **k: sent.append((url, k["headers"])) or ok("one.example")
    module.reverseIpLookup("192.0.2.10")
    assert sent[0][1] == {"X-API-Key": "secret-key"} and "secret" not in sent[0][0]


# -- Every module that asks one service -----------------------------------------------------------------------------------

DATA = {"IP_ADDRESS": "8.8.4.4", "IPV6_ADDRESS": "2606:4700::1111", "INTERNET_NAME": "www.example.com", "DOMAIN_NAME": "example.com",
        "EMAILADDR": "pat@example.com", "PHONE_NUMBER": "+61491570156", "HUMAN_NAME": "Pat Example", "USERNAME": "patexample",
        "BITCOIN_ADDRESS": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "COMPANY_NAME": "Example Pty Ltd", "NETBLOCK_OWNER": "8.8.4.4/30",
        "ETHEREUM_ADDRESS": "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae", "PHYSICAL_COORDINATES": "-31.9,115.8",
        "PHYSICAL_ADDRESS": "1 Example St, Perth", "HASH": "44d88612fea8a8f36de82e1278abb02f", "SOFTWARE_USED": "nginx 1.18.0",
        "LINKED_URL_INTERNAL": "https://www.example.com/", "CO_HOSTED_SITE": "other.example.net"}
# They ask a storage service whether a bucket exists: the HTTP status is the answer, the text plays no part
BY_STATUS = {"sfp_azureblobstorage", "sfp_digitaloceanspace", "sfp_googleobjectstorage", "sfp_s3bucket"}
OWN_CLIENT = {"sfp_blockchain_analytics"}        # does not ask through fetch_url
ASKERS = sorted(name for name, kind in read_declared_types("modules").items()
                if Contact.THIRD_PARTY in kind.contacts and kind.service and kind.service.reach_out is ReachOut.ONE
                and name not in BY_STATUS | OWN_CLIENT)


@pytest.mark.parametrize("name", ASKERS)
def test_no_module_reads_a_refusal_as_nothing_found(name, monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    cls = getattr(importlib.import_module(f"modules.{name}"), name)
    module = type(name, (cls,), {"RETRY_PAUSE": 0.0, "RATE_LIMIT_WAITS": (), "REST_SECONDS": (0.0,) * 5, "http": None,
                                 "cache": None, "_wait_for_turn": lambda self, url: True})()
    module.__name__ = name
    asked = []
    module.sf = SpiderFoot({"_useragent": "t", "_fetchtimeout": 5, "__logging": False, "_internettlds": ["com", "net"], "_dnsserver": ""})
    module.sf.fetchUrl = lambda url, **_: asked.append(url) or {**ok({"status": "error", "message": "API rate limit exceeded"}),
                                                               "realurl": url}
    module.sf.resolveHost, module.sf.resolveHost6 = lambda host: ["8.8.4.4"], lambda host: []
    module.sf.cacheGet, module.sf.cachePut = lambda *_: None, lambda *_: None
    module.setDbh(MagicMock())
    keys = {option: "KEYVALUE1234" for option in cls.opts if quota_guard.is_key_option(option)}
    module.setup(module.sf, {**module.sf.opts, **keys, "_searxng_enabled": False})
    module.setTarget(SpiderFootTarget("example.com", "INTERNET_NAME"))
    module.setScanId("S")
    module._stopScanning = False
    module.notifyListeners = lambda event: None
    event = None
    for kind in module.watchedEvents():
        if kind in DATA and not asked and not module.errorState:
            event = SpiderFootEvent(kind, DATA[kind], "test", SpiderFootEvent("ROOT", "example.com", "", None))
            module._begin_event()
            module.handleEvent(event)
            module._end_event(event)
    if not asked:
        pytest.skip("asks nothing through fetch_url with this data")
    for _ in range(10):
        late = module._next_missed()
        if late:
            module._begin_event(late)
            module.handleEvent(late.event)
            module._end_event(late.event, late)
    found = mo.outcome(name, module)
    assert found["state"] != "ran" and found.get("reason") not in (None, "module-error"), found
