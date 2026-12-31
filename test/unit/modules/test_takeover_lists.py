"""The takeover check reads subjack's list and adds the services only can-i-take-over-xyz has. No network."""
import json
from unittest.mock import MagicMock

from modules.sfp_subdomain_takeover import sfp_subdomain_takeover
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

SUBJACK = [{"service": "github", "cname": ["github.io"], "fingerprint": ["There isn't a GitHub Pages site here."],
            "nxdomain": False}]
XYZ = [
    {"service": "Ngrok", "cname": ["ngrok.io"], "fingerprint": "Tunnel .*.ngrok.io not found", "nxdomain": False,
     "vulnerable": True},
    {"service": "Safe", "cname": ["safe.example"], "fingerprint": "gone", "nxdomain": False, "vulnerable": False},
    {"service": "Status", "cname": ["status.example"], "fingerprint": "HTTP_STATUS=500", "nxdomain": False,
     "vulnerable": True},
    {"service": "GitHub again", "cname": ["github.io"], "fingerprint": "x", "nxdomain": False, "vulnerable": True},
]


def module(page, xyz_code="200"):
    m = sfp_subdomain_takeover()
    m.__name__ = "sfp_subdomain_takeover"
    m.cache_get, m.cache_put = MagicMock(return_value=None), MagicMock()

    def fetch(url, **kw):
        if url == m.SUBJACK_URL:
            return {"code": "200", "content": json.dumps(SUBJACK)}
        if url == m.XYZ_URL:
            return {"code": xyz_code, "content": json.dumps(XYZ) if xyz_code == "200" else "404: Not Found"}
        return {"code": "404", "content": page}

    m.fetch_url = fetch
    m.setup(SpiderFoot({"_useragent": "test"}), {"_useragent": "test"})
    m.notifyListeners = MagicMock()
    return m


def check(m, name):
    root = SpiderFootEvent("ROOT", "example.com", "", None)
    m.handleEvent(SpiderFootEvent("AFFILIATE_INTERNET_NAME", name, "t", root))
    return m.notifyListeners.call_count


def test_only_what_subjack_lacks_and_can_be_matched_is_added():
    m = module("")
    assert [d["service"] for d in m.fingerprints] == ["github", "Ngrok"]


def test_a_service_only_the_second_list_has_is_found_by_its_pattern():
    assert check(module("Tunnel abc.ngrok.io not found"), "abc.ngrok.io") >= 1
    assert check(module("welcome"), "abc.ngrok.io") == 0


def test_subjack_still_works_when_the_second_list_cannot_be_read():
    m = module("There isn't a GitHub Pages site here.", xyz_code="404")
    assert not m.errorState
    assert check(m, "old.github.io") >= 1


def test_a_list_that_did_not_answer_is_asked_for_again():
    m = module("Tunnel abc.ngrok.io not found", xyz_code=None)
    assert list(m._lists) == ["subjack"]
    m.fetch_url = lambda url, **kw: {"code": "200", "content": json.dumps(XYZ) if url == m.XYZ_URL
                                     else "Tunnel abc.ngrok.io not found"}
    assert check(m, "abc.ngrok.io") >= 1
