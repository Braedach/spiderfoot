"""The takeover check reads subjack's list and adds the services only can-i-take-over-xyz has. No network."""
import json
from unittest.mock import MagicMock

from modules.sfp_subdomain_takeover import sfp_subdomain_takeover
from spiderfoot import SpiderFootEvent
from spiderfoot.sflib import SpiderFoot

SUBJACK = [{"service": "github", "cname": ["github.io"], "fingerprint": ["There isn't a GitHub Pages site here."],
            "nxdomain": False}]
SUBJACK += [{"service": f"s{n}", "cname": [f"s{n}.example"], "fingerprint": ["x"], "nxdomain": False}
            for n in range(12)]
XYZ = [
    {"service": "Ngrok", "cname": ["ngrok.io"], "fingerprint": "Tunnel .*.ngrok.io not found", "nxdomain": False,
     "vulnerable": True},
    {"service": "Safe", "cname": ["safe.example"], "fingerprint": "gone", "nxdomain": False, "vulnerable": False},
    {"service": "Status", "cname": ["status.example"], "fingerprint": "HTTP_STATUS=500", "nxdomain": False,
     "vulnerable": True},
    *[{"service": f"v{n}", "cname": [f"v{n}.example"], "fingerprint": "x", "nxdomain": False, "vulnerable": True}
      for n in range(5)],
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
    options = {"_useragent": "test", "_fetchtimeout": 5}
    m.setup(SpiderFoot(options), options)
    m.sf.cacheGet, m.sf.cachePut = lambda *_: None, lambda *_: None
    m.notifyListeners = MagicMock()
    return m


def check(m, name):
    root = SpiderFootEvent("ROOT", "example.com", "", None)
    m.handleEvent(SpiderFootEvent("AFFILIATE_INTERNET_NAME", name, "t", root))
    return m.notifyListeners.call_count


def test_only_what_subjack_lacks_and_can_be_matched_is_added():
    m = module("")
    assert m.loadFingerprints()
    added = {d["service"] for d in m.fingerprints} - {d["service"] for d in SUBJACK}
    assert added == {"Ngrok", "v0", "v1", "v2", "v3", "v4"}


def test_a_service_only_the_second_list_has_is_found_by_its_pattern():
    assert check(module("Tunnel abc.ngrok.io not found"), "abc.ngrok.io") >= 1
    assert check(module("welcome"), "abc.ngrok.io") == 0


def test_subjack_still_works_when_the_second_list_cannot_be_read():
    m = module("There isn't a GitHub Pages site here.", xyz_code="404")
    assert check(m, "old.github.io") >= 1 and not m.errorState
