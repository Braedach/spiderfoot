"""CVE ratings from the formats CIRCL and NVD use now, and the pace NVD allows."""
import json
from unittest.mock import patch

import pytest

from spiderfoot.sflib import cve_info
from spiderfoot.sflib.core import SpiderFoot


def cve5(cve_id="CVE-2018-15473", cna=None, adp=None, state="PUBLISHED"):
    """A record as CIRCL sends it: CVE JSON 5, no top-level cvss or summary."""
    return {"dataType": "CVE_RECORD", "dataVersion": "5.1", "cveMetadata": {"cveId": cve_id, "state": state},
            "containers": {"cna": {"descriptions": [{"lang": "es", "value": "Hola"}, {"lang": "en-US", "value": "User enumeration"}],
                                   **(cna or {})},
                           "adp": [{"title": "CVE Program Container", "references": []}, *(adp or [])]}}


def scored(version, score):
    return {"metrics": [{"other": {"type": "ssvc"}}, {version: {"baseScore": score}}]}


def nvd(**scores):
    return {"vulnerabilities": [{"cve": {"id": c.replace("_", "-"), "descriptions": [{"lang": "en", "value": f"NVD text {c}"}],
                                         "metrics": {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 1.0}},
                                                                       {"type": "Primary", "cvssData": {"baseScore": s}}]} if s else {}}}
                                for c, s in scores.items()]}


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """NVD's pace on a clock that only moves when the code waits."""
    class Clock:
        now = 1000.0
        waits: list = []

        def sleep(self, seconds):
            self.waits.append(round(seconds, 1))
            self.now += seconds
    c = Clock()
    c.waits = []
    monkeypatch.setattr(cve_info, "_sleep", c.sleep)
    monkeypatch.setattr(cve_info.time, "monotonic", lambda: c.now)
    monkeypatch.setattr(cve_info, "_nvd_next", 0.0)
    monkeypatch.setattr(cve_info, "_nvd_failures", 0)
    return c


@pytest.fixture
def web():
    """Answers by service; calls are kept."""
    class Web:
        circl = nist = None
        calls: list = []

        def fetch(self, url, **kwargs):
            self.calls.append((url, kwargs))
            answer = self.circl if "circl" in url else self.nist
            return {"code": answer, "content": ""} if isinstance(answer, str) else {"code": "200", "content": json.dumps(answer)}

        def asked(self, host):
            return [u for u, _ in self.calls if host in u]
    w = Web()
    w.calls = []
    with patch.object(SpiderFoot, "fetchUrl", side_effect=w.fetch):
        yield w


def sf(**opts):
    return SpiderFoot({"_fetchtimeout": 5, **opts})


@pytest.mark.parametrize("record,event,score", [
    (cve5(cna=scored("cvssV3_1", 9.8)), "VULNERABILITY_CVE_CRITICAL", "9.8"),
    (cve5(adp=[scored("cvssV3_1", 5.9)]), "VULNERABILITY_CVE_MEDIUM", "5.9"),
    (cve5(cna=scored("cvssV4_0", 9.3), adp=[scored("cvssV3_1", 8.1)]), "VULNERABILITY_CVE_HIGH", "8.1"),
    (cve5(cna=scored("cvssV4_0", 9.3)), "VULNERABILITY_CVE_CRITICAL", "9.3"),
])
def test_the_format_circl_uses_now(web, record, event, score):
    web.circl = record
    assert sf().cveInfo("CVE-2018-15473") == (event, f"CVE-2018-15473\nScore: {score}\nDescription: User enumeration")
    assert not web.asked("nvd")


def test_nvd_is_asked_when_circl_has_no_score(web):
    web.circl, web.nist = cve5(), nvd(CVE_2018_15473=5.3)
    event, text = sf().cveInfo("CVE-2018-15473")
    assert event == "VULNERABILITY_CVE_MEDIUM" and "Score: 5.3" in text and "User enumeration" in text


def test_the_description_stays_when_nobody_has_a_score(web):
    web.circl, web.nist = cve5(), nvd()
    assert sf().cveInfo("CVE-2018-15473") == ("VULNERABILITY_GENERAL", "CVE-2018-15473\nScore: Unknown\nDescription: User enumeration")


def test_a_rejected_cve_is_not_rated(web):
    web.circl = cve5(cna={"rejectedReasons": [{"lang": "en", "value": "Duplicate"}]}, state="REJECTED")
    event, text = sf().cveInfo("CVE-2018-15473")
    assert event == "VULNERABILITY_GENERAL" and "rejected" in text and "Duplicate" in text and not web.asked("nvd")


def test_a_host_with_many_cves_takes_few_requests(web, clock):
    ids = [f"CVE-2021-{n}" for n in range(10000, 10120)]
    web.circl, web.nist = "500", nvd(**{c.replace("-", "_"): 7.5 for c in ids})
    s = sf()
    s.loadCves(ids + ids)
    assert len(web.asked("nvd")) == 3 and clock.waits == [6.0, 6.0]
    assert {s.cveInfo(c)[0] for c in ids} == {"VULNERABILITY_CVE_HIGH"}
    assert len(web.calls) == 3


def test_circl_is_asked_for_what_nvd_does_not_know(web):
    web.circl, web.nist = cve5(cna=scored("cvssV3_1", 4.0)), nvd(CVE_2021_10000=9.0)
    s = sf()
    s.loadCves(["CVE-2021-10000", "CVE-2021-10001"])
    assert len(web.asked("circl")) == 1
    assert s.cveInfo("CVE-2021-10001")[0] == "VULNERABILITY_CVE_MEDIUM"


def test_a_name_nvd_would_refuse_does_not_spoil_the_rest(web):
    web.circl, web.nist = "404", nvd(CVE_2021_10000=9.0)
    s = sf()
    s.loadCves(["MS17-010", "CVE-2021-10000"])
    assert web.asked("nvd")[0].endswith("cveIds=CVE-2021-10000")
    assert s.cveInfo("CVE-2021-10000")[0] == "VULNERABILITY_CVE_CRITICAL"
    assert s.cveInfo("MS17-010")[0] == "VULNERABILITY_GENERAL"


def test_nvd_is_asked_again_once_after_too_many_requests(web, clock):
    web.nist = "429"
    s = sf()
    s.cveInfo("CVE-2021-10000", sources="nist")
    assert len(web.calls) == 2 and clock.waits == [30.0]


def test_nvd_is_left_alone_when_it_does_not_answer(web, clock):
    web.nist = "503"
    s = sf()
    for n in range(10):
        s.cveInfo(f"CVE-2021-1000{n}", sources="nist")
    assert len(web.calls) == cve_info.NVD_MAX_FAILURES
    clock.now += cve_info.NVD_REST + 1
    web.nist = nvd(CVE_2021_20000=7.0)
    assert s.cveInfo("CVE-2021-20000", sources="nist")[0] == "VULNERABILITY_CVE_HIGH"


def test_the_saved_nvd_key_is_used(web, clock):
    web.nist = nvd()
    s = sf(__modules__={"sfp_cve_by_version": {"opts": {"nvd_api_key": "abc"}}})
    s.cveInfo("CVE-2021-10000", sources="nist")
    s.cveInfo("CVE-2021-10001", sources="nist")
    assert web.calls[0][1]["headers"] == {"apiKey": "abc"} and clock.waits == [0.6]
