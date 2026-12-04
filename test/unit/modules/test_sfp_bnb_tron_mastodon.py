"""sfp_bnb, sfp_tron and sfp_mastodon, rebuilt on keyless public APIs (answers recorded from the live services)."""
from __future__ import annotations

import json

import pytest

from spiderfoot import SpiderFoot, SpiderFootEvent


def _module(cls, opts=None):
    m = cls()
    m.__name__ = cls.__name__
    m.setup(SpiderFoot({"_useragent": "SpiderFoot"}), {"_useragent": "SpiderFoot", "_fetchtimeout": 5, **(opts or {})})
    m.emitted, m.calls = [], []
    m.notifyListeners = lambda e: m.emitted.append(e)
    m.checkForStop = lambda: False
    return m


def _root(kind, data):
    root = SpiderFootEvent("ROOT", "example.com", "", "")
    return SpiderFootEvent(kind, data, "sfp_test", root)


# ── BNB Smart Chain ───────────────────────────────────────

ADDR = "0x8894E0a0c962CB723c1976a4421c95949bE2D4E3"


def _rpc(balance, nonce, code):
    return json.dumps([{"jsonrpc": "2.0", "id": 1, "result": balance}, {"jsonrpc": "2.0", "id": 2, "result": nonce},
                       {"jsonrpc": "2.0", "id": 3, "result": code}])


def test_bnb_reports_a_used_address_once():
    from modules.sfp_bnb import sfp_bnb
    m = _module(sfp_bnb)

    def fetch(url, **kw):
        m.calls.append((url, kw))
        return {"code": "200", "content": _rpc("0x299f55401622effd", "0x382a616", "0x")}
    m.fetch_url = fetch
    m.handleEvent(_root("ETHEREUM_ADDRESS", ADDR))
    m.handleEvent(_root("ETHEREUM_ADDRESS", ADDR.lower()))
    assert len(m.calls) == 1 and m.calls[0][1]["method"] == "POST"
    assert [e.eventType for e in m.emitted] == ["BNB_ADDRESS", "RAW_RIR_DATA"]
    assert "wallet" in m.emitted[1].data and "58893846 transaction(s)" in m.emitted[1].data
    assert m.emitted[1].data.split("balance ")[1].startswith("2.999")


def test_bnb_skips_an_unused_address_and_a_failed_node():
    from modules.sfp_bnb import sfp_bnb
    m = _module(sfp_bnb)
    m.fetch_url = lambda url, **kw: {"code": "200", "content": _rpc("0x0", "0x0", "0x")}
    m.handleEvent(_root("ETHEREUM_ADDRESS", ADDR))
    m2 = _module(sfp_bnb)
    m2.fetch_url = lambda url, **kw: {"code": "503", "content": ""}
    m2.handleEvent(_root("ETHEREUM_ADDRESS", ADDR))
    assert m.emitted == [] and m2.emitted == []


def test_bnb_marks_contracts():
    from modules.sfp_bnb import sfp_bnb
    m = _module(sfp_bnb)
    m.fetch_url = lambda url, **kw: {"code": "200", "content": _rpc("0x0", "0x1", "0x6080")}
    m.handleEvent(_root("ETHEREUM_ADDRESS", ADDR))
    assert "contract" in m.emitted[1].data


# ── TRON ─────────────────────────────────────────────────

TRON = "TNXoiAJ3dct8Fjg4M9fkLFh9S2v9TXc32G"


@pytest.mark.parametrize("text,valid", [
    (TRON, True), ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", True),
    (TRON[:-1] + "H", False), ("T" * 34, False), ("X" + TRON[1:], False),
])
def test_tron_checksum(text, valid):
    from modules.sfp_tron import is_tron_address
    assert is_tron_address(text) is valid


def test_tron_finds_valid_addresses_and_looks_them_up():
    from modules.sfp_tron import sfp_tron
    m = _module(sfp_tron)
    account = {"address": "41...", "balance": 12_500_000, "create_time": 1631617425000, "trc20": [{"a": "1"}]}

    def fetch(url, **kw):
        m.calls.append(url)
        return {"code": "200", "content": json.dumps({"data": [account], "success": True})}
    m.fetch_url = fetch
    page = f"Send to {TRON} or {TRON[:-1]}H. Also {TRON} again. Contract TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6tX."
    m.handleEvent(_root("TARGET_WEB_CONTENT", page))
    assert [e.eventType for e in m.emitted] == ["TRON_ADDRESS", "RAW_RIR_DATA"]
    assert m.emitted[0].data == TRON and m.calls == [f"https://api.trongrid.io/v1/accounts/{TRON}"]
    assert "12.500000 TRX" in m.emitted[1].data and "created 2021-09-14" in m.emitted[1].data
    assert "1 TRC-20" in m.emitted[1].data


def test_tron_unused_address_is_reported_without_details():
    from modules.sfp_tron import sfp_tron
    m = _module(sfp_tron)
    m.fetch_url = lambda url, **kw: {"code": "200", "content": '{"data": [], "success": true}'}
    m.handleEvent(_root("TARGET_WEB_CONTENT", TRON))
    assert [e.eventType for e in m.emitted] == ["TRON_ADDRESS"]


# ── Mastodon ─────────────────────────────────────────────

GARGRON = {"id": "1", "username": "Gargron", "acct": "Gargron", "display_name": "Eugen Rochko",
           "created_at": "2016-03-16T00:00:00.000Z", "note": "<p>Film photography &amp; prog metal.</p>",
           "url": "https://mastodon.social/@Gargron", "followers_count": 10, "following_count": 2, "statuses_count": 5}


def test_mastodon_checks_each_server_and_reports_matches():
    from modules.sfp_mastodon import sfp_mastodon
    m = _module(sfp_mastodon, {"servers": "https://mastodon.social/, fosstodon.org, mastodon.social"})

    def fetch(url, **kw):
        m.calls.append(url)
        if url.startswith("https://mastodon.social/"):
            return {"code": "200", "content": json.dumps(GARGRON)}
        # fosstodon answers with its cached copy of the mastodon.social account: not reported twice
        return {"code": "200", "content": json.dumps({**GARGRON, "acct": "Gargron@mastodon.social"})}
    m.fetch_url = fetch
    m.handleEvent(_root("USERNAME", "gargron"))
    m.handleEvent(_root("USERNAME", "Gargron"))
    assert m.calls == ["https://mastodon.social/api/v1/accounts/lookup?acct=gargron",
                       "https://fosstodon.org/api/v1/accounts/lookup?acct=gargron"]
    assert [e.eventType for e in m.emitted] == ["ACCOUNT_EXTERNAL_OWNED", "RAW_RIR_DATA"]
    assert m.emitted[0].data == "Mastodon (mastodon.social)\n<SFURL>https://mastodon.social/@Gargron</SFURL>"
    assert "bio: Film photography & prog metal." in m.emitted[1].data and "created: 2016-03-16" in m.emitted[1].data


def test_mastodon_ignores_names_mastodon_cannot_have():
    from modules.sfp_mastodon import sfp_mastodon
    m = _module(sfp_mastodon)
    m.fetch_url = lambda url, **kw: m.calls.append(url)
    m.handleEvent(_root("USERNAME", "first.last"))
    m.handleEvent(_root("USERNAME", "someone@example.com"))
    assert m.calls == []
