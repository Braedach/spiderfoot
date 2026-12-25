"""sfp_telegram reads each channel once in a scan, stores what it finds, and never keeps the scan from ending."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from modules.sfp_telegram import sfp_telegram
from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.plugin import SpiderFootPlugin
from spiderfoot.scan.module_outcomes import outcome
from spiderfoot.sflib import SpiderFoot

ROOT = SpiderFootEvent("ROOT", "example.com", "", None)


class Client:
    """Stands in for Telethon's client, whose calls all have to be awaited. Message ids start at 1 in every channel."""

    signed_in, channels, down = True, {}, False

    def __init__(self, session, api_id, api_hash):
        assert (session, api_id, api_hash) == ("sfp_telegram", 1, "hash")

    async def connect(self):
        if self.down:
            raise ConnectionError("no route")

    async def disconnect(self):
        pass

    async def is_user_authorized(self):
        return self.signed_in

    async def get_messages(self, channel, limit):
        if channel not in self.channels:
            raise ValueError("no such channel")
        texts = self.channels[channel]
        return [SimpleNamespace(id=i + 1, text=t, sender_id=7, sender=SimpleNamespace(username="bob"))
                for i, t in reversed(list(enumerate(texts)))][:limit]


@pytest.fixture
def make(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def build(channels, session=True, client=(), read=None, **opts):
        if session:
            (tmp_path / "sfp_telegram.session").touch()
        m = sfp_telegram()
        m.__name__ = "sfp_telegram"
        m.sent, m.said = [], []
        m.error = m.said.append
        m.notifyListeners = m.sent.append
        m.checkForStop = lambda: False
        m.setup(SpiderFoot({"_useragent": "x", "_internettlds": ["com"]}),
                {"api_id": "1", "api_hash": "hash", "channels": read or ",".join(channels), **opts})
        with patch("modules.sfp_telegram.TelegramClient", type("C", (Client,), {"channels": channels, **dict(client)})):
            m.handleEvent(ROOT)
            m.handleEvent(ROOT)
        return m
    return build


def test_two_channels_with_the_same_message_ids_are_both_kept(make):
    m = make({"@one": ["first", "phishing kit"], "@two": ["first", "other"]})
    assert [e.data for e in m.sent] == [
        "[@one] bob (7): first\nSeverity: info", "[@one] bob (7): phishing kit\nSeverity: high",
        "[@two] bob (7): first\nSeverity: info", "[@two] bob (7): other\nSeverity: info"]
    assert {(e.eventType, e.module, e.sourceEvent) for e in m.sent} == {("TELEGRAM_MESSAGE", "sfp_telegram", ROOT)}


def test_keywords_and_limit(make):
    m = make({"@one": ["old scam", "nothing", "new SCAM"]}, filter_keywords="scam", max_messages=2)
    assert [e.data for e in m.sent] == ["[@one] bob (7): new SCAM\nSeverity: medium"]


def test_a_channel_that_fails_does_not_stop_the_others(make):
    m = make({"@one": ["a"]}, read="@gone,@one")
    assert len(m.sent) == 1 and not m.errorState
    assert any("@gone" in s for s in m.said)


def test_no_signed_in_account_is_reported_as_not_set_up(make):
    m = make({"@one": ["a"]}, session=False)
    assert m.errorState and m.sent == []
    assert outcome("sfp_telegram", m)["reason"] == "not-set-up"


@pytest.mark.parametrize("client", [{"signed_in": False}, {"down": True}])
def test_an_account_or_service_that_fails_stops_the_module(make, client):
    m = make({"@one": ["a"]}, client=client)
    assert m.errorState and m.sent == [] and len(m.said) == 1


def test_missing_settings(make):
    assert make({}).errorState
    with patch("modules.sfp_telegram.TelegramClient", None):
        assert sfp_telegram().setup(SpiderFoot({}), {}) is False


def test_the_scan_drives_the_module():
    # an own start() without the worker thread left ROOT in the queue, so the scan never ended
    assert sfp_telegram.start is SpiderFootPlugin.start
