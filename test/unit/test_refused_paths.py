"""ffuf and gobuster must not take a refused path for one that does not exist (docs/design/refused-paths.md)."""
from __future__ import annotations

import base64
import json
import os
import subprocess
from unittest.mock import patch

import pytest

from modules.sfp_tool_ffuf import sfp_tool_ffuf
from modules.sfp_tool_gobuster import sfp_tool_gobuster
from spiderfoot import SpiderFootEvent, refused_paths
from spiderfoot.sflib import SpiderFoot

SITE = "http://target.example/"
WORDS = ["admin", "backup", "login", "word1"]
REAL = {"admin", "backup"}


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(refused_paths, "PAUSE", 0.0)
    monkeypatch.setattr(refused_paths, "LONGEST_PAUSE", 0.0)
    monkeypatch.setattr(refused_paths, "SHORTEST_ROUND", 0.0)
    refused_paths.forget_paces()
    yield
    refused_paths.forget_paces()


def test_candidates_hold_each_word_with_each_extension(tmp_path):
    wordlist = tmp_path / "w.txt"
    wordlist.write_text("a\n\nb\na\n")
    assert refused_paths.candidates(str(wordlist), "php, .bak") == ["a", "a.php", "a.bak", "b", "b.php", "b.bak"]


def test_the_pace_drops_under_what_got_through():
    assert refused_paths.slower(1000, 900, 1.0, None) == pytest.approx(70)
    assert refused_paths.slower(1000, 900, 1.0, 80) == pytest.approx(40)
    assert refused_paths.slower(10, 10, 1.0, None) == refused_paths.START_RATE
    assert refused_paths.slower(10, 10, 1.0, 3) == refused_paths.LOWEST_RATE


def test_it_gives_up_after_two_rounds_without_an_answer():
    rounds = []

    def run(left, rate, seconds):
        rounds.append(left)
        return len(left), left, len(left), 0.0, rate

    left, refused, _ = refused_paths.work_through(["a", "b"], run, 900, refused=2)
    assert (left, len(rounds), refused) == (["a", "b"], 2, 6)


def test_no_time_means_no_run():
    left, _, _ = refused_paths.work_through(["a"], lambda *a: pytest.fail("asked"), 0, rate=10.0)
    assert left == ["a"]


def _value(cmd, flag, default=""):
    return cmd[cmd.index(flag) + 1] if flag in cmd else default


def _words(path):
    with open(path) as handle:
        return handle.read().split()


class Server:
    """Stands for the tools and a site behind a proxy that refuses the first ``refusals`` runs' requests."""

    def __init__(self, refusals):
        self.refusals = refusals
        self.commands = []

    def refusing(self):
        self.commands_seen = len(self.commands)
        return len(self.commands) <= self.refusals

    def ffuf(self, cmd, **kwargs):
        self.commands.append(cmd)
        refused = self.refusing()
        lines, found = [], []
        for word in _words(_value(cmd, "-w")):
            status = 429 if refused else (200 if word in REAL else 404)
            request = {"Input": {"FUZZ": base64.b64encode(word.encode()).decode()}}
            for kind, data in (("Request", request), ("Response", {"StatusCode": status, "Request": request})):
                lines.append(json.dumps({"Type": f"*ffuf.{kind}", "Data": data}, separators=(",", ":")))
            if status == 200:
                found.append({"url": SITE + word, "status": 200, "length": 5})
        with open(_value(cmd, "-audit-log"), "w") as pipe:
            pipe.write("\n".join(lines) + "\n")
        with open(_value(cmd, "-o"), "w") as out:
            json.dump({"results": found}, out)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def gobuster(self, cmd, **kwargs):
        self.commands.append(cmd)
        refused = self.refusing()
        with open(_value(cmd, "-o"), "w") as out:
            for word in _words(_value(cmd, "-w")):
                if refused or word in REAL:
                    out.write(f"{word} (Status: {429 if refused else 200}) [Size: 5]\n")
        return subprocess.CompletedProcess(cmd, 0, "", "")


def _run(module, tool, server, tmp_path, **opts):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("\n".join(WORDS) + "\n")
    binary = tmp_path / tool
    binary.write_text("")
    module.__name__ = f"sfp_tool_{tool}"
    module.setup(SpiderFoot({"_debug": False, "__modules__": {}}),
                 {"wordlist": str(wordlist), f"{tool}_path": str(binary), **opts})
    events = []
    module.notifyListeners = events.append
    with patch(f"modules.sfp_tool_{tool}.subprocess.run", side_effect=getattr(server, tool)):
        module.handleEvent(SpiderFootEvent("LINKED_URL_INTERNAL", SITE + "index.html", "sfp_spider",
                                           SpiderFootEvent("ROOT", "target.example", "", None)))
    return events


def _ffuf(server, tmp_path, **opts):
    events = _run(module := sfp_tool_ffuf(), "ffuf", server, tmp_path, **opts)
    return module, sorted(e.data.rsplit("/", 1)[1] for e in events if e.eventType == "LINKED_URL_INTERNAL")


def _gobuster(server, tmp_path, **opts):
    module = sfp_tool_gobuster()
    module.fetch_url = lambda *a, **k: {"code": "404", "content": ""}
    events = _run(module, "gobuster", server, tmp_path, extensions="", **opts)
    return module, sorted(e.data.rsplit("/", 1)[1] for e in events if e.eventType == "URL_FILE")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_ffuf_asks_again_more_slowly_and_loses_nothing(tmp_path):
    server = Server(refusals=1)
    module, found = _ffuf(server, tmp_path)
    assert found == ["admin", "backup"]
    assert "-rate" not in server.commands[0] and "-rate" in server.commands[1]
    assert not getattr(module, "not_checked", "")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_ffuf_names_what_stays_unchecked(tmp_path):
    module, found = _ffuf(Server(refusals=99), tmp_path)
    assert found == []
    assert "4 paths" in module.not_checked and "too many requests" in module.not_checked
    assert module.not_checked_reason == "rate-limited"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_ffuf_extensions_get_their_dot(tmp_path):
    server = Server(refusals=0)
    _ffuf(server, tmp_path, extensions="php,.bak", retry_seconds=0)
    assert _value(server.commands[0], "-e") == ".php,.bak"


def test_gobuster_asks_again_more_slowly_and_loses_nothing(tmp_path):
    server = Server(refusals=1)
    module, found = _gobuster(server, tmp_path)
    assert found == ["admin", "backup"]
    assert "429" in _value(server.commands[0], "-s")
    assert "--delay" in server.commands[1]
    assert not getattr(module, "not_checked", "")


def test_gobuster_names_what_stays_unchecked(tmp_path):
    module, found = _gobuster(Server(refusals=99), tmp_path)
    assert found == []
    assert "4 paths" in module.not_checked
    assert module.not_checked_reason == "rate-limited"
