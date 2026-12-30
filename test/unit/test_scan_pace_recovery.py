"""A slow web tool reserves only what it sends, gets faster again, and obeys the retry time (docs/design/refused-paths.md)."""
from __future__ import annotations

import queue
import threading
from unittest.mock import MagicMock

import pytest

from modules.sfp_tool_ffuf import sfp_tool_ffuf
from modules.sfp_tool_gobuster import sfp_tool_gobuster
from spiderfoot import refused_paths, target_rate
from spiderfoot.plugins.modern_plugin import SpiderFootModernPlugin

URL = "http://192.0.2.1/"


@pytest.fixture(autouse=True)
def alone(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    monkeypatch.setattr(target_rate, "WAIT_SECONDS", 0.01)
    monkeypatch.setattr(refused_paths, "PAUSE", 0.0)
    target_rate.reset()
    refused_paths.forget_paces()
    yield
    target_rate.reset()
    refused_paths.forget_paces()


def runs(*answers, share=None):
    """A tool whose every run asks for 100 paths; ``answers`` are (without an answer, of them refused) of each run."""
    paces, rest = [], list(answers)

    def one_run(left, rate, seconds):
        paces.append(rate)
        without, refused = rest.pop(0) if rest else (0, 0)
        at = min(rate or share, share) if share else rate
        return 100, left[:without], refused, 0.0, at

    return paces, one_run


def test_the_pace_doubles_while_the_bulk_is_answered():
    paces, one_run = runs((0, 0), (5, 5), (2, 0))     # a few refused or unanswered paths do not hold it back
    left, refused, _ = refused_paths.work_through(["p"] * 393, one_run, 100, rate=2.0)
    assert paces[:4] == [2.0, 4.0, 8.0, 16.0]
    assert (left, refused) == ([], 5)                  # and they are asked again


def test_the_pace_drops_when_the_bulk_is_not_answered():
    paces, one_run = runs((60, 0), (100, 100))
    refused_paths.work_through(["p"] * 300, one_run, 100, rate=40.0)
    assert paces[1] == 20.0 and paces[2] <= 10.0


def test_a_pace_that_outgrows_the_share_is_no_longer_one():
    paces, one_run = runs(share=25)
    refused_paths.work_through(["p"] * 500, one_run, 100, rate=10.0, url=URL)
    assert paces == [10.0, 20.0, 40.0, None, None]
    assert refused_paths.pace_of(URL) is None


def test_a_lowered_ceiling_climbs_with_each_good_run():
    target_rate.slow_down(URL, 100)
    for expected in (100, 100):
        target_rate.succeeded(URL, 100)
        assert not target_rate.is_lowered(URL)
        with target_rate.share([URL], 100) as rate:
            assert rate == expected // 2
    target_rate.reset()
    for _ in range(3):
        target_rate.slow_down(URL, 100)
    with target_rate.share([URL], 100, alone=True) as rate:
        assert rate == 50
    target_rate.succeeded(URL, 100)
    assert not target_rate.is_lowered(URL)


def test_alone_a_short_run_gets_the_whole_ceiling_and_leaves_room_for_the_next():
    with target_rate.share([URL], 100, alone=True) as first:
        assert first == 100
    with target_rate.share([URL], 100) as other, target_rate.share([URL], 100, alone=True) as second:
        assert (other, second) == (50, 50)


def gobuster(tmp_path, **opts):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("".join(f"w{n}\n" for n in range(400)))
    module = sfp_tool_gobuster()
    module.opts = dict(sfp_tool_gobuster.opts, _targetrate=100, extensions="", **opts)
    module.info = module.error = module.debug = MagicMock()
    module.noteGap = MagicMock()
    module._refused = refused_paths.RefusedPaths()
    module._last_stopped, module._precheck_refused, module._last_stderr = False, False, ""
    return module, str(wordlist)


def test_a_slow_site_reserves_only_what_it_is_sent(tmp_path):
    module, wordlist = gobuster(tmp_path)
    refused_paths.remember_pace(URL, 3)
    left_over = []

    def run(cmd, seconds=0):
        module._last_stopped = False
        if not left_over:
            with target_rate.share(["192.0.2.1"], 100) as other, target_rate.share(["192.0.2.1"], 100) as third:
                left_over.extend([other, third])
        output = tmp_path / "out"
        output.write_text("")
        return str(output)

    module.execute_command = run
    module._brute_force(["gobuster"], URL, wordlist)
    assert left_over == [50, 47]                   # it holds its 3 a second, no more


def test_a_paced_folder_gets_no_more_than_its_run_and_retry_time(tmp_path, monkeypatch):
    module, wordlist = gobuster(tmp_path, max_runtime=300, retry_seconds=900)
    refused_paths.remember_pace(URL, 2)
    given = []
    monkeypatch.setattr(refused_paths, "work_through",
                        lambda left, run, seconds, **kw: (given.append(seconds(0)) or (left, 0, 500.0)))
    module._brute_force(["gobuster"], URL, wordlist)
    assert given == [1200]
    assert module._refused.seconds_used == 200     # only the time beyond the usual run counts as asking again


def test_a_waiting_tool_is_not_kept_out_by_one_that_starts_again_and_again(monkeypatch):
    got, waiting = [], threading.Event()
    first, second = target_rate.share(["192.0.2.1"], 100), target_rate.share(["192.0.2.1"], 100)
    first.__enter__()
    second.__enter__()

    def third():
        with target_rate.share(["192.0.2.1"], 100, waiting=waiting.set) as rate:
            got.append(rate)

    thread = threading.Thread(target=third)
    monkeypatch.setattr(target_rate, "WAIT_SECONDS", 0.2)      # it asks seldom: the newcomer is there first
    thread.start()
    assert waiting.wait(2)
    before = target_rate.waited()
    first.__exit__(None, None, None)
    with target_rate.share(["192.0.2.1"], 100) as again:        # starts at once, and leaves room for the one waiting
        assert again == 25
        thread.join(2)
        assert got == [25]
    second.__exit__(None, None, None)
    assert target_rate.waited() == before       # this thread never waited


def test_time_left_counts_only_what_the_tool_limit_lets_through():
    module = SpiderFootModernPlugin()
    module.incomingEventQueue = queue.Queue()
    for n in range(2000):
        module.incomingEventQueue.put(n)
    module._took.extend([600.0] * 5 + [0.0] * 5)
    module._targets_left = 3
    assert module.work_left() == {"waiting": 2000, "left_s": 1800}
    module._targets_left = 0
    assert module.work_left()["left_s"] == 0


def test_the_tools_say_how_much_their_limit_still_allows():
    module = sfp_tool_ffuf()
    module.opts = dict(sfp_tool_ffuf.opts)
    module._runs, module._subdirs = 10, {"http://a": 2}
    assert module.runs_left() == 288
