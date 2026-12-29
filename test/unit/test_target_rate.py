"""The request ceiling per target address (docs/design/target-rate.md)."""
from __future__ import annotations

import threading
from unittest.mock import MagicMock, patch

import pytest

from modules.sfp_httpx import sfp_httpx
from spiderfoot import target_rate
from spiderfoot.config.app_config import AppConfig


@pytest.fixture(autouse=True)
def alone(monkeypatch):
    monkeypatch.delenv("SF_REDIS_URL", raising=False)
    monkeypatch.setattr(target_rate, "WAIT_SECONDS", 0.01)
    target_rate.reset()
    yield
    target_rate.reset()


def test_the_default_ceiling_is_100():
    assert AppConfig.from_dict({}).to_dict()["_targetrate"] == 100


def test_no_ceiling_means_no_share():
    with target_rate.share(["http://192.0.2.1/"], 0, 150) as rate:
        assert rate == 0


def test_one_run_takes_half_and_a_tool_with_a_lower_limit_takes_that():
    with target_rate.share(["http://192.0.2.1/"], 100) as first:
        with target_rate.share(["192.0.2.1:8443"], 100, 30) as second:
            assert (first, second) == (50, 30)
    with target_rate.share(["https://192.0.2.1/x"], 100, 150) as again:
        assert again == 50


def test_another_address_has_a_ceiling_of_its_own():
    with target_rate.share(["192.0.2.1"], 100), target_rate.share(["192.0.2.1"], 100):
        with target_rate.share(["192.0.2.2"], 100) as other:
            assert other == 50


def test_names_of_one_address_count_together(monkeypatch):
    monkeypatch.setattr(target_rate, "_address_of", lambda host: "192.0.2.9")
    assert target_rate.addresses(["http://a.example/", "https://b.example:8443/"]) == ["192.0.2.9"]


def test_a_third_run_waits_until_a_share_is_free():
    got, waited = [], threading.Event()
    first = target_rate.share(["192.0.2.1"], 100)
    first.__enter__()
    with target_rate.share(["192.0.2.1"], 100):
        def third():
            with target_rate.share(["192.0.2.1"], 100, waiting=waited.set) as rate:
                got.append(rate)

        thread = threading.Thread(target=third)
        thread.start()
        assert waited.wait(2) and not got
        first.__exit__(None, None, None)
        thread.join(2)
    assert got == [50]


def test_a_time_limit_grows_as_the_pace_drops():
    assert target_rate.stretched(100, 150, 50) == 300
    assert target_rate.stretched(100, 50, 50) == 100
    assert target_rate.stretched(100, 150, 0) == 100


def test_httpx_is_given_the_share_and_the_time_for_it():
    module = sfp_httpx()
    module.opts = dict(sfp_httpx.opts, _targetrate=100)
    module.sf = MagicMock()
    module.errorState = False
    module.__name__ = "sfp_httpx"
    with patch("modules.sfp_httpx.subprocess.run", return_value=MagicMock(returncode=0, stderr="", stdout="")) as run:
        module._probe("/bin/httpx", {"192.0.2.1": None}, False)
    cmd = run.call_args[0][0]
    assert cmd[cmd.index("-rate-limit") + 1] == "50"
    assert run.call_args[1]["timeout"] == 360


def test_a_refusal_halves_the_ceiling_of_that_address_only(monkeypatch):
    assert target_rate.slow_down("http://192.0.2.1/", 100) == 50
    assert target_rate.slow_down("http://192.0.2.1/", 100) is None      # the same burst
    with target_rate.share(["192.0.2.1"], 100) as slowed, target_rate.share(["192.0.2.2"], 100) as other:
        assert (slowed, other) == (25, 50)
    monkeypatch.setattr(target_rate, "SLOWED_STEP", 0)
    for expected in (25, 12, 10, None):
        assert target_rate.slow_down("192.0.2.1", 100) == expected


def test_no_ceiling_is_never_lowered():
    assert target_rate.slow_down("192.0.2.1", 0) is None


def test_a_module_says_that_the_ceiling_was_lowered():
    module = sfp_httpx()
    module.opts = dict(sfp_httpx.opts, _targetrate=100)
    module.info = MagicMock()
    module.targetRefused("http://192.0.2.1/")
    assert "50 requests a second" in module.info.call_args[0][0]
