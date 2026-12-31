"""A large list is read a line at a time, keeping only what is wanted from each line. No network."""
from unittest.mock import MagicMock

import pytest

from modules.sfp_abusech import sfp_abusech
from spiderfoot.sflib import network


def session(lines, status=200, breaks=False):
    def read(chunk_size=None):
        yield from lines
        if breaks:
            raise OSError("connection reset")

    resp = MagicMock(status_code=status, reason="OK", headers={}, url="u")
    resp.iter_lines = read
    resp.__enter__.return_value = resp
    s = MagicMock()
    s.get.return_value = resp
    return s


LINES = [b"# header", b'"1","d","http://Evil.example:8080/a","online"', b'"2","d","http://evil.example/b","online"',
         b'"3","d","http://203.0.113.9/c","offline"']


def test_only_the_hosts_are_kept_once_each(monkeypatch):
    s = session(LINES)
    monkeypatch.setattr(network, "getSession", lambda: s)
    res = network.fetchUrl("https://x.example/recent.csv", lineFilter=sfp_abusech.urlHausHost)
    assert res["code"] == "200" and res["content"] == "evil.example\n203.0.113.9"
    assert s.get.call_args.kwargs["stream"] is True


@pytest.mark.parametrize("kwargs, code", [({"breaks": True}, None), ({"status": 403}, "403")])
def test_a_download_that_breaks_off_or_is_refused_gives_no_list(monkeypatch, kwargs, code):
    monkeypatch.setattr(network, "getSession", lambda: session(LINES, **kwargs))
    res = network.fetchUrl("https://x.example/recent.csv", lineFilter=sfp_abusech.urlHausHost)
    assert res["code"] == code and not res["content"]
