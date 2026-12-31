"""botvrij's two indicator files are one list, kept between scans. No network."""
from unittest.mock import MagicMock

import pytest

from modules.sfp_botvrij import sfp_botvrij
from spiderfoot.sflib import SpiderFoot

DOMAINS = "# IOClist - domain\n#\nbad.example # domain - Campaign (1)\n"
HOSTS = "# IOClist - hostname\n#\n\n"


def module(replies):
    m = sfp_botvrij()
    options = {"_fetchtimeout": 5, "_useragent": "test"}
    m.setup(SpiderFoot(options), options)
    m.sf.cacheGet, m.sf.cachePut = MagicMock(return_value=None), MagicMock()
    m.fetch_url = MagicMock(side_effect=lambda url, **_: replies["domain" if url.endswith("domain") else "host"])
    return m


def ok(content):
    return {"code": "200", "content": content}


def test_both_files_make_the_list_though_one_is_empty():
    assert module({"domain": ok(DOMAINS), "host": ok(HOSTS)}).retrieveBlacklist() == {"bad.example"}


@pytest.mark.parametrize("host", [None, {"code": "404", "content": "x"}, ok("<html>down</html>")])
def test_half_a_list_is_not_taken_for_the_list(host):
    m = module({"domain": ok(DOMAINS), "host": host})
    assert m.retrieveBlacklist() is None
    m.sf.cachePut.assert_not_called()
