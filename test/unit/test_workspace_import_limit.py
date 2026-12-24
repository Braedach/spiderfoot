"""A workspace export can be larger than the 1 MB nginx allows by default: the import route, and only it, takes more."""
from __future__ import annotations

import re
from pathlib import Path

from spiderfoot.api import body_limit_middleware

NGINX = (Path(__file__).parents[2] / "frontend" / "nginx.conf").read_text()


def test_only_the_import_route_takes_a_large_body_and_its_limit_is_the_apis():
    limits = re.findall(r"^\s*client_max_body_size\s+(\d+)m;", NGINX, re.M)
    assert len(limits) == 1
    block = re.search(r"location = /api/v1/workspaces/import \{(.*?)\n        \}", NGINX, re.S)
    assert block and "client_max_body_size" in block.group(1)
    assert int(limits[0]) * 1024 ** 2 == body_limit_middleware._DEFAULT_MAX_UPLOAD
