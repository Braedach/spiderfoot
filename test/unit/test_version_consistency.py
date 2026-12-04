"""One version everywhere: VERSION is the source; the frontend package and the code's fallback must agree with it.

deploy/publish.sh refuses a tag whose version differs from VERSION (v6.2.0-bd.1-rc.N needs VERSION 6.2.0).
"""
from __future__ import annotations

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERSION = (ROOT / "VERSION").read_text().strip()


def test_version_file_is_plain_semver():
    assert re.fullmatch(r"\d+\.\d+\.\d+", VERSION)


def test_frontend_package_matches():
    assert json.loads((ROOT / "frontend" / "package.json").read_text())["version"] == VERSION
    lock = json.loads((ROOT / "frontend" / "package-lock.json").read_text())
    assert lock["version"] == VERSION and lock["packages"][""]["version"] == VERSION


def test_code_fallback_matches():
    assert f'return "{VERSION}"' in (ROOT / "spiderfoot" / "__version__.py").read_text()


def test_package_reports_it():
    from spiderfoot.__version__ import __version__
    assert __version__ == VERSION


def test_publish_refuses_a_tag_for_another_version():
    s = (ROOT / "deploy" / "publish.sh").read_text()
    assert 'TAG_VERSION="${TAG_VERSION%%-bd.*}"' in s and '"$SRC_VERSION" != "$TAG_VERSION"' in s
