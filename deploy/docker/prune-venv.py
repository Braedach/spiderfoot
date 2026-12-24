#!/usr/bin/env python3
# =============================================================================
# deploy/docker/prune-venv.py
# Version: 1.0.0
# Created: 2026-12-24
#
# Summary:
#   Purpose:
#     Remove named distributions from a virtual environment at image build time,
#     file by file from each one's own RECORD, dist-info included. Used only by
#     Dockerfile.active-scanner, in a build stage, so the files never reach a
#     layer of the final image (deleting them in a later layer would not make
#     the image any smaller).
#   Usage:
#     /opt/venv/bin/python prune-venv.py <distribution> [<distribution> ...]
#   Fails (exit 1) if a named distribution is not installed, so a renamed or
#   dropped package cannot silently leave the list stale.
#
# Changelog:
#   1.0.0 (2026-12-24) - Initial version.
# =============================================================================
import importlib.metadata as md
import os
import shutil
import sys


def prune(name: str) -> int:
    dist = md.distribution(name)
    own = dist.metadata["Name"]
    files = list(dist.files or [])
    site = os.path.normpath(str(dist.locate_file("")))
    # Top-level directories other installed distributions also use (a shared namespace such as google/).
    shared = {str(f).split("/")[0] for d in md.distributions() if d.metadata["Name"] != own for f in d.files or []}
    removed = 0
    dirs = set()
    for f in files:
        path = os.path.normpath(str(f.locate()))
        if os.path.isfile(path) or os.path.islink(path):
            os.remove(path)
            removed += 1
        dirs.add(os.path.dirname(path))
    # Byte-code caches written after install are not in RECORD, so a package directory can be left holding only
    # __pycache__: remove each top-level directory this distribution owned alone, then any directory it emptied.
    for top in {str(f).split("/")[0] for f in files if not str(f).startswith("..")} - shared:
        path = os.path.join(site, top)
        if os.path.isdir(path):
            shutil.rmtree(path)
    for d in sorted(dirs, key=len, reverse=True):
        while d.startswith(site + os.sep) and os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
            d = os.path.dirname(d)
    return removed


def main(names: list[str]) -> int:
    if not names:
        print("usage: prune-venv.py <distribution> [...]", file=sys.stderr)
        return 2
    for name in names:
        try:
            n = prune(name)
        except md.PackageNotFoundError:
            print(f"[prune-venv] {name} is not installed - update the list", file=sys.stderr)
            return 1
        print(f"[prune-venv] removed {name} ({n} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
