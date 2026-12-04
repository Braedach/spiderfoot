"""``python -m spiderfoot.dns_service [--check]`` (development; the stack runs server.py directly, see there)."""
import sys

from spiderfoot.dns_service.server import run

if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
