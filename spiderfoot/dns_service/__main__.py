"""Run sf-dns: ``python -m spiderfoot.dns_service`` (serve) or ``python -m spiderfoot.dns_service --check``."""
import os
import sys

from spiderfoot.dns_service.server import check, main

if __name__ == "__main__":
    if "--check" in sys.argv:
        port = int(os.environ.get("SF_DNS_LISTEN", "0.0.0.0:53").rsplit(":", 1)[1])
        sys.exit(check(port=port))
    main()
