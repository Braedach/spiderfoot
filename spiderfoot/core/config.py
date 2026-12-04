"""
Configuration Manager for SpiderFoot

This module provides centralized configuration management for all SpiderFoot components.
It handles default configurations, user overrides, and validation.
"""

from __future__ import annotations

import os
import logging
from pathlib import Path
from typing import Any
from copy import deepcopy

from spiderfoot import SpiderFootHelpers
from spiderfoot.config.constants import DEFAULT_WEB_PORT, DEFAULT_API_PORT


class ConfigManager:
    """Centralized configuration management for SpiderFoot."""

    # Default configuration options
    DEFAULT_CONFIG = {
        '_debug': False,
        # Was 3, then 12 (see history below) - now 24. The 12-thread pool
        # is shared across ALL ~290 modules, round-robin, with no per-module
        # reservation beyond each module's own 10-in-flight submission cap
        # (spiderfoot/plugins/plugin.py's maxThreads). Found live 2026-11-13
        # (rc.25 scope re-test, example.net): a heavy co-hosted-site
        # discovery burst (hundreds of hostnames queued for sfp_dnsresolve)
        # stalled scan progress for 28+ minutes with dozens of other modules
        # also mid-scan and contending for the same 12 real worker threads -
        # the host had full headroom throughout (load ~1/12 cores, confirmed
        # live), so this was pool contention, not a resource limit. Raised
        # together with sfp_dnsresolve's own maxThreads override (see that
        # module) since it's the single highest-fan-in module (nearly every
        # discovery module's classification converges through it) and now
        # also carries the scope-guard's markIPShared() dispatch.
        #
        # History: was 3. A domain scan with heavy co-hosted-site discovery
        # (~100 third parties) ran 14+ hours producing only ~25k events at
        # that default - not CPU/memory/WAN-bound (confirmed: the host had
        # headroom throughout), just badly serialised: this is almost
        # entirely I/O-bound work (DNS/HTTP waits). Validated live
        # 2026-11-13 against example.net at 12: ~10x throughput (~40k
        # events/hour, sustained), zero rate-limit/429/connection-refused
        # signals from any third party. See deploy/REFERENCE.md for the full
        # note.
        '_maxthreads': 24,
        '__logging': True,
        '__outputfilter': None,
        # Was Firefox/62.0 (2018) - updated to current stable (2026-11-13,
        # verified live: Firefox 160, released 2026-11-09).
        '_useragent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0',
        # Was '' (system/local resolver). This fork's purpose is external
        # reconnaissance - an internal/local resolver can give split-horizon
        # answers that don't reflect what an actual external attacker would
        # see, and large scan volumes (see the _maxthreads comment above)
        # can flood local DNS infrastructure (a reverse-proxy's logs, in
        # one case found live 2026-11-13) with lookups that have nothing to
        # do with normal local traffic. Cloudflare's public resolver.
        '_dnsserver': '1.1.1.1',
        '_fetchtimeout': 5,
        '_internettlds': 'https://publicsuffix.org/list/effective_tld_names.dat',
        '_internettlds_cache': 72,
        # Hours to cache fetched Cloudflare/Fastly CDN IP ranges (see
        # spiderfoot/cdn_ranges.py) before the next scan re-fetches them.
        # Security-relevant list, so refreshed more often than the TLD
        # list above; a failed fetch falls back to the last good cache or
        # the static snapshot, never blocks or fails scan startup.
        '_cdn_ranges_cache': 24,
        '_genericusers': '',
        '__database': '',
        '__modules__': None,
        '__correlationrules__': None,
        '_socks1type': '',
        '_socks2addr': '',
        '_socks3port': '',
        '_socks4user': '',
        '_socks5pwd': '',
        # Tor is a separate setting from the general proxy above and is used only for .onion
        # addresses (see spiderfoot/sflib/proxy.py). The defaults match the sf-tor service in
        # the deploy stacks, so dark-web modules work out of the box.
        '_tor_enabled': True,
        '_tor_host': 'sf-tor',
        '_tor_port': 9050,
        '_searxng_enabled': False,
        '_searxng_url': '',
        '_searxng_max_queries': 6,
        '_searxng_delay': 2.0,
        '_searxng_timeout': 20,
        '_searxng_results': 10,
        '_strict_scope': True,
        '_scope_guard_mode': 'enforce',
        '_scope_asn_authorised': False,
        '_scope_asn_max_addresses': 256,
        '_cdn_asn_check': True,
    }

    # Configuration descriptions
    CONFIG_DESCRIPTIONS = {
        '_debug': "Enable debugging?",
        '_maxthreads': "Max number of modules to run concurrently",
        '_useragent': (
            "User-Agent string to use for HTTP requests. Prefix with an '@' to randomly select the"
            " User Agent from a file containing user agent strings for each request, e.g."
            " @C:\\useragents.txt or @/home/bob/useragents.txt. Or supply a URL to load the list from there."
        ),
        '_dnsserver': (
            "DNS server for scans of public targets (domains, public addresses, ASNs, people), reached over encrypted"
            " DNS (DNS over TLS, port 853) so a gateway cannot rewrite its answers; it must support DNS over TLS"
            " (1.1.1.1, 9.9.9.9 and 8.8.8.8 do). Scans of a private address or range always use this network's own"
            " resolver. Leave empty to use this network's own resolver for every scan."
        ),
        '_fetchtimeout': "Number of seconds before giving up on a HTTP request.",
        '_internettlds': "List of Internet TLDs.",
        '_internettlds_cache': (
            "Hours to cache the Internet TLD list. This can safely be quite a long"
            " time given that the list doesn't change too often."
        ),
        '_cdn_ranges_cache': (
            "Hours to cache fetched Cloudflare/Fastly CDN IP ranges, used to"
            " stop invasive modules scanning a shared anycast edge even when"
            " it's the target's own, legitimately-resolved address."
        ),
        '_genericusers': (
            "List of usernames that if found as usernames or as part of e-mail addresses,"
            " should be treated differently to non-generics."
        ),
        '_socks1type': (
            "General outbound proxy type: '4' (SOCKS4), '5' (SOCKS5) or 'HTTP'. Leave empty for a direct"
            " connection. Tor has its own setting and is not configured here."
        ),
        '_socks2addr': 'General outbound proxy host name or IP address.',
        '_socks3port': 'General outbound proxy TCP port. Usually 1080 for SOCKS, 8080 for HTTP.',
        '_socks4user': 'SOCKS Username. Valid only for SOCKS4 and SOCKS5 servers.',
        '_socks5pwd': "SOCKS Password. Valid only for SOCKS5 servers.",
        '_tor_enabled': (
            "Use Tor for .onion addresses. Only dark-web modules fetch .onion addresses; all other"
            " requests never go through Tor."
        ),
        '_tor_host': "Tor SOCKS host. The sf-tor service of the deploy stack by default.",
        '_tor_port': "Tor SOCKS port. 9050 by default.",
        '_searxng_enabled': "Search the web for a person, email address or phone number through your own SearXNG server. Off by default.",
        '_searxng_url': "Address of your SearXNG server, for example https://search.example.org. Empty by default: nothing is sent anywhere until you enter it. The server must answer JSON (enable the json format in its settings.yml).",
        '_searxng_max_queries': "Most searches SpiderFoot sends to SearXNG for one scan target.",
        '_searxng_delay': "Seconds SpiderFoot waits between searches. How fast the search engines behind SearXNG may really be queried is governed by the SearXNG server (its rate limiter and engine settings); this only caps what SpiderFoot sends.",
        '_searxng_timeout': "Seconds to wait for each SearXNG search.",
        '_searxng_results': "Results kept from each search.",
        '_modulesenabled': "Modules enabled for the scan.",
        '_scope_guard_mode': (
            "Scope guard for active modules (web and TLS probes, port scanners, crawlers). 'enforce' (the default)"
            " refuses contact with hosts outside the target's scope, and for a public target with any private address"
            " or any name that resolves to one on this network; 'log' only records what it would block; 'off'"
            " disables it. Passive lookups and identity tools are never blocked."
        ),
        '_scope_asn_authorised': (
            "ASN scans: allow active contact with the ASN's registered addresses. Off by default; turn on only with"
            " explicit authorisation for that ASN."
        ),
        '_scope_asn_max_addresses': "ASN scans with active contact authorised: the most distinct addresses contacted.",
        '_cdn_asn_check': "Also recognise shared CDN and DDoS-protection edge addresses by their network (ASN), looked up through Team Cymru's DNS service, so active modules do not scan a provider's shared servers. A failed lookup never blocks anything.",
        '_strict_scope': (
            "Block events from reaching invasive tool modules (port scanners, web/TLS"
            " probes, etc.) unless the event's data is within the scan target's own"
            " scope (the target itself, its resolved hosts/addresses, or its own"
            " subnet). Prevents discovery modules (netblock/affiliate/co-hosted-site"
            " lookups) from causing active scans of unrelated third-party"
            " infrastructure. Leave this on unless you have a specific, authorised"
            " reason to scan beyond the target's own scope."
        ),
    }

    def __init__(self) -> None:
        """Initialize the configuration manager."""
        self.log = logging.getLogger(f"spiderfoot.{__name__}")
        self._config = deepcopy(self.DEFAULT_CONFIG)
        self._initialized = False

    def initialize(self) -> dict[str, Any]:
        """
        Initialize configuration with runtime values.

        Returns:
            Dict containing the initialized configuration
        """
        try:
            # Initialize SpiderFootHelpers dependent configuration
            try:
                self._config['_genericusers'] = ",".join(
                    SpiderFootHelpers.usernamesFromWordlists(['generic-usernames'])
                )
                self._config['__database'] = f"{SpiderFootHelpers.dataPath()}/spiderfoot.db"
            except Exception as e:
                self.log.error("Failed to initialize SpiderFootHelpers configuration: %s", e)
                # Use fallback values
                self._config['_genericusers'] = ""
                default_data_path = Path.home() / '.spiderfoot'
                default_data_path.mkdir(exist_ok=True)
                self._config['__database'] = str(default_data_path / 'spiderfoot.db')

            # Override with PostgreSQL if SF_POSTGRES_DSN is set
            import os as _os
            _pg_dsn = _os.environ.get('SF_POSTGRES_DSN', '')
            if _pg_dsn:
                self._config['__database'] = _pg_dsn
                self._config['__dbtype'] = 'postgresql'
                self.log.info("Using PostgreSQL backend from SF_POSTGRES_DSN")

            # Add configuration descriptions
            self._config['__globaloptdescs__'] = self.CONFIG_DESCRIPTIONS

            self._initialized = True
            self.log.info("Configuration initialized successfully")
            return deepcopy(self._config)

        except Exception as e:
            self.log.error("Failed to initialize configuration: %s", e)
            raise

    def get_config(self) -> dict[str, Any]:
        """
        Get the current configuration.

        Returns:
            Dict containing the current configuration
        """
        if not self._initialized:
            return self.initialize()
        return deepcopy(self._config)

    def update_config(self, updates: dict[str, Any]) -> None:
        """
        Update configuration with new values.

        Args:
            updates: Dictionary of configuration updates
        """
        if not isinstance(updates, dict):
            raise TypeError("Updates must be a dictionary")

        self._config.update(updates)
        self.log.debug("Configuration updated with %s changes", len(updates))

    def validate_legacy_files(self) -> None:
        """
        Validate that legacy files are not present in the application directory.

        Raises:
            SystemExit: If legacy files are found
        """
        script_dir = os.path.dirname(os.path.abspath(__file__))

        # Check for legacy database files
        legacy_db_path = os.path.join(script_dir, '../../../spiderfoot.db')
        if os.path.exists(legacy_db_path):
            self.log.error("spiderfoot.db file exists in %s", os.path.dirname(legacy_db_path))
            self.log.error(
                "SpiderFoot no longer supports loading the spiderfoot.db"
                " database from the application directory."
            )
            self.log.error(
                "The database is now loaded from your home directory:"
                " %s/spiderfoot.db", SpiderFootHelpers.dataPath()
            )
            self.log.error(
                "This message will go away once you move or remove"
                " spiderfoot.db from %s", os.path.dirname(legacy_db_path)
            )
            raise SystemExit(-1)

        # Check for legacy passwd files
        legacy_passwd_path = os.path.join(script_dir, '../../../passwd')
        if os.path.exists(legacy_passwd_path):
            self.log.error("passwd file exists in %s", os.path.dirname(legacy_passwd_path))
            self.log.error("SpiderFoot no longer supports loading credentials from the application directory.")
            self.log.error(
                "The passwd file is now loaded from your home"
                " directory: %s/passwd", SpiderFootHelpers.dataPath()
            )
            self.log.error(
                "This message will go away once you move or remove"
                " passwd from %s", os.path.dirname(legacy_passwd_path)
            )
            raise SystemExit(-1)

    def get_web_config(self, host: str = '127.0.0.1', port: int = DEFAULT_WEB_PORT,
                      root: str = '/', cors_origins: list | None = None) -> dict[str, Any]:
        """
        Get web server configuration.

        Args:
            host: Host to bind to
            port: Port to bind to
            root: Root path
            cors_origins: CORS origins list

        Returns:
            Dict containing web server configuration
        """
        return {
            'host': host,
            'port': port,
            'root': root,
            'cors_origins': cors_origins or [],
        }

    def get_api_config(self, host: str = '127.0.0.1', port: int = DEFAULT_API_PORT,
                      workers: int = 1, log_level: str = 'info',
                      reload: bool = False) -> dict[str, Any]:
        """
        Get API server configuration.

        Args:
            host: Host to bind to
            port: Port to bind to
            workers: Number of worker processes
            log_level: Logging level
            reload: Enable auto-reload

        Returns:
            Dict containing API server configuration
        """
        return {
            'host': host,
            'port': port,
            'workers': workers,
            'log_level': log_level,
            'reload': reload
        }

    def apply_command_line_args(self, args: Any) -> None:
        """
        Apply command line arguments to configuration.

        Args:
            args: Parsed command line arguments
        """
        if hasattr(args, 'debug') and args.debug:
            self._config['_debug'] = True

        if hasattr(args, 'max_threads') and args.max_threads:
            self._config['_maxthreads'] = args.max_threads
