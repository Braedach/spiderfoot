from __future__ import annotations

"""SpiderFoot plug-in module: tool_dnstwist."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_dnstwist
# Purpose:      SpiderFoot plug-in for using the 'dnstwist' tool.
#               Tool: https://github.com/elceef/dnstwist
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     12/11/2018
# Copyright:   (c) Steve Micallef 2018
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import which
from subprocess import PIPE, Popen, TimeoutExpired

import dns.resolver

from spiderfoot import SpiderFootEvent
from spiderfoot import SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_dnstwist(SpiderFootAsyncPlugin):

    """Identify bit-squatting, typo and other similar domains to the target using a local DNSTwist installation."""

    module_type = ModuleType(
        category=Category.DNS,
        contacts={Contact.DNS},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='DNSTwist',
    )

    meta = {
        'name': "Tool - DNSTwist",
        'summary': "Identify bit-squatting, typo and other similar domains to the target using a local DNSTwist installation.",
        'toolDetails': {
            'name': "DNSTwist",
            'description': "See what sort of trouble users can get in trying to type your domain name. "
            "Find lookalike domains that adversaries can use to attack you. "
            "Can detect typosquatters, phishing attacks, fraud, and brand impersonation. "
            "Useful as an additional source of targeted threat intelligence.",
            'website': 'https://github.com/elceef/dnstwist',
            'repository': 'https://github.com/elceef/dnstwist'
        },
    }

    # Default options
    opts = {
        'pythonpath': "python",
        'dnstwistpath': "",
        'skipwildcards': True
    }

    # Option descriptions
    optdescs = {
        'pythonpath': "Path to Python interpreter to use for DNSTwist. If just 'python' then it must be in your PATH.",
        'dnstwistpath': "Path to the where the dnstwist.py file lives. Optional.",
        'skipwildcards': "Skip TLDs and sub-TLDs that have wildcard DNS."
    }

    results = None
    errorState = False

    RETRY_THREADS = 32
    RETRY_LOOKUP_SECONDS = 5.0      # one lookup
    RETRY_TOTAL_SECONDS = 300.0     # all of them, for one domain

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self.__dataSource__ = "DNS"
    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['DOMAIN_NAME']

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["SIMILARDOMAIN", "SIMILARDOMAIN_UNCONFIRMED"]

    @staticmethod
    def _is_registered(result: dict) -> bool:
        """True when a DNS lookup of the name gave a real answer.

        dnstwist writes "!ServFail" in the record lists when a lookup fails, and then counts the name as registered.
        """
        return any(isinstance(values, list) and any(v and not str(v).startswith("!") for v in values)
                   for key, values in result.items() if key.replace("-", "_").startswith("dns_"))

    @staticmethod
    def _lookup_failed(result: dict) -> bool:
        """True when dnstwist marked a lookup of the name as failed."""
        return any(isinstance(values, list) and any(str(v).startswith("!") for v in values)
                   for key, values in result.items() if key.replace("-", "_").startswith("dns_"))

    def _name_exists(self, name: str, deadline: float) -> bool | None:
        """Look a name up once more: True, False, or None when the lookup failed again or there was no time for it."""
        if time.monotonic() >= deadline or self.checkForStop():
            return None
        resolver = dns.resolver.Resolver()
        resolver.timeout = resolver.lifetime = self.RETRY_LOOKUP_SECONDS
        try:
            resolver.resolve(name, "NS", search=False)
            return True
        except dns.resolver.NoAnswer:
            return True                 # the name exists, it only has no NS record of its own
        except dns.resolver.NXDOMAIN:
            return False
        except Exception as e:
            self.debug(f"Second lookup of {name} failed: {e}")
            return None

    def _retry(self, names: list[str]) -> tuple[list[str], list[str]]:
        """Look up again the names whose lookup failed. Returns the ones that exist and the ones still unknown."""
        if not names:
            return [], []
        self.info(f"DNS lookups failed for {len(names)} look-alike names, trying each once more")
        deadline = time.monotonic() + self.RETRY_TOTAL_SECONDS
        with ThreadPoolExecutor(max_workers=self.RETRY_THREADS) as pool:
            answers = list(pool.map(lambda name: self._name_exists(name, deadline), names))
        return ([n for n, a in zip(names, answers, strict=True) if a],
                [n for n, a in zip(names, answers, strict=True) if a is None])

    # Handle events sent to this module
    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return

        self.results[eventData] = True

        # Sanitize domain name
        if not SpiderFootHelpers.sanitiseInput(eventData):
            self.error("Invalid input, refusing to run.")
            return

        dom = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
        if not dom:
            self.error(f"Could not extract keyword from domain: {eventData}")
            return

        tld = eventData.split(dom + ".")[-1]
        # Check if the TLD has wildcards before testing
        if self.opts['skipwildcards'] and self.sf.checkDnsWildcard(tld):
            self.debug(f"Wildcard DNS detected on {eventData} TLD: {tld}")
            return

        dnstwistLocation = which('dnstwist')
        if dnstwistLocation and Path(dnstwistLocation).is_file():
            cmd = ['dnstwist']
        else:
            if not self.opts['dnstwistpath']:
                self.error(
                    "You enabled sfp_tool_dnstwist but did not set a path to the tool!")
                self.errorState = True
                return

            # Normalize path
            if self.opts['dnstwistpath'].endswith('dnstwist.py'):
                exe = self.opts['dnstwistpath']
            elif self.opts['dnstwistpath'].endswith('/'):
                exe = self.opts['dnstwistpath'] + "dnstwist.py"
            else:
                exe = self.opts['dnstwistpath'] + "/dnstwist.py"

            # If tool is not found, abort
            if not Path(exe).is_file():
                self.error("File does not exist: " + exe)
                self.errorState = True
                return

            cmd = [self.opts['pythonpath'], exe]

        try:
            p = Popen(cmd + ["-f", "json", "-r", eventData],
                      stdout=PIPE, stderr=PIPE)
            stdout, stderr = p.communicate(input=None, timeout=300)
            if p.returncode == 0:
                content = stdout
            else:
                self.error("Unable to read DNSTwist content.")
                self.debug("Error running DNSTwist: " + stderr.decode('utf-8', errors='replace') + ", " + stdout.decode('utf-8', errors='replace'))
                return

            # Names that exist become SIMILARDOMAIN events
            try:
                existing, failed = [], []
                for r in json.loads(content):
                    # Support different formats from DNStwist versions
                    domain = r.get('domain-name') or r.get('domain')
                    if not domain or self.getTarget().matches(domain, includeParents=True):
                        continue
                    if self._is_registered(r):
                        existing.append(domain)
                    elif self._lookup_failed(r):
                        failed.append(domain)
            except Exception as e:
                self.error(
                    "Couldn't parse the JSON output of DNSTwist: " + str(e))
                return

            found_again, unconfirmed = self._retry(list(dict.fromkeys(failed)))
            for domain in dict.fromkeys(existing + found_again):
                self.notifyListeners(SpiderFootEvent("SIMILARDOMAIN", domain, self.__name__, event))

            if unconfirmed:
                # One result for all of them, of a type no other module reads: following up each name would cost
                # hours of lookups for names that mostly do not exist.
                text = (f"{len(unconfirmed)} look-alike names of {eventData} whose DNS lookups failed. "
                        "They may or may not exist, and no other module has looked into them:\n"
                        + "\n".join(sorted(unconfirmed)))
                self.notifyListeners(SpiderFootEvent("SIMILARDOMAIN_UNCONFIRMED", text, self.__name__, event))
        except TimeoutExpired:
            p.kill()
            stdout, stderr = p.communicate()
            self.debug(
                f"Timed out waiting for DNSTwist to finish on {eventData}")
            return
        except Exception as e:
            self.error("Unable to run DNSTwist: " + str(e))
            return

# End of sfp_tool_dnstwist class
