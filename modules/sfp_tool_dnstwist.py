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

import time
from pathlib import Path
from shutil import which
from subprocess import PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootEvent
from spiderfoot import SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.sflib.name_lookup import check_names, is_registered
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

    LIST_SECONDS = 60               # DNSTwist's own run, which only makes up the names
    LOOKUP_SECONDS = 900.0          # all lookups, for one domain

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

    def _names(self, cmd: list[str], domain: str) -> list[str]:
        """The look-alike names DNSTwist makes up for a domain. DNSTwist looks none of them up: it drops a name without a
        word when its lookup times out, and it can not share a limit on lookups with TLD Searcher."""
        p = Popen(cmd + ["-f", "list", domain], stdout=PIPE, stderr=PIPE)
        try:
            stdout, stderr = p.communicate(timeout=self.LIST_SECONDS)
        except TimeoutExpired:
            p.kill()
            p.communicate()
            raise
        if p.returncode != 0:
            raise RuntimeError(stderr.decode("utf-8", errors="replace").strip()[-300:] or f"exit status {p.returncode}")
        names = dict.fromkeys(stdout.decode("utf-8", errors="replace").split())
        return [n for n in names if not self.getTarget().matches(n, includeParents=True)]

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

        if not self.isTargetsName(eventData):
            self.debug(f"{eventData} is not one of the target's own domains, so no look-alikes are searched for")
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

        started = time.monotonic()
        try:
            names = self._names(cmd, eventData)
        except Exception as e:
            self.noteToolRun("DNSTwist", eventData, f"it could not list the look-alike names, so none were checked: {e}")
            return
        self.noteToolRun("DNSTwist", eventData)
        self.info(f"Checking {len(names)} look-alike names of {eventData}, which can take several minutes")
        answers = check_names(names, is_registered, seconds=self.LOOKUP_SECONDS, stop=self.checkForStop,
                              slowed=lambda n: self.info(f"Many DNS lookups failed, so only {n} are open at a time for now."),
                              progress=lambda done, total: self.info(
                                  f"Checked {done} of {total} look-alike names of {eventData}"))
        if self.checkForStop():
            return

        # Names that exist become SIMILARDOMAIN events
        existing = [name for name, found in answers.items() if found]
        unconfirmed = [name for name, found in answers.items() if found is None]
        self.info(f"Look-alike names of {eventData}: {len(existing)} exist, {len(unconfirmed)} could not be checked "
                  f"({time.monotonic() - started:.0f} seconds)")
        for domain in existing:
            self.notifyListeners(SpiderFootEvent("SIMILARDOMAIN", domain, self.__name__, event))

        if unconfirmed:
            # One result for all of them, of a type no other module reads: following up each name would cost
            # hours of lookups for names that mostly do not exist.
            text = (f"{len(unconfirmed)} look-alike names of {eventData} whose DNS lookups failed. "
                    "They may or may not exist, and no other module has looked into them:\n"
                    + "\n".join(sorted(unconfirmed)))
            self.notifyListeners(SpiderFootEvent("SIMILARDOMAIN_UNCONFIRMED", text, self.__name__, event))

# End of sfp_tool_dnstwist class
