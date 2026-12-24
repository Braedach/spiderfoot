from __future__ import annotations

"""SpiderFoot plug-in module: tool_testsslsh."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:        sfp_tool_testsslsh
# Purpose:     SpiderFoot plug-in for using the testssl.sh tool.
#              Tool: https://github.com/drwetter/testssl.sh
#
# Author:      <steve@binarypool.com>
#
# Created:     2022-04-02
# Copyright:   (c) Steve Micallef 2022
# Licence:     MIT
# -------------------------------------------------------------------------------

import os
import json
import tempfile
from contextlib import suppress
from netaddr import IPNetwork
from subprocess import PIPE, Popen, TimeoutExpired

from spiderfoot import SpiderFootEvent, SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed


class sfp_tool_testsslsh(SpiderFootAsyncPlugin):

    """Identify various TLS/SSL weaknesses, including Heartbleed, CRIME and ROBOT."""

    module_type = ModuleType(
        category=Category.CRAWLING_AND_SCANNING,
        contacts={Contact.TARGET},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        tool='testssl.sh',
    )

    meta = {
        'name': "Tool - testssl.sh",
        'summary': "Identify various TLS/SSL weaknesses, including Heartbleed, CRIME and ROBOT.",
        'toolDetails': {
            'name': "testssl.sh",
            'description': "testssl.sh is a free command line tool which checks "
                           "a server's service on any port for the support of "
                           "TLS/SSL ciphers, protocols as well as some "
                           "cryptographic flaws.",
            'website': "https://testssl.sh",
            'repository': "https://github.com/drwetter/testssl.sh"
        },
    }

    opts = {
        'testsslsh_path': '/tools/testssl.sh/testssl.sh',
        'netblockscan': True,
        'netblockscanmax': 24,
        'mincve': 'LOW'
    }

    optdescs = {
        'testsslsh_path': "Path to your testssl.sh executable. Must be set.",
        'netblockscan': "Test all IPs within identified owned netblocks?",
        'netblockscanmax': "Maximum netblock/subnet size to test IPs within (CIDR value, 24 = /24, 16 = /16, etc.)",
        'mincve': "Only report CVEs equal to or higher than this level, must be either LOW, MEDIUM, HIGH or CRITICAL."
    }

    results = None
    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = dict()
        self.errorState = False
        self.__dataSource__ = "Target Website"
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ['INTERNET_NAME', 'IP_ADDRESS', 'NETBLOCK_OWNER']

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            'VULNERABILITY_CVE_CRITICAL',
            'VULNERABILITY_CVE_HIGH',
            'VULNERABILITY_CVE_MEDIUM',
            'VULNERABILITY_CVE_LOW',
            'VULNERABILITY_GENERAL',
            'IP_ADDRESS'
        ]

    # testssl.sh's exit code is the number of ambiguous results it met (1, 2, 3...), so most scans of a real server do
    # not end in 0. Only the codes from here up mean that it could not do its work (doc/testssl.1.md, EXIT STATUS).
    FIRST_ERROR_CODE = 242
    ERR_CONNECT = 246

    def _run(self, args: list, fname: str, target: str) -> list | None:
        """Run testssl.sh and return its findings, or None when there are none to read (the reason is logged)."""
        try:
            p = Popen(args, stdout=PIPE, stderr=PIPE)
        except Exception as e:
            self.error(f"Unable to run testssl.sh: {e}")
            return None
        try:
            out, err = p.communicate(input=None, timeout=600)
        except TimeoutExpired as e:
            p.kill()
            p.communicate()
            self.toolStopped("testssl.sh", target, e)
            return self._unfinished(fname)
        stdout = out.decode('utf-8', errors='replace')

        if p.returncode < 0 or p.returncode >= self.FIRST_ERROR_CODE:
            if p.returncode == self.ERR_CONNECT or "Unable to open a socket" in stdout:
                self.debug(f"testssl.sh could not connect to {target}")
            else:
                said = (err.decode('utf-8', errors='replace').strip() or stdout.strip())[-300:]
                self.error(f"testssl.sh failed on {target} (exit code {p.returncode}): {said}")
            return None

        try:
            with open(fname, "r", encoding="utf-8") as f:
                text = f.read()
        except OSError as e:
            self.error(f"Could not read the testssl.sh results for {target}: {e}")
            return None
        if not text.strip():
            self.debug(f"testssl.sh returned no output for {target}")
            return None
        try:
            return json.loads(text)
        except ValueError as e:
            self.error(f"Could not parse testssl.sh output for {target} as JSON: {e}")
            return None

    @staticmethod
    def _unfinished(fname: str) -> list | None:
        """The findings in the file of a run that was stopped: a JSON list without its end, or with half a last entry."""
        try:
            with open(fname, encoding="utf-8") as f:
                text = f.read().strip()
        except OSError:
            return None
        end = text.rfind("}")
        while end > 0:
            try:
                return json.loads(text[:end + 1] + "]")
            except ValueError:
                end = text.rfind("}", 0, end)
        return None

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.errorState:
            return

        if srcModuleName == "sfp_tool_testsslsh":
            self.debug("Skipping event from myself.")
            return

        if not self.opts['testsslsh_path']:
            self.error(
                "You enabled sfp_tool_testsslsh but did not set a path to the tool!")
            self.errorState = True
            return

        if self.opts['mincve'].upper().strip() not in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            self.error(
                "Invalid CVE threshold configuration. Must be CRITICAL, HIGH, MEDIUM or LOW.")
            self.errorState = True
            return

        exe = self.opts['testsslsh_path']
        if self.opts['testsslsh_path'].endswith('/'):
            exe = f"{exe}testssl.sh"

        if not os.path.isfile(exe):
            self.error(f"File does not exist: {exe}")
            self.errorState = True
            return

        if not SpiderFootHelpers.sanitiseInput(eventData, extra=['/']):
            self.debug("Invalid input, skipping.")
            return

        targets = list()
        try:
            if eventName == "NETBLOCK_OWNER" and self.opts['netblockscan']:
                net = IPNetwork(eventData)
                if net.prefixlen < self.opts['netblockscanmax']:
                    self.debug("Skipping scanning of " +
                               eventData + ", too big.")
                    return
                for addr in net.iter_hosts():
                    targets.append(str(addr))
        except Exception as e:
            self.error(
                f"Strange netblock identified, unable to parse: {eventData} ({e})")
            return

        # Don't look up stuff twice, check IP == IP here
        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already scanned.")
            return

        if eventName != "INTERNET_NAME":
            # Might be a subnet within a subnet or IP within a subnet
            for addr in self.results:
                try:
                    if IPNetwork(eventData) in IPNetwork(addr):
                        self.debug(
                            f"Skipping {eventData} as already within a scanned range.")
                        return
                except Exception as e:
                    # self.results will also contain hostnames
                    continue

        # If we weren't passed a netblock, this will be empty
        if not targets:
            targets.append(eventData)

        for target in targets:
            if self.checkForStop():
                return

            self.results[target] = True

            # Create a temporary output file
            handle, fname = tempfile.mkstemp("testssl.json")
            os.close(handle)

            args = [
                exe,
                "-U",
                "--connect-timeout",
                "5",
                "--openssl-timeout",
                "5",
                "--severity",
                self.opts['mincve'].upper().strip(),
                "--jsonfile",
                fname,
                target
            ]
            try:
                result_json = self._run(args, fname, target)
            finally:
                with suppress(OSError):
                    os.unlink(fname)

            if not result_json:
                continue

            pevent = event
            # For netblocks, we need to create the IP address event so that
            # the event is more meaningful but check if we have applicable
            # vulnerabilities to report.
            if eventName == 'NETBLOCK_OWNER':
                generate = False
                for result in result_json:
                    if result['finding'] == "not vulnerable":
                        continue

                    if result['severity'] not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
                        continue

                    generate = True

                if generate:
                    pevent = SpiderFootEvent(
                        "IP_ADDRESS", target, self.__name__, event)
                    self.notifyListeners(pevent)

            cves = list()
            for result in result_json:
                if result['finding'] == "not vulnerable":
                    continue

                if result['severity'] not in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
                    continue

                if 'cve' in result:
                    for cve in result['cve'].split(" "):
                        if cve in cves:
                            continue
                        cves.append(cve)
                        etype, cvetext = self.sf.cveInfo(cve)
                        evt = SpiderFootEvent(
                            etype, cvetext, self.__name__, pevent)
                        self.notifyListeners(evt)
                else:
                    if result['id'] in cves:
                        continue
                    cves.append(result['id'])
                    evt = SpiderFootEvent(
                        "VULNERABILITY_GENERAL", f"{result['id']} ({result['finding']})", self.__name__, pevent)
                    self.notifyListeners(evt)

# End of sfp_tool_testsslsh class
