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

from spiderfoot import capacity
from spiderfoot import SpiderFootEvent, SpiderFootHelpers
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.scan_pace import CLOSED, OPEN, port_states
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
        self._no_connection = {}        # target testssl.sh could not connect to -> its event
        self._not_tested = []           # and those that gave no connection at the end of the scan either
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
    PORT = 443                          # what testssl.sh tests when only a name or address is given
    NO_CONNECTION = "no connection"

    def finish(self) -> None:
        """The scan is quiet now: test the servers that gave no connection once more, and say which were never tested.

        A server that is busy with the other tools, or a firewall that limits new connections, looks like one without TLS.
        """
        waiting, self._no_connection = self._no_connection, {}
        if waiting and not self.errorState and not self.checkForStop():
            states = port_states((target, self.PORT) for target in waiting)
            for target, event in waiting.items():
                state = states[(target, self.PORT)]
                if state == CLOSED:
                    self.debug(f"{target} has nothing on port {self.PORT}, so there is no TLS to test")
                elif event.eventType == "NETBLOCK_OWNER" and state != OPEN:
                    continue            # most addresses of a range are not in use
                elif state != OPEN or self.checkForStop() or self._test(target, event) == self.NO_CONNECTION:
                    self._not_tested.append(target)
            if self._not_tested:
                gap = (f"{len(self._not_tested)} server(s) gave no connection on port {self.PORT}, also not at the end of the scan, so "
                       f"their TLS was not tested: {self.someOf(self._not_tested, 20)}.")
                self.error("testssl.sh: " + gap)
                self.noteGap("connect", gap)
        super().finish()

    def _run(self, args: list, fname: str, target: str) -> list | str | None:
        """``_run_now`` once a tool slot is free."""
        with capacity.slot(self) as free:
            return self._run_now(args, fname, target) if free else None

    def _run_now(self, args: list, fname: str, target: str) -> list | str | None:
        """Run testssl.sh and return its findings, NO_CONNECTION, or None when there are none to read (the reason is logged)."""
        try:
            p = Popen(args, stdout=PIPE, stderr=PIPE)
        except Exception as e:
            self.noteToolRun("testssl.sh", target, str(e))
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
                return self.NO_CONNECTION
            self.noteToolRun("testssl.sh", target, self.exitText(p.returncode, err, stdout))
            return None
        self.noteToolRun("testssl.sh", target)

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

        exe = self._program()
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
            if self._test(target, event) == self.NO_CONNECTION:
                self._no_connection[target] = event

    def _program(self) -> str:
        path = self.opts['testsslsh_path']
        return f"{path}testssl.sh" if path.endswith('/') else path

    def _test(self, target: str, event: SpiderFootEvent) -> str | None:
        """Run testssl.sh on one target and report what it finds. Returns NO_CONNECTION when it could not connect."""
        # Create a temporary output file
        handle, fname = tempfile.mkstemp("testssl.json")
        os.close(handle)

        args = [
            self._program(),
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

        if not result_json or result_json == self.NO_CONNECTION:
            return result_json or None

        pevent = event
        # For netblocks, we need to create the IP address event so that
        # the event is more meaningful but check if we have applicable
        # vulnerabilities to report.
        if event.eventType == 'NETBLOCK_OWNER':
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
        return None

# End of sfp_tool_testsslsh class
