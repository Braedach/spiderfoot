from __future__ import annotations

"""SpiderFoot plug-in module: accounts."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_accounts
# Purpose:      Identify the existence of a given acount on various sites thanks
#               to Micah Hoffman's (https://github.com/WebBreacher) list.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     18/02/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import re
import random
import threading
import time
from queue import Empty as QueueEmpty
from queue import Queue

from spiderfoot import SpiderFootEvent, SpiderFootHelpers
from spiderfoot.plugins import refusal
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_accounts(SpiderFootAsyncPlugin):
    """Look for possible associated accounts on over 500 social and other websites such as Instagram, Reddit, etc."""
    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Account Finder', 'https://github.com/WebBreacher/WhatsMyName', ReachOut.MANY, Cost.FREE),
    )

    meta = {
        'name': "Account Finder",
        'summary': "Look for possible associated accounts on over 500 social and other websites such as Instagram, Reddit, etc.",
    }

    # Default options
    opts = {
        "ignorenamedict": True,
        "ignoreworddict": True,
        "musthavename": True,
        "userfromemail": True,
        "permutate": False,
        "usernamesize": 4,
        "batch_size": 40
    }

    # Option descriptions
    optdescs = {
        "ignorenamedict": "Don't bother looking up names that are just stand-alone first names (too many false positives).",
        "ignoreworddict": "Don't bother looking up names that appear in the dictionary.",
        "musthavename": "The username must be mentioned on the social media page to consider it valid (helps avoid false positives).",
        "userfromemail": "Extract usernames from e-mail addresses at all? If disabled this can reduce false positives for common usernames but for highly unique usernames it would result in missed accounts.",
        "permutate": "Look for the existence of account name permutations. Useful to identify fraudulent social media accounts or account squatting.",
        "usernamesize": "The minimum length of a username to query across social media sites. Helps avoid false positives for very common short usernames.",
        "batch_size": "Maximum concurrent lookups per batch for this module's own enumeration (independent of the scan-wide _maxthreads)."
    }

    # HTTP answers that mean the site is down, overloaded or limiting requests, not that the account is missing
    UNAVAILABLE_CODES = ("429", "502", "503", "504")
    # Answers that refuse the question. A site's list entry says which code means "exists" and which "missing"; one of
    # these that is neither says nothing about the account
    REFUSED_CODES = ("401", "403", "406", "429", "451", "500", "520", "521", "522", "523", "524", "999")
    # A site that did not answer for this many names in a row is not asked about the next names until the end of the scan
    SILENT_AFTER = 2
    # Seconds a site gets when it is asked again at the end; in the first round it is the general limit, which is short
    LATE_TIMEOUT = 20
    # and the pause after "too many requests" there: another scan may be asking the site too
    LIMITED_WAIT = 20
    # how many unreachable sites one log line names
    LIST_LIMIT = 15

    results = None
    reportedUsers = list()
    unreachable = set()
    unreachableReported = set()
    siteResults = dict()
    sites = list()
    errorState = False
    distrustedChecked = False
    not_checked = ""
    lock = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.commonNames = list()
        self.reportedUsers = list()
        self.unreachable = set()
        self.unreachableReported = set()
        self.silent = {}            # site name -> names in a row it did not answer about
        self.postponed = {}         # site name -> (site, [(name, event, type of result)]) still to be asked
        self.neverAnswered = {}     # site name -> names it was never checked for
        self.not_checked = ""       # for the module's outcome (scan/module_outcomes.py)
        self.errorState = False
        self.distrustedChecked = False
        self.__dataSource__ = "Social Media"
        self.lock = threading.Lock()
        self.commonNames = SpiderFootHelpers.humanNamesFromWordlists()
        self.words = SpiderFootHelpers.dictionaryWordsFromWordlists()

        self.sites = []
        self.loadSites()

    SITE_LIST = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"

    def loadSites(self) -> bool:
        """Load the list of account sites: the copy of the last two days, a new one, or else an older copy."""
        content = self.cache_get("sfaccountsv2", 48)
        if content is None:
            data = self.fetch_url(self.SITE_LIST, useragent="SpiderFoot")
            if data and data.get('content') and str(data.get('code') or "200") == "200":
                content = data['content']
                self.cache_put("sfaccountsv2", content)
            else:
                content = self.sf.cacheGet("sfaccountsv2", 0)
                if not isinstance(content, str) or not content:
                    self.error(f"Unable to fetch {self.SITE_LIST}")
                    return False
                self.info("The list of account sites could not be fetched; an older copy of it is used.")

        try:
            self.sites = [site for site in json.loads(
                content)['sites'] if not site.get('valid', True) is False]
        except Exception as e:
            self.error(f"Unable to parse social media accounts list: {e}")
            self.errorState = True
        return bool(self.sites)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["EMAILADDR", "DOMAIN_NAME", "HUMAN_NAME", "USERNAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["USERNAME", "ACCOUNT_EXTERNAL_OWNED",
                "SIMILAR_ACCOUNT_EXTERNAL"]

    # a check that asks a search page ("/search?query=...") rather than a profile URL
    WEAK_CHECK = re.compile(r"(?:[?&](?:search|query|q|s)=|/search(?:/|\?|$))", re.IGNORECASE)

    def checkSite(self, name: str, site: dict, timeout: int | None = None, results: dict | None = None) -> str:
        """Check one site for a name. Returns "limited" or "silent" when it was not possible, else "".

        What it finds goes into ``results`` (``siteResults`` when not given).
        """
        results = self.siteResults if results is None else results
        if 'uri_check' not in site:
            return ""

        # A name with a dot cannot be a one-label subdomain: "jane.mary.example.example.com" is a different, nested
        # name, and such sites answer for any subdomain (a wildcard), so the check would "find" an account that cannot
        # exist. Not a loss of data: there is no such account.
        if "." in name and "://{account}." in site['uri_check']:
            self.debug(f"Skipping {site['name']}: a dotted name cannot be a subdomain there.")
            return ""

        url = site['uri_check'].format(account=name)
        if 'uri_pretty' in site:
            ret_url = site['uri_pretty'].format(account=name)
        else:
            ret_url = url
        retname = f"{site['name']} (Category: {site['cat']})\n<SFURL>{ret_url}</SFURL>"
        if self.WEAK_CHECK.search(site['uri_check']):
            # The check asks the site's search page, not a profile: it still reports what it found (the model and the
            # scoring decide what that is worth) but says how weak the evidence is.
            retname += "\n(weak evidence: this check requests the site's search page, not a profile)"

        post = None
        if site.get('post_body'):
            post = site['post_body']

        res = self.fetch_url(
            url,
            postData=post,
            timeout=timeout or self.opts['_fetchtimeout'],
            useragent=self.opts['_useragent'],
            noLog=True,
            verify=False
        )

        # No answer at all (a timeout, a refused or dead connection) or a site that says it is down: the account was
        # not checked. It is recorded as not found, but reported at the end of the run so that "not checked" is
        # never mistaken for "no account".
        if res is None or res.get('code') is None or str(res.get('code')) in self.UNAVAILABLE_CODES \
                or self.refusedToSay(res, site):
            with self.lock:
                self.unreachable.add(site['name'])
                results[retname] = False
            return "limited" if res is not None and str(res.get('code')) == "429" else "silent"

        if not res.get('content'):
            with self.lock:
                results[retname] = False
            return ""

        if site.get('e_code') != site.get('m_code'):
            if res['code'] != str(site.get('e_code')):
                with self.lock:
                    results[retname] = False
                return ""

        if site.get('e_string') not in res['content'] or (site.get('m_string') and site.get('m_string') in res['content']):
            with self.lock:
                results[retname] = False
            return ""

        if self.opts['musthavename']:
            if name.lower() not in res['content'].lower():
                self.debug(
                    f"Skipping {site['name']} as username not mentioned.")
                with self.lock:
                    results[retname] = False
                return ""

        # Some sites can't handle periods so treat bob.abc and bob as the same
        # NOTE: WhatsMyName does not yet support usernames containing '.'
        if "." in name:
            firstname = name.split(".")[0]
            if firstname + "<" in res['content'] or firstname + '"' in res['content']:
                with self.lock:
                    results[retname] = False
                return ""

        with self.lock:
            results[retname] = True
        return ""

    def refusedToSay(self, res: dict, site: dict) -> bool:  # noqa: N802
        """True when the site turned the question away (a block, a limit, a robot check) instead of answering it."""
        code = str(res.get('code'))
        missing = (site.get('m_string') or "") in str(res.get('content') or "") if site.get('m_string') else False
        if code in (str(site.get('e_code')), str(site.get('m_code'))):
            wall = refusal.read(res)        # a challenge page sent with HTTP 200
            return bool(wall) and not missing and site.get('e_string') not in str(res.get('content') or "")
        return code in self.REFUSED_CODES

    # A check that makes no progress for this long is treated as hung. The floor is a class attribute so
    # tests can shorten it. MAX_DURATION is a hard ceiling for one username's whole run.
    STALL_FLOOR = 30
    MAX_DURATION = 900

    def checkSites(self, username: str, sites: list = None) -> list | None:
        """Check Sites."""
        lastProgress = [time.monotonic()]

        def processSiteQueue(username: str, queue: list) -> None:
            """Process SiteQueue."""
            try:
                while not self.checkForStop():
                    site = queue.get(timeout=0.1)
                    try:
                        self.checkSite(username, site)
                    except Exception as e:
                        self.debug(
                            f'Thread {threading.current_thread().name} exception: {e}')
                    lastProgress[0] = time.monotonic()
            except QueueEmpty:
                return

        startTime = time.monotonic()

        # results will be collected in siteResults
        self.siteResults = {}
        self.unreachable = set()

        sites = self.sites if sites is None else sites

        # load the queue
        queue = Queue()
        for site in sites:
            queue.put(site)

        # start the scan threads
        threads = []
        for i in range(min(len(sites), self.opts['batch_size'])):
            thread = threading.Thread(
                name=f'sfp_accounts_scan_{i}',
                target=processSiteQueue,
                args=(username, queue))
            thread.daemon = True
            thread.start()
            threads.append(thread)

        # wait for all scan threads to finish, bounded by an overall
        # deadline - a single hung site check (no response, dropped by a
        # firewall) must never be able to block this forever, which stalls
        # the WHOLE SCAN forever since handleEvent() won't return until
        # this does. Confirmed live 2026-11-13: this exact class of
        # unbounded wait, shared by 6 other modules (a threading.enumerate()
        # busy-wait rather than this sequential .join(), but the same risk),
        # silently stalled a scan overnight with no error, no crash, no
        # symptom beyond the scan never finishing.
        # The wait is bounded by STALL, not by a total time: 20 threads legitimately take a minute or
        # more to work through hundreds of sites, and a flat total deadline cut every username short and
        # silently skipped the remaining sites. It gives up only when no site check has finished for
        # STALL seconds (everything left is hung), or after MAX_DURATION in total.
        stall = max(self.STALL_FLOOR, self.opts.get('_fetchtimeout', 15) * 4)
        hardStop = startTime + self.MAX_DURATION
        timed_out = False
        while any(t.is_alive() for t in threads):
            now = time.monotonic()
            if now - lastProgress[0] > stall or now > hardStop:
                timed_out = True
                break
            time.sleep(0.1)
        if timed_out:
            self.error(
                "Account-site checks stopped making progress. The remaining"
                " sites for this username are asked again before the scan ends"
                " (a site may be unresponsive).")

            with self.lock:
                while not queue.empty():        # not even asked: these are asked at the end of the scan, like the silent ones
                    self.unreachable.add(queue.get_nowait()['name'])

        for site in sites:
            self.silent[site['name']] = self.silent.get(site['name'], 0) + 1 if site['name'] in self.unreachable else 0
        self.reportUnreachable(len(sites))

        duration = time.monotonic() - startTime
        scanRate = len(sites) / duration
        self.debug(
            f'Scan statistics: name={username}, count={len(self.siteResults)}, duration={duration:.2f}, rate={scanRate:.0f}')

        return [site for site, found in self.siteResults.items() if found]

    def reportUnreachable(self, total: int) -> None:
        """Say in the scan log how many sites did not answer, naming each one only the first time."""
        with self.lock:
            names = sorted(self.unreachable)
        if not names:
            return

        new = [n for n in names if n not in self.unreachableReported]
        self.unreachableReported.update(names)
        text = f"{len(names)} of {total} account sites gave no usable answer, so accounts there were not checked yet"
        if new:
            shown = ", ".join(new[:self.LIST_LIMIT])
            more = f" and {len(new) - self.LIST_LIMIT} more" if len(new) > self.LIST_LIMIT else ""
            text += f". Not seen before: {shown}{more}"
        self.warning(text + ". They are asked again before the scan ends.")

    def generatePermutations(self, username: str) -> list:
        """GeneratePermutations."""
        permutations = list()
        prefixsuffix = ['_', '-']
        replacements = {
            'a': ['4', 's'],
            'b': ['v', 'n'],
            'c': ['x', 'v'],
            'd': ['s', 'f'],
            'e': ['w', 'r'],
            'f': ['d', 'g'],
            'g': ['f', 'h'],
            'h': ['g', 'j', 'n'],
            'i': ['o', 'u', '1'],
            'j': ['k', 'h', 'i'],
            'k': ['l', 'j'],
            'l': ['i', '1', 'k'],
            'm': ['n'],
            'n': ['m'],
            'o': ['p', 'i', '0'],
            'p': ['o', 'q'],
            'r': ['t', 'e'],
            's': ['a', 'd', '5'],
            't': ['7', 'y', 'z', 'r'],
            'u': ['v', 'i', 'y', 'z'],
            'v': ['u', 'c', 'b'],
            'w': ['v', 'vv', 'q', 'e'],
            'x': ['z', 'y', 'c'],
            'y': ['z', 'x'],
            'z': ['y', 'x'],
            '0': ['o'],
            '1': ['l'],
            '2': ['5'],
            '3': ['e'],
            '4': ['a'],
            '5': ['s'],
            '6': ['b'],
            '7': ['t'],
            '8': ['b'],
            '9': []
        }
        pairs = {
            'oo': ['00'],
            'll': ['l1l', 'l1l', '111', '11'],
            '11': ['ll', 'lll', 'l1l', '1l1']
        }

        # Generate a set with replacements, then
        # add suffixes and prefixes.
        pos = 0
        for c in username:
            if c not in replacements:
                continue
            if len(replacements[c]) == 0:
                continue
            npos = pos + 1
            for xc in replacements[c]:
                newuser = username[0:pos] + xc + username[npos:len(username)]
                permutations.append(newuser)

            pos += 1

        # Search for common double-letter replacements
        for p in pairs:
            if p in username:
                for r in pairs[p]:
                    permutations.append(username.replace(p, r))

        # Search for prefixed and suffixed usernames
        for c in prefixsuffix:
            permutations.append(username + c)
            permutations.append(c + username)

        # Search for double character usernames
        pos = 0
        for c in username:
            permutations.append(
                username[0:pos] + c + c + username[(pos + 1):len(username)])
            pos += 1

        return list(set(permutations))

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        users = list()

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        # Skip events coming from me unless they are USERNAME events
        if eventName != "USERNAME" and srcModuleName == "sfp_accounts":
            self.debug(f"Ignoring {eventName}, from self.")
            return

        if eventData in self.results:
            return

        if not self.sites and not self.loadSites():
            self.errorState = True      # when the list did not come for a moment, this name is taken up again later
            return

        self.results[eventData] = True

        # If being called for the first time, let's see how trusted the
        # sites are by attempting to fetch a garbage user.
        if not self.distrustedChecked:
            # Check if a state cache exists first, to not have to do this all the time
            content = self.cache_get("sfaccounts_state_v3", 72)
            if content:
                if content != "None":  # "None" is written to the cached file when no sites are distrusted
                    # Older builds cached the list itself, and the modern cache hands back whatever type was
                    # stored, so accept a list as well as the newline-joined text.
                    lines = content if isinstance(content, list) else str(content).split("\n")
                    delsites = [line for line in lines if line]
                    self.sites = [
                        d for d in self.sites if d['name'] not in delsites]
            else:
                randpool = 'abcdefghijklmnopqrstuvwxyz1234567890'
                randuser = ''.join(
                    [random.SystemRandom().choice(randpool) for x in range(10)])
                res = self.checkSites(randuser)
                if res:
                    delsites = list()
                    for site in res:
                        sitename = site.split(" (Category:")[0]
                        self.debug(f"Distrusting {sitename}")
                        delsites.append(sitename)
                    self.sites = [
                        d for d in self.sites if d['name'] not in delsites]
                else:
                    # The caching code needs *some* content
                    delsites = "None"
                self.cache_put("sfaccounts_state_v3", delsites if isinstance(delsites, str) else "\n".join(delsites))

            self.distrustedChecked = True

        if eventName == "HUMAN_NAME":
            names = [eventData.lower().replace(
                " ", ""), eventData.lower().replace(" ", ".")]
            for name in names:
                users.append(name)

        if eventName == "DOMAIN_NAME":
            kw = self.sf.domainKeyword(eventData, self.opts['_internettlds'])
            if not kw:
                return

            users.append(kw)

        if eventName == "EMAILADDR" and self.opts['userfromemail']:
            name = eventData.split("@")[0].lower()
            users.append(name)

        if eventName == "USERNAME":
            users.append(eventData)

        for user in set(users):
            if user in self.opts['_genericusers'].split(","):
                self.debug(f"{user} is a generic account name, skipping.")
                continue

            if self.opts['ignorenamedict'] and user in self.commonNames:
                self.debug(
                    f"{user} is found in our name dictionary, skipping.")
                continue

            if self.opts['ignoreworddict'] and user in self.words:
                self.debug(
                    f"{user} is found in our word dictionary, skipping.")
                continue

            if user not in self.reportedUsers and eventData != user:
                if len(user) < self.opts['usernamesize']:
                    self.debug(f"{user} is too short, skipping.")
                    continue

                evt = SpiderFootEvent("USERNAME", user, self.__name__, event)
                self.notifyListeners(evt)
                self.reportedUsers.append(user)

        # Only look up accounts when we've received a USERNAME event (possibly from
        # ourselves), since we want them to have gone through some verification by
        # this module, and we don't want duplicates (one based on EMAILADDR and another
        # based on USERNAME).
        if eventName == "USERNAME":
            self.findAccounts(user, event, "ACCOUNT_EXTERNAL_OWNED")

            if self.opts['permutate']:
                permutations = self.generatePermutations(user)
                for puser in permutations:
                    if self.checkForStop():
                        return
                    self.findAccounts(puser, event, "SIMILAR_ACCOUNT_EXTERNAL")

    def findAccounts(self, username: str, event: SpiderFootEvent, eventType: str) -> None:
        """Report the accounts with this name, and note the sites that must still be asked about it."""
        sites = [site for site in self.sites if self.silent.get(site['name'], 0) < self.SILENT_AFTER]
        for text in self.checkSites(username, sites):
            self.notifyListeners(SpiderFootEvent(eventType, text, self.__name__, event))
        asked = {site['name'] for site in sites}
        for site in self.sites:
            if site['name'] in self.unreachable or site['name'] not in asked:
                self.postponed.setdefault(site['name'], (site, []))[1].append((username, event, eventType))

    def finish(self) -> None:
        """Ask the sites that did not answer again, with more time, about every name they were not checked for."""
        if self.errorState or not self.postponed:
            return
        todo, found, missing = Queue(), Queue(), {}
        for item in self.postponed.values():
            todo.put(item)
        names = {name for _, asked in self.postponed.values() for name, _, _ in asked}
        self.info(f"Asking {len(self.postponed)} account site(s) that did not answer once more, about {len(names)} name(s).")
        self.postponed = {}

        def work() -> None:
            while not self.checkForStop():
                try:
                    site, asked = todo.get_nowait()
                except QueueEmpty:
                    return
                try:
                    left = self.askAgain(site, asked, found)
                except Exception as e:
                    self.debug(f"{site['name']}: {type(e).__name__}: {e}")
                    left = len(asked)
                if left:
                    missing[site['name']] = left

        threads = [threading.Thread(target=work, name=f"sfp_accounts_again_{i}", daemon=True)
                   for i in range(min(todo.qsize(), max(1, int(self.opts['batch_size']))))]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + self.MAX_DURATION
        while True:
            alive = any(t.is_alive() for t in threads) and time.monotonic() < deadline
            try:
                text, event, eventType = found.get(timeout=0.2)
                self.notifyListeners(SpiderFootEvent(eventType, text, self.__name__, event))
            except QueueEmpty:
                if not alive:
                    break
        while not todo.empty():                 # only after the deadline
            site, asked = todo.get_nowait()
            missing[site['name']] = len(asked)

        if missing:
            self.neverAnswered.update(missing)
            missing = self.neverAnswered
            total = sum(missing.values())
            self.not_checked = (f"{len(missing)} of {len(self.sites)} account sites gave no usable answer, also not when they were asked "
                                f"again before the scan ended: {total} name and site pair(s) were not checked.")
            shown = sorted(missing)
            more = f" and {len(shown) - self.LIST_LIMIT} more" if len(shown) > self.LIST_LIMIT else ""
            self.warning(f"{self.not_checked} Sites: {', '.join(shown[:self.LIST_LIMIT])}{more}")

    def askAgain(self, site: dict, asked: list, found: Queue) -> int:
        """Ask one site about the names it did not answer about. Returns how many are still not checked."""
        waited = False
        for done, (username, event, eventType) in enumerate(asked):
            if self.checkForStop():
                return len(asked) - done
            results: dict = {}
            timeout = max(self.LATE_TIMEOUT, int(self.opts['_fetchtimeout']))
            failed = self.checkSite(username, site, timeout, results)
            if failed == "limited" and not waited and self._pause(self.LIMITED_WAIT):
                waited = True
                failed = self.checkSite(username, site, timeout, results)
            if failed:
                return len(asked) - done        # no use in asking it about the other names
            for text, there in results.items():
                if there:
                    found.put((text, event, eventType))
        return 0
# End of sfp_accounts class
