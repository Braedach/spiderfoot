from __future__ import annotations

"""SpiderFoot plug-in module: tool_phonsint."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_tool_phonsint
# Purpose:      Check which sites a phone number is registered on, using phonsint.
#               Tool: https://github.com/kaifcodec/phonsint (MIT)
#
# Created:      30/11/2026
# Licence:      MIT
# -------------------------------------------------------------------------------

import json
import os
import re
import subprocess
import tempfile
from shutil import which

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.sflib.proxy import general_proxy_url
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

# International format only: a plus sign, then 6 to 15 digits. Never a leading hyphen: the number is given to the tool as a
# command-line value. A number without a plus sign is not guessed at (no country is assumed).
_E164 = re.compile(r"^\+[1-9][0-9]{5,14}$")

# phonsint's own module names. Facebook is added by the include_facebook option (on by default).
SAFE_SITES = ("microsoft", "zoho", "amazon", "instagram")

# Details a site disclosed about the account's owner. Kept as labelled third-party details, never as the target's own.
# Profile photo links (the tool's "media") are deliberately not read.
_DETAIL_KEYS = ("name", "display_name", "masked_email", "email", "profiles", "matched_accounts", "recovery_method",
                "user_id", "allowed_modes", "datacenter", "status")


class sfp_tool_phonsint(SpiderFootAsyncPlugin):

    """Check which sites a phone number is registered on, with phonsint."""

    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(),
        speed=Speed.SLOW,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.IDENTIFIER_CHECK,
        service=Service('Tool - phonsint (phone number registrations)', 'https://github.com/kaifcodec/phonsint', ReachOut.MANY, Cost.FREE),
        tool='phonsint',
    )

    meta = {
        'name': "Tool - phonsint (phone number registrations)",
        'summary': "Check whether a phone number is registered on Microsoft, Amazon, Instagram, Zoho and Facebook, using "
                   "phonsint. The sites' own account-lookup pages say yes or no; some also say "
                   "who the account belongs to.",
        'useCases': ['Investigate'],
        'toolDetails': {
            'name': "phonsint",
            'description': "Phone number OSINT: asks sites' own sign-in or account-recovery lookup pages whether a number "
            "is registered, using browser-like requests.",
            'website': 'https://github.com/kaifcodec/phonsint',
            'repository': 'https://github.com/kaifcodec/phonsint',
        },
        'dataSource': {
            'website': "https://github.com/kaifcodec/phonsint",
            'model': "FREE_NOAUTH_UNLIMITED",
            'references': ["https://github.com/kaifcodec/phonsint"],
            'description': "phonsint asks each site's own lookup page whether the phone number is known. A site that "
            "could not be asked (a block, a changed page, a timeout) is reported as not checked, never as not registered.",
        },
    }

    # Default options
    opts = {
        'phonsintpath': "",
        'timeout': 15,
        'concurrency': 4,
        'max_numbers': 3,
        'include_facebook': True,
        'run_timeout': 300,
        'use_proxy': True,
        'person_targets_only': True,
    }

    # Option descriptions
    optdescs = {
        'phonsintpath': "Path to the phonsint binary. Blank searches PATH.",
        'timeout': "Seconds to wait for each site.",
        'concurrency': "How many sites to contact at once.",
        'max_numbers': "Most phone numbers to check in one scan.",
        'include_facebook': "Also check Facebook. ON by default (the owner's decision, 1 Dec 2026). After finding an account, "
                            "phonsint's Facebook check walks Facebook's account-recovery flow to read the account's masked "
                            "email address, and it is not known whether that can send the owner a code or a notification. "
                            "Turn it off if you do not want a number's owner to possibly be contacted.",
        'run_timeout': 300,
        'use_proxy': True,
        'person_targets_only': True,
    }

    # Option descriptions
    optdescs = {
        'phonsintpath': "Path to the phonsint binary. Blank searches PATH.",
        'timeout': "Seconds to wait for each site.",
        'concurrency': "How many sites to contact at once.",
        'max_numbers': "Most phone numbers to check in one scan.",
        'include_facebook': "ALSO check Facebook. OFF by default and not tested: after finding an account, phonsint's Facebook "
                            "check walks Facebook's account-recovery flow to read the account's masked email address, and "
                            "it is not known whether that can send the owner a code or a notification. Leave it off until "
                            "you have tested it with a number and an account of your own.",
        'run_timeout': "Seconds to allow one number's check before giving up on it.",
        'person_targets_only': "Only act when the scan is about a person (a name, email address, username or phone number). "
                               "Off = also look up every phone number discovered during other scans, such as numbers found "
                               "on a company's website, which sends those people's numbers to the sites.",
        'use_proxy': "Send the checks through the general outbound proxy (Settings > Network & Proxy) when one is set.",
    }

    # Target types that mean the user asked about a person
    PERSON_TARGETS = ("HUMAN_NAME", "EMAILADDR", "USERNAME", "PHONE_NUMBER")

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.errorState = False
        self._checked = 0
        self.__dataSource__ = "Sites' own account-lookup pages"

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["PHONE_NUMBER"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["ACCOUNT_EXTERNAL_OWNED", "RAW_RIR_DATA"]

    def _person_scan(self) -> bool:
        """True when this module may act: the scan is about a person, or the user turned the restriction off."""
        if not self.opts.get('person_targets_only', True):
            return True
        try:
            return self.getTarget().targetType in self.PERSON_TARGETS
        except Exception:
            return False

    def _find_binary(self) -> str | None:
        custom = str(self.opts.get('phonsintpath') or '').strip()
        if custom and os.path.isfile(custom):
            return custom
        return which('phonsint')

    @staticmethod
    def _normalise(raw: str) -> str | None:
        """The number in strict international form, or None when it is not one."""
        cleaned = re.sub(r"[\s().-]", "", str(raw or ""))
        return cleaned if _E164.match(cleaned) else None

    def _sites(self) -> str:
        """The comma-separated phonsint modules to run."""
        sites = list(SAFE_SITES)
        if self.opts.get('include_facebook', False):
            sites.append("facebook")
        return ",".join(sites)

    def _build_cmd(self, binary: str, number: str, output: str) -> list[str]:
        """The phonsint command line: JSON report, only the chosen sites, never ``--allow-loud``."""
        return [
            binary, '-p', number, '-m', self._sites(), '-f', 'json', '-o', output,
            '-t', str(int(self.opts.get('timeout', 15))),
            '-C', str(int(self.opts.get('concurrency', 4))),
        ]

    def _build_env(self, workdir: str) -> dict:
        """The tool's environment: its own empty home, no colours, and the general proxy when one is set.

        phonsint has no proxy option; its HTTP library reads the standard proxy variables.
        """
        env = {**os.environ, "HOME": workdir, "NO_COLOR": "1"}
        if self.opts.get('use_proxy', True):
            proxy = general_proxy_url(self.opts)
            if proxy:
                for var in ("ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "all_proxy", "https_proxy", "http_proxy"):
                    env[var] = proxy
        return env

    @staticmethod
    def _parse_report(path: str) -> list[dict]:
        """Every row of a phonsint JSON report (a list of results)."""
        with open(path, encoding="utf-8") as fh:
            rows = json.load(fh)
        if isinstance(rows, dict):
            rows = rows.get("results") or rows.get("data") or []
        return [r for r in rows if isinstance(r, dict) and r.get("site_name")]

    @staticmethod
    def _status(row: dict) -> str:
        return str(row.get("status", "")).strip().lower()

    @classmethod
    def _split(cls, rows: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
        """(registered, not checked, not registered). Anything that is not a clear yes or no counts as not checked."""
        registered = [r for r in rows if cls._status(r) == "registered"]
        absent = [r for r in rows if cls._status(r) == "not registered"]
        unchecked = [r for r in rows if cls._status(r) not in ("registered", "not registered")]
        return registered, unchecked, absent

    @staticmethod
    def _reason(row: dict) -> str:
        reason = " ".join(str(row.get("reason") or row.get("status") or "no reason given").split())
        return reason[:120]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Check the number and report the sites it is registered on."""
        if self.errorState:
            return

        if not self._person_scan():
            self.debug("Not acting: this scan is not about a person (option person_targets_only).")
            return

        number = self._normalise(event.data)
        key = str(number or event.data).strip()
        if key in self.results:
            return
        self.results[key] = True

        if number is None:
            self.debug(f"Not checking '{event.data}': not a number in international form (+ and 6 to 15 digits).")
            return
        if self._checked >= int(self.opts.get('max_numbers', 3)):
            self.debug(f"Not checking '{number}': the limit of {self.opts.get('max_numbers')} numbers is reached.")
            return
        if self.checkForStop():
            return

        binary = self._find_binary()
        if not binary:
            self.error("You enabled sfp_tool_phonsint but the phonsint binary was not found "
                       "(it is installed in the SpiderFoot active-scanner image).")
            self.errorState = True
            return

        self._checked += 1
        self.info(f"Checking which sites {number} is registered on with phonsint...")
        with tempfile.TemporaryDirectory(prefix="sf_phonsint_") as workdir:
            output = os.path.join(workdir, "report.json")
            cmd = self._build_cmd(binary, number, output)
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, cwd=workdir, env=self._build_env(workdir),
                                      stdin=subprocess.DEVNULL, timeout=int(self.opts.get('run_timeout', 300)))
            except subprocess.TimeoutExpired:
                self.error(f"phonsint timed out after {self.opts.get('run_timeout')}s checking {number}.")
                return
            except Exception as e:
                self.error(f"phonsint could not be run: {e}")
                return

            if not os.path.isfile(output):
                tail = " ".join((proc.stderr or proc.stdout or "").split())[-200:]
                self.error(f"phonsint produced no report for {number} (exit {proc.returncode}): {tail}")
                return
            try:
                rows = self._parse_report(output)
            except Exception as e:
                self.error(f"Could not read phonsint's report for {number}: {type(e).__name__}: {e}")
                return

        registered, unchecked, absent = self._split(rows)
        self.info(f"{number} is registered on {len(registered)} of {len(rows)} site(s); "
                  f"{len(absent)} not registered; {len(unchecked)} could not be checked.")
        if unchecked:
            # Said plainly in the scan log: a site that could not be asked is not evidence of anything
            names = "; ".join(f"{r['site_name']} ({self._reason(r)})" for r in unchecked)
            self.info(f"Not checked, so no conclusion for these sites: {names}")

        for row in registered:
            if self.checkForStop():
                return
            category = str(row.get("category") or "unknown").replace("_", " ").lower()
            url = str(row.get("url") or "")
            text = f"{row['site_name']} (Category: {category})" + (f"\n<SFURL>{url}</SFURL>" if url else "")
            self.notifyListeners(SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", text, self.__name__, event))

            extra = row.get("extra") if isinstance(row.get("extra"), dict) else {}
            # A site that has no name for the account may echo the number back as its "display name" (Microsoft does):
            # that says nothing about the owner, so it is not kept as a detail
            digits = re.sub(r"\D", "", number)
            details = {k: v for k, v in extra.items() if k in _DETAIL_KEYS and v not in (None, "", [], {})
                       and re.sub(r"\D", "", str(v)) != digits}
            if details:
                raw = json.dumps({"tool": "phonsint", "site": row["site_name"], "url": url,
                                  "note": "Details the site disclosed about the account's owner: third-party personal "
                                          "information, not proof of who the target is.",
                                  "details": details}, indent=2, default=str)
                self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", raw, self.__name__, event))

# End of sfp_tool_phonsint class
