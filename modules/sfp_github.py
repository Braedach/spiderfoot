from __future__ import annotations

"""SpiderFoot plug-in module: github."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_github
# Purpose:      Identifies public code repositories in Github associated with
#               your target.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     21/07/2015
# Copyright:   (c) Steve Micallef 2015
# Licence:     MIT
# -------------------------------------------------------------------------------

import json
import zlib
from collections import Counter

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.plugins.json_reply import json_object
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)


class sfp_github(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to identify public code repositories in Github associated with your target."""
    __name__ = "sfp_github"
    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.OPTIONAL, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.PERSON_RECORD,
        service=Service('Github', 'https://github.com/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Github",
        'summary': "Identify associated public code repositories on Github.",
        'dataSource': {
            'website': "https://github.com/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': [
                "https://developer.github.com/"
            ],
            'apiKeyInstructions': [
                "Sign in to https://github.com/",
                "Open Settings > Developer settings > Personal access tokens > Fine-grained tokens",
                "Generate a token with public repositories (read-only) access and no other permission",
                "Paste it into this module's API key setting (optional: the module also works without one)",
            ],
            'favIcon': "https://github.githubassets.com/favicons/favicon.png",
            'logo': "https://github.githubassets.com/favicons/favicon.png",
            'description': "GitHub brings together the world's largest community of "
            "developers to discover, share, and build better software.",
        }
    }

    # Default options
    opts = {
        'api_key': '',
        'namesonly': True
    }

    # Option descriptions
    optdescs = {
        'api_key': "GitHub personal access token (optional). Without one GitHub allows 60 requests an hour.",
        'namesonly': "Match repositories by name only, not by their descriptions. Helps reduce false positives."
    }

    API = "https://api.github.com/"

    # A token is optional here, so its rate limit is treated like the one without a token: waited out when short, asked
    # again later when long. It does not switch the module off.
    quota_guard = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self._answers = {}              # url -> what GitHub answered, so that it is never asked twice
        self._unanswered = {}           # url -> why there is no answer (yet)
        self._key_refused = False

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the rate limit address, which costs no requests."""
        return http_check(self, self.API + "rate_limit", headers={"Accept": "application/vnd.github+json",
                          "Authorization": f"Bearer {opt(self, 'api_key')}"}, service="GitHub")

    # What events is this module interested in for input
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "USERNAME", "SOCIAL_MEDIA"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["RAW_RIR_DATA", "GEOINFO", "PUBLIC_CODE_REPO"]

    # Build up repo info for use as an event
    def buildRepoInfo(self, item: dict) -> str | None:
        # Get repos matching the name
        """Build RepoInfo."""
        name = item.get('name')
        if name is None:
            self.debug("Incomplete Github information found (name).")
            return None

        html_url = item.get('html_url')
        if html_url is None:
            self.debug("Incomplete Github information found (url).")
            return None

        description = item.get('description')
        if description is None:
            self.debug("Incomplete Github information found (description).")
            return None

        return "\n".join([f"Name: {name}", f"URL: {html_url}", f"Description: {description}"])

    def _fetch(self, url: str) -> dict:
        """One request, with the token when there is one. The token only ever goes to GitHub's API."""
        key = str(self.opts.get('api_key') or "").strip()
        extra = {}
        if key and not self._key_refused and url.startswith(self.API):
            extra["headers"] = {"Authorization": f"Bearer {key}"}
        res = self.fetch_url(url, timeout=self.opts['_fetchtimeout'], useragent=self.opts['_useragent'], **extra) or {}
        if extra and str(res.get('code')) == "401":
            self._key_refused = True
            self.error("GitHub refused the API key (HTTP 401). The rest of this scan asks without it. Check the key "
                       "in this module's settings.")
            return self._fetch(url)
        return res

    def _ask(self, url: str, missing: tuple = ()) -> dict | None:
        """GitHub's answer, or None when it gave none. A refused request is not "no such account".

        What was answered is kept and not asked again. What was not is noted, for one line at the end of the scan.
        """
        if url in self._answers:
            kept = self._answers[url]
            return None if kept is None else {"code": "200", "content": zlib.decompress(kept).decode("utf-8")}
        res = self._fetch(url)
        code = str(res.get('code') or "")
        content = res.get('content')
        if code in missing:
            self._answers[url] = None
        elif code == "200" and content is not None:
            text = content.decode("utf-8", "replace") if isinstance(content, bytes) else content
            if self._refusal_in(res) is None:           # a refusal sent as HTTP 200 is asked again
                self._answers[url] = zlib.compress(text.encode("utf-8"))
        else:
            if res.get('status') != "scan-stopped":
                why = "rate limited" if code == "429" else f"HTTP {code}" if code else "no answer"
                if res.get('status') == "service-down":         # not sent: keep the reason of the last real try
                    why = self._unanswered.get(url, "not sent while GitHub was refusing requests")
                self._unanswered[url] = why
                self.debug(f"No answer from GitHub ({why}): {url}")
            return None
        self._unanswered.pop(url, None)
        return res

    def sayUnchecked(self) -> None:  # noqa: N802
        """Said once, by finish()."""

    def finish(self) -> None:
        """Say in one line what GitHub never answered."""
        if not self._unanswered:
            return
        reasons = ", ".join(f"{n} {why}" for why, n in Counter(self._unanswered.values()).most_common())
        first = next(iter(self._unanswered))
        hint = ""
        if not str(self.opts.get('api_key') or "").strip() and "rate limited" in self._unanswered.values():
            hint = " Without an API key GitHub allows 60 requests an hour; a key in this module's settings raises that."
        self.error(f"GitHub did not answer {len(self._unanswered)} request(s), so they were not checked ({reasons}), "
                   f"for example {first}.{hint}")
        self._unanswered = {}

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        eventData = event.data
        srcModuleName = event.module

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            self.debug(f"Already did a search for {eventData}, skipping.")
            return

        self.results[eventData] = True

        # Extract name and location from profile
        if eventName == "SOCIAL_MEDIA":
            try:
                network = eventData.split(": ")[0]
                url = eventData.split(": ")[1].replace(
                    "<SFURL>", "").replace("</SFURL>", "")
            except Exception as e:
                self.debug(f"Unable to parse SOCIAL_MEDIA: {eventData} ({e})")
                return

            if network != "Github":
                self.debug(
                    f"Skipping social network profile, {url}, as not a GitHub profile")
                return

            try:
                urlParts = url.split("/")
                username = urlParts[len(urlParts) - 1]
            except Exception as e:
                self.debug(f"Couldn't get a username out of {url}")
                return

            res = self._ask(f"https://api.github.com/users/{username}", missing=("404",))
            if res is None:
                return

            try:
                json_data = json.loads(res['content'])
            except Exception as e:
                self.debug(f"Error processing JSON response: {e}")
                return

            if not json_data.get('login'):
                self.debug(f"{username} is not a valid GitHub profile")
                return

            full_name = json_data.get('name')

            if not full_name:
                self.debug(f"{username} is not a valid GitHub profile")
                return

            e = SpiderFootEvent(
                "RAW_RIR_DATA", f"Possible full name: {full_name}", self.__name__, event)
            self.notifyListeners(e)

            location = json_data.get('location')

            if location is None:
                return

            if len(location) < 3 or len(location) > 100:
                self.debug(f"Skipping likely invalid location: {location}")
                return

            e = SpiderFootEvent("GEOINFO", location, self.__name__, event)
            self.notifyListeners(e)

            return

        if eventName == "DOMAIN_NAME":
            username = self.sf.domainKeyword(
                eventData, self.opts['_internettlds'])
            if not username:
                return

        if eventName == "USERNAME":
            username = eventData

        self.debug(f"Looking at {username}")
        failed = False

        # Get all the repositories based on direct matches with the
        # name identified
        url = f"https://api.github.com/search/repositories?q={username}"
        res = self._ask(url)
        failed = res is None

        if not failed:
            try:
                ret = json_object(res['content'])
            except Exception as e:
                self.debug(f"Error processing JSON response from GitHub: {e}")
                ret = None

            if ret is None:
                self.error(
                    f"Unable to process empty response from Github for: {username}")
                failed = True

        if not failed:
            if ret.get('total_count', "0") == "0" or len(ret['items']) == 0:
                self.debug(f"No Github information for {username}")
                failed = True

        if not failed:
            for item in ret['items']:
                if self.checkForStop():
                    break
                repo_info = self.buildRepoInfo(item)
                if repo_info is not None:
                    if self.opts['namesonly'] and username != item['name']:
                        continue

                    evt = SpiderFootEvent(
                        "PUBLIC_CODE_REPO", repo_info, self.__name__, event)
                    self.notifyListeners(evt)

        # Now look for users matching the name found
        failed = False
        url = f"https://api.github.com/search/users?q={username}"
        res = self._ask(url)
        failed = res is None

        if not failed:
            try:
                ret = json_object(res['content'])
                if ret is None:
                    self.error(
                        f"Unable to process empty response from Github for: {username}")
                    failed = True
            except Exception as e:
                self.error(
                    f"Unable to process invalid response from Github for: {username}")
                failed = True

        if not failed:
            if ret.get('total_count', "0") == "0" or len(ret['items']) == 0:
                self.debug("No Github information for " + username)
                failed = True

        if not failed:
            # For each user matching the username, get their repos
            for item in ret['items']:
                if self.checkForStop():
                    return
                if item.get('repos_url') is None:
                    self.debug(
                        "Incomplete Github information found (repos_url).")
                    continue

                # For a user name only that account's own repositories are reported (below), so the lists of the other
                # accounts the search found cannot give a result and are not asked for.
                if eventName == "USERNAME" and item.get('login') not in (None, username):
                    continue

                url = item['repos_url']
                res = self._ask(url, missing=("404",))
                if res is None:
                    continue

                try:
                    repret = json.loads(res['content'])
                except Exception as e:
                    self.error(f"Invalid JSON returned from Github: {e}")
                    continue

                if repret is None:
                    self.error(
                        f"Unable to process empty response from Github for: {username}")
                    continue

                for item in repret:
                    if not isinstance(item, dict):
                        self.debug(
                            "Encountered an unexpected or empty response from Github.")
                        continue

                    repo_info = self.buildRepoInfo(item)
                    if repo_info is not None:
                        if self.opts['namesonly'] and item['name'] != username:
                            continue
                        if eventName == "USERNAME" and "/" + username + "/" not in item.get('html_url', ''):
                            continue

                        evt = SpiderFootEvent("PUBLIC_CODE_REPO", repo_info,
                                              self.__name__, event)
                        self.notifyListeners(evt)


# End of sfp_github class
