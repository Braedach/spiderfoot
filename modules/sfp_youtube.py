"""SpiderFoot plug-in module: YouTube channel lookup."""

from __future__ import annotations

import json
import re
from urllib.parse import urlencode

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

# What YouTube allows in a handle
_HANDLE = re.compile(r"^[\w.-]{3,30}$")


class sfp_youtube(SpiderFootAsyncPlugin):

    """Find the YouTube channel whose handle is an identified username."""

    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.IDENTIFIER_CHECK,
        service=Service('YouTube Data API', 'https://developers.google.com/youtube/v3', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "YouTube",
        'summary': "Find the YouTube channel with an identified username: its name, description, country and age.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'source',
                'reason': "The channel behind a user name: its name, description, country and age.",
                'plan': "Free: 10,000 lookups a day.",
            },
            'website': "https://developers.google.com/youtube/v3",
            'model': "FREE_AUTH_LIMITED",
            'references': ["https://developers.google.com/youtube/v3/docs/channels/list"],
            'apiKeyInstructions': [
                "Visit https://console.cloud.google.com/ and create or select a project",
                "In the API Library enable 'YouTube Data API v3'",
                "Under APIs & Services, Credentials, create an API key",
                "The free quota is 10,000 units a day; each username looked up uses one",
            ],
            'description': "The YouTube Data API returns public information about YouTube channels.",
        },
    }

    opts = {'api_key': ''}

    optdescs = {'api_key': "Google Cloud API key with the YouTube Data API v3 enabled."}

    results = None
    errorState = False

    CHANNELS = "https://www.googleapis.com/youtube/v3/channels"

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["USERNAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["ACCOUNT_EXTERNAL_OWNED", "RAW_RIR_DATA"]

    def _channel_url(self, handle: str, part: str) -> str:
        return f"{self.CHANNELS}?{urlencode({'part': part, 'forHandle': '@' + handle})}"

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: look up YouTube's own channel."""
        return http_check(self, self._channel_url("YouTube", "id"), headers={"X-Goog-Api-Key": opt(self, "api_key")},
                          service="YouTube", spends_quota=True, refused_codes=("400", "401", "403"))

    def lookup(self, handle: str) -> dict | None:
        """The channel with this handle, or None when there is none or it was not checked."""
        res = self.fetch_url(self._channel_url(handle, "snippet,statistics"),
                             headers={"X-Goog-Api-Key": self.opts["api_key"]},
                             timeout=self.opts.get("_fetchtimeout", 15),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        code = str(res.get("code") or "")

        if code != "200":
            if "quotaExceeded" in str(res.get("content") or ""):
                reason = "says today's quota is used up"
            else:
                reason = {"400": "refused the request (check the API key)", "401": "refused the API key",
                          "403": "refused the API key (is the YouTube Data API v3 enabled for it?)",
                          "429": "says the rate limit is reached"}.get(code, f"answered HTTP {code or 'nothing'}")
            self.error(f"YouTube {reason}; {handle} was not checked.")
            self.errorState = True
            return None

        try:
            items = json.loads(res.get("content") or "{}").get("items") or []
        except (ValueError, AttributeError) as e:
            self.error(f"Error reading the YouTube answer, {handle} was not checked: {e}")
            return None
        return items[0] if items and isinstance(items[0], dict) else None

    @staticmethod
    def describe(handle: str, channel: dict) -> str:
        snippet = channel.get("snippet") or {}
        stats = channel.get("statistics") or {}
        parts = [f"YouTube channel @{handle}"]
        if snippet.get("title"):
            parts.append(f"name: {snippet['title']}")
        if snippet.get("publishedAt"):
            parts.append(f"created: {str(snippet['publishedAt'])[:10]}")
        if snippet.get("country"):
            parts.append(f"country: {snippet['country']}")
        counts = [f"{label}: {stats[key]}" for label, key in
                  (("subscribers", "subscriberCount"), ("videos", "videoCount"), ("views", "viewCount")) if key in stats]
        if counts:
            parts.append(", ".join(counts))
        description = " ".join(str(snippet.get("description") or "").split())
        if description:
            parts.append("description: " + description[:1000])
        return "\n".join(parts)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Look up each username once per scan."""
        if self.errorState:
            return

        if not self.opts["api_key"]:
            self.error("You enabled sfp_youtube but did not set an API key!")
            self.errorState = True
            return

        handle = (event.data or "").strip().lstrip("@")
        if not _HANDLE.match(handle) or handle.lower() in self.results:
            return
        self.results[handle.lower()] = True

        channel = self.lookup(handle)
        if not channel:
            return

        name = getattr(self, '__name__', self.__class__.__name__)
        found = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", f"YouTube\n<SFURL>https://www.youtube.com/@{handle}</SFURL>",
                                name, event)
        self.notifyListeners(found)
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", self.describe(handle, channel), name, found))

# End of sfp_youtube class
