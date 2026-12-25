from __future__ import annotations

"""SpiderFoot plug-in module: social."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_social`
# Purpose:      Identify the usage of popular social networks
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     26/05/2013
# Copyright:   (c) Steve Micallef 2013
# Licence:     MIT
# -------------------------------------------------------------------------------

import re
from urllib.parse import unquote, urlsplit

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import Category, Contact, Key, ModuleType, Network, Reach, Reliability, Results, Speed

# (label, sites, pattern for the path and query, whether the match is a user name). The first match of a site counts.
# Paths that belong to the network itself (share buttons, help pages, single posts) are in NOT_PROFILES.
NAME = r"([A-Za-z0-9_.%-]+)"
NETWORKS = (
    ("LinkedIn (Individual)", ("linkedin.com",), rf"/in/{NAME}(?:/.*)?", True),
    ("LinkedIn (Company)", ("linkedin.com",), rf"/(?:company|school|showcase)/{NAME}(?:/.*)?", True),
    ("Github", ("github.com",), rf"/(?:orgs/)?{NAME}(?:/.*)?", True),
    ("Google+", ("plus.google.com",), r"/([0-9]+)/?", False),
    ("Bitbucket", ("bitbucket.org",), rf"/{NAME}(?:/.*)?", True),
    ("Gitlab", ("gitlab.com",), rf"/{NAME}(?:/.*)?", True),
    ("Facebook", ("facebook.com", "fb.com"), r"/profile\.php\?(?:.*&)?id=([0-9]+).*", False),
    ("Facebook", ("facebook.com", "fb.com"), r"/(?:pages|groups|people|p)/([^/?]+).*", False),
    ("Facebook", ("facebook.com", "fb.com"), rf"/{NAME}/?", True),
    ("MySpace", ("myspace.com",), rf"/{NAME}/?", True),
    ("YouTube", ("youtube.com",), r"/channel/([A-Za-z0-9_-]+)(?:/.*)?", False),
    ("YouTube", ("youtube.com",), rf"/(?:@|c/|user/){NAME}(?:/.*)?", True),
    ("YouTube", ("youtube.com",), rf"/{NAME}/?", True),
    ("Twitter", ("twitter.com", "x.com"), r"/(?:#!/)?@?([A-Za-z0-9_]{1,15})/?", True),
    ("SlideShare", ("slideshare.net",), rf"/{NAME}/?", True),
    ("Instagram", ("instagram.com",), rf"/{NAME}/?", True),
    ("Threads", ("threads.net", "threads.com"), rf"/@{NAME}/?", True),
    ("TikTok", ("tiktok.com",), rf"/@{NAME}(?:/.*)?", True),
    ("Bluesky", ("bsky.app",), rf"/profile/{NAME}/?", True),
    ("Pinterest", ("pinterest.com", "pinterest.com.au", "pinterest.co.uk", "pinterest.ca"), rf"/{NAME}/?", True),
    ("Reddit", ("reddit.com",), rf"/(?:u|user)/{NAME}(?:/.*)?", True),
    ("Reddit", ("reddit.com",), rf"/r/{NAME}(?:/.*)?", False),
    ("Vimeo", ("vimeo.com",), r"/([A-Za-z][A-Za-z0-9_]*)/?", True),
    ("Medium", ("medium.com",), rf"/@{NAME}(?:/.*)?", True),
    ("Telegram", ("t.me", "telegram.me"), r"/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})/?", True),
    ("Discord", ("discord.gg",), rf"/{NAME}/?", False),
    ("Discord", ("discord.com",), rf"/invite/{NAME}/?", False),
    ("WhatsApp", ("wa.me",), r"/([0-9]+)/?", False),
)
NOT_PROFILES = frozenset({
    "about", "ads", "accounts", "business", "contact", "dialog", "directory", "embed", "events", "explore", "features",
    "feed", "hashtag", "help", "home", "i", "intent", "joinchat", "legal", "login", "marketplace", "p", "pin", "pages",
    "groups", "people", "playlist", "plugins", "policies", "pricing", "privacy", "profile.php", "reel", "reels",
    "results", "search", "security", "settings", "share", "share.php", "sharer", "sharer.php", "shorts", "signup", "status",
    "stories", "terms", "topics", "tr", "tv", "user", "watch", "widgets", "wp-content", "c", "channel", "upload", "orgs",
})


def profile_of(url: str) -> tuple[str, str, bool] | None:
    """(network, handle, whether the handle is a user name) for a link to a social media profile, or None.

    An address inside another one counts too (a redirect, a copy in the Wayback Machine).
    """
    inside = [unquote(url)[m.start():] for m in re.finditer(r"https?://", unquote(url), re.IGNORECASE) if m.start()]
    for address in [url, *inside]:
        found = _profile_at(address)
        if found:
            return found
    return None


def _profile_at(url: str) -> tuple[str, str, bool] | None:
    try:
        parts = urlsplit(url if "//" in url else f"https://{url}")
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    path = (parts.path or "/") + (f"#{parts.fragment}" if parts.fragment.startswith("!") else "")
    for label, sites, pattern, is_name in NETWORKS:
        if not any(host == site or host.endswith("." + site) for site in sites):
            continue
        found = re.fullmatch(pattern, path + (f"?{parts.query}" if "\\?" in pattern and parts.query else ""), re.IGNORECASE)
        if found and found.group(1).lower() not in NOT_PROFILES:
            return label, unquote(found.group(1)), is_name
    return None


class sfp_social(SpiderFootAsyncPlugin):
    """Identify presence on social media networks such as LinkedIn, Twitter and others."""

    __name__ = "sfp_social"

    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.NONE},
        reach=Reach.ANY,
        invasive=False,
        key=Key(),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
    )

    meta = {
        'name': "Social Network Identifier",
        'summary': "Identify presence on social media networks such as LinkedIn, X (Twitter), Facebook and others, from links found.",
    }

    opts = {}

    optdescs = {
    }

    results = None

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()
        self.reported: set[tuple[str, str]] = set()     # one page links the same profile in several spellings
        self.__dataSource__ = "Target Website"
    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["LINKED_URL_EXTERNAL"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["SOCIAL_MEDIA", "USERNAME"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        if self.errorState:
            return
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in list(self.results.keys()):
            return

        self.results[eventData] = True

        profile = profile_of(eventData)
        if not profile or profile[:2] in self.reported:
            return
        network, handle, is_name = profile
        self.reported.add(profile[:2])
        self.info(f"Matched {network} in {eventData}")
        evt = SpiderFootEvent("SOCIAL_MEDIA", f"{network}: <SFURL>{eventData}</SFURL>", self.__name__, event)
        self.notifyListeners(evt)
        if is_name:                     # a channel, group or invitation has an id, not a user name
            self.notifyListeners(SpiderFootEvent("USERNAME", handle, self.__name__, event))

# End of sfp_social class
