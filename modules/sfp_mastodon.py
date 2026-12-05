from __future__ import annotations

"""SpiderFoot plug-in module: mastodon."""

# -------------------------------------------------------------------------------
# Name:         sfp_mastodon
# Purpose:      Look for each username found in the scan on a list of Mastodon servers.
#
# Licence:      MIT
# -------------------------------------------------------------------------------
#
# Mastodon has no search across servers, so the module asks each server in its list (the public account lookup, no
# key). A match means an account with that name exists on that server; as with any username check, it may belong to
# someone else with the same name.

import html
import json
import re
import urllib.parse

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service, Speed,
)

_USERNAME = re.compile(r"^[A-Za-z0-9_]{1,30}$")  # Mastodon's own rule for local account names
_TAGS = re.compile(r"<[^>]+>")


class sfp_mastodon(SpiderFootAsyncPlugin):
    """Look up usernames on Mastodon servers."""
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
        service=Service('Mastodon', 'https://joinmastodon.org/', ReachOut.ONE, Cost.FREE),
    )

    meta = {
        'name': "Mastodon",
        'summary': "Look for each username found in the scan on a list of Mastodon servers, and report the "
                   "profile (display name, when it was created, followers, bio).",
        'useCases': ['Footprint', 'Investigate'],
        'dataSource': {
            'website': "https://joinmastodon.org/",
            'model': "FREE_NOAUTH_LIMITED",
            'references': ["https://docs.joinmastodon.org/methods/accounts/#lookup"],
            'description': "Each Mastodon server's public account lookup. No key; each server sets its own rate limit.",
        },
    }

    opts = {
        'servers': "mastodon.social,mastodon.online,mstdn.social,mas.to,infosec.exchange,hachyderm.io,fosstodon.org",
    }
    optdescs = {
        'servers': "Comma-separated Mastodon servers to check each username on.",
    }

    results = None

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["USERNAME"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["ACCOUNT_EXTERNAL_OWNED", "RAW_RIR_DATA"]

    def servers(self) -> list[str]:
        out = []
        for s in str(self.opts.get('servers') or "").split(","):
            host = s.strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
            if host and host not in out:
                out.append(host)
        return out

    def lookup(self, server: str, username: str) -> dict | None:
        """The account on ``server``, or None when there is none (or no usable answer)."""
        res = self.fetch_url(f"https://{server}/api/v1/accounts/lookup?acct={urllib.parse.quote(username)}",
                             headers={"Accept": "application/json"},
                             timeout=self.opts.get('_fetchtimeout', 15),
                             useragent=self.opts.get('_useragent', "SpiderFoot"))
        code = str((res or {}).get('code') or "")
        if code == "404":
            return None
        if code != "200" or not res.get('content'):
            self.info(f"Mastodon server {server} gave no usable answer for {username} (HTTP {code or 'none'}).")
            return None
        try:
            account = json.loads(res['content'])
        except ValueError:
            return None
        if not isinstance(account, dict) or str(account.get("username", "")).lower() != username.lower():
            return None
        if "@" in str(account.get("acct") or ""):
            # a server also answers with its cached copy of an account on another server (acct "name@other"): that
            # account is reported by its own server, if that server is in the list
            return None
        return account

    @staticmethod
    def describe(server: str, account: dict) -> str:
        parts = [f"Mastodon account {account.get('acct')}@{server}"]
        if account.get("display_name"):
            parts.append(f"display name: {account['display_name']}")
        if account.get("created_at"):
            parts.append(f"created: {str(account['created_at'])[:10]}")
        parts.append(f"followers: {account.get('followers_count', 0)}, following: {account.get('following_count', 0)}, "
                     f"posts: {account.get('statuses_count', 0)}")
        note = html.unescape(_TAGS.sub(" ", str(account.get("note") or ""))).strip()
        if note:
            parts.append("bio: " + " ".join(note.split())[:300])
        return "\n".join(parts)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Check each username once per scan on every server in the list."""
        if self.errorState:
            return
        username = (event.data or "").strip().lstrip("@")
        if not _USERNAME.match(username) or username.lower() in self.results:
            return
        self.results[username.lower()] = True
        name = getattr(self, '__name__', self.__class__.__name__)
        for server in self.servers():
            if self.checkForStop():
                return
            account = self.lookup(server, username)
            if not account:
                continue
            url = account.get("url") or f"https://{server}/@{username}"
            found = SpiderFootEvent("ACCOUNT_EXTERNAL_OWNED", f"Mastodon ({server})\n<SFURL>{url}</SFURL>", name, event)
            self.notifyListeners(found)
            self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", self.describe(server, account), name, found))

# End of sfp_mastodon class
