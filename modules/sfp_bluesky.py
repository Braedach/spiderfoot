from __future__ import annotations

"""SpiderFoot plug-in module: bluesky."""

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
import json
import requests
from spiderfoot.key_check import KeyCheck, http_check, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)

class sfp_bluesky(SpiderFootAsyncPlugin):
    """SpiderFoot plugin to monitor Bluesky for posts and emit events."""
    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('access_token', 'username',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Bluesky Monitor', 'https://bsky.app/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Bluesky Monitor",
        'summary': "Monitors Bluesky for posts and emits events.",
        'dataSource': {
            'name': 'Bluesky',
            'summary': 'Bluesky decentralized social network',
            'model': 'FREE_AUTH_LIMITED',
            'apiKeyInstructions': [
                'Register at https://bsky.app/',
                'Get your access token and paste it into the module configuration.'
            ]
        }
    }

    opts = {
        "access_token": "",
        "username": "",
        "event_types": "post,reply,like",  # Comma-separated event types
        "since": "",  # Timestamp or token for incremental sync
        "max_posts": 50,
        "output_format": "summary"  # summary, full
    }

    optdescs = {
        "access_token": "Bluesky access token.",
        "username": "Bluesky username to monitor.",
        "event_types": "Comma-separated list of event types to include (e.g., post,reply,like).",
        "since": "Timestamp or token for incremental sync (empty for full history).",
        "max_posts": "Maximum number of posts to fetch per user.",
        "output_format": "Output format: summary (default) or full."
    }

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.debug(f"[setup] Options: {self.opts}")
        # Option validation
        if not self.opts.get("access_token"):
            self.error("[setup] Bluesky access token is required.")
            self.errorState = True

            return
        if not self.opts.get("username"):
            self.error("[setup] Bluesky username is required.")
            self.errorState = True

            return
        if not isinstance(self.opts.get("max_posts"), int) or self.opts["max_posts"] <= 0:
            self.error("[setup] max_posts must be a positive integer.")
            self.errorState = True

            return
        if self.opts.get("output_format") not in ["summary", "full"]:
            self.error("[setup] output_format must be 'summary' or 'full'.")
            self.errorState = True

            return

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: the session endpoint (shows whether the access token is still valid)."""
        return http_check(self, "https://bsky.social/xrpc/com.atproto.server.getSession",
                          headers={"Authorization": f"Bearer {opt(self, 'access_token')}"}, service="Bluesky",
                          refused_codes=("400", "401", "403"))

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["INTERNET_NAME", "ROOT"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["BLUESKY_POST"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """
        Handle event: fetch Bluesky posts for the configured username and emit BLUESKY_POST events.
        """
        if self.errorState:
            return

        self.debug(f"[handleEvent] Received event: {event.eventType}")
        allowed_types = [t.strip() for t in self.opts.get("event_types", "").split(",") if t.strip()]
        if event.eventType.lower() not in [t.lower() for t in allowed_types]:
            self.debug(f"[handleEvent] Event type {event.eventType} not in allowed types {allowed_types}, skipping.")
            return None
        username = self.opts.get("username")
        access_token = self.opts.get("access_token")
        max_posts = self.opts.get("max_posts", 50)
        since = self.opts.get("since", "")
        output_format = self.opts.get("output_format", "summary")
        # Bluesky API: GET https://bsky.social/xrpc/app.bsky.feed.getAuthorFeed?actor={username}&limit={max_posts}
        url = f"https://bsky.social/xrpc/app.bsky.feed.getAuthorFeed?actor={username}&limit={max_posts}"
        if since:
            url += f"&since={since}"
        headers = {"Authorization": f"Bearer {access_token}"}
        try:
            resp = requests.get(url, headers=headers, timeout=30)
            self.noteReply("bsky.social", resp.status_code)
            if resp.status_code == 401:
                self.error("[handleEvent] Unauthorized: Invalid Bluesky access token.")
                return None
            if resp.status_code != 200:
                self.error(f"[handleEvent] Bluesky API error: {resp.status_code} {resp.text}")
                return None
            data = resp.json()
        except requests.RequestException as e:
            self.noteReply("bsky.social")
            self.error(f"Bluesky did not answer: {type(e).__name__}")
            return None
        except Exception as e:
            self.error(f"[handleEvent] Exception fetching Bluesky posts: {e}")
            return None
        posts = data.get("feed", [])
        if not posts:
            self.debug(f"[handleEvent] No posts found for user {username}.")
            return None
        for post in posts:
            if output_format == "summary":
                summary = {
                    "uri": post.get("post", {}).get("uri"),
                    "text": post.get("post", {}).get("text"),
                    "createdAt": post.get("post", {}).get("createdAt"),
                    "author": post.get("post", {}).get("author", {}).get("handle"),
                }
                event_data = json.dumps(summary)
            else:
                event_data = json.dumps(post)
            evt = SpiderFootEvent(
                "BLUESKY_POST",
                event_data,
                self.__class__.__name__,
                event
            )
            self.notifyListeners(evt)
        return None

    def shutdown(self) -> None:
        """Shutdown."""
        self.debug("[shutdown] Shutting down Bluesky module.")
