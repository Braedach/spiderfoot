from __future__ import annotations

"""SpiderFoot plug-in module: telegram."""

from spiderfoot import SpiderFootEvent
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
import asyncio
from importlib.util import find_spec
from pathlib import Path
from spiderfoot.key_check import KeyCheck, NO_TEST
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


def _telegram_client(*args):
    # telethon takes about 100 MB: only a scan that watches channels needs it, not every process that lists the modules
    from telethon import TelegramClient
    return TelegramClient(*args)


TelegramClient = _telegram_client if find_spec("telethon") else None


class sfp_telegram(SpiderFootAsyncPlugin):
    """Reads the newest messages of the Telegram channels you list, once in each scan."""

    module_type = ModuleType(
        category=Category.SOCIAL_MEDIA,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_hash', 'api_id',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Telegram Channel Monitor', 'https://telegram.org/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Telegram Channel Monitor",
        'summary': "Reads the newest messages of the Telegram channels you list, once in each scan.",
        "dataSource": {
            "website": "https://telegram.org/",
            "model": "FREE_AUTH_LIMITED",  # needs an API ID and hash from my.telegram.org, and channels to watch
            "references": ["https://core.telegram.org/"],
            "apiKeyInstructions": [
                "Sign in at https://my.telegram.org with the phone number of a Telegram account",
                "Open 'API development tools' and create an application",
                "Copy the App api_id and api_hash into this module's API ID and API hash",
                "List the channels to read (e.g. @channel1,@channel2)",
                "The module also needs the session file of a signed-in Telegram account (sfp_telegram.session, made with the Telethon library) in SpiderFoot's folder. SpiderFoot can not make this file yet",
            ],
            "description": "Telegram user and group discovery.",
        },
    }

    opts = {
        "api_id": "",
        "api_hash": "",
        "channels": "",
        "max_messages": 10,
        "filter_keywords": "",  # Comma-separated keywords
        "message_types": "text",  # Comma-separated types: text,media,link
        "severity_keywords": "phishing:high,malware:high,scam:medium"
    }

    optdescs = {
        "api_id": "Telegram API ID (get from https://my.telegram.org)",
        "api_hash": "Telegram API Hash (get from https://my.telegram.org)",
        "channels": "Comma-separated list of Telegram channel usernames (e.g. @channel1,@channel2)",
        "max_messages": "Maximum number of messages to read from each channel in a scan.",
        "filter_keywords": "Only emit events for messages containing these keywords (comma-separated). Leave blank for all.",
        "message_types": "Comma-separated message types to emit: text,media,link.",
        "severity_keywords": "Comma-separated keyword:severity pairs (e.g. phishing:high,scam:medium) for tagging events."
    }

    # Telethon keeps the signed-in account here. Without it Telegram shows no channel, and a scan can not ask for the login code.
    SESSION = "sfp_telegram"
    CONNECT_LIMIT = 60      # seconds
    CHANNEL_LIMIT = 60

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts)
        self.results = self.tempStorage()       # (channel, message id) already reported: ids are counted for each channel
        if not TelegramClient:
            self.error("telethon library is not installed. Please add it to requirements.txt.")
            self.errorState = True
            return False
        if not self.opts.get("api_id") or not self.opts.get("api_hash") or not self._channels():
            self.error("You enabled sfp_telegram but did not set an API ID, API hash and channels to watch "
                       "(get the ID and hash at https://my.telegram.org).")
            self.errorState = True
            return False
        if not Path(f"{self.SESSION}.session").is_file():
            self.error(f"The session file of a signed-in Telegram account ({self.SESSION}.session) was not found, so no channel was read. "
                       "Telegram shows channels only to a signed-in account, and a scan can not sign in by itself.")
            self.errorState = True
            return False
        return True

    def _channels(self) -> list[str]:
        return list(dict.fromkeys(c.strip() for c in str(self.opts.get("channels") or "").split(",") if c.strip()))

    def _parse_keywords(self, s):
        return [k.strip().lower() for k in s.split(",") if k.strip()]

    def _parse_severity_map(self, s):
        mapping = {}
        for pair in s.split(","):
            if ":" in pair:
                k, v = pair.split(":", 1)
                mapping[k.strip().lower()] = v.strip().lower()
        return mapping

    async def _read_channels(self, event: SpiderFootEvent) -> None:
        """Read the newest messages of every channel once. A channel that fails does not keep the others from being read."""
        client = TelegramClient(self.SESSION, int(self.opts["api_id"]), self.opts["api_hash"])
        try:
            await asyncio.wait_for(client.connect(), self.CONNECT_LIMIT)
            if not await asyncio.wait_for(client.is_user_authorized(), self.CONNECT_LIMIT):
                self.error("The Telegram account is no longer signed in, so no channel was read.")
                self.errorState = True
                return
            for channel in self._channels():
                if self.checkForStop():
                    return
                try:
                    messages = await asyncio.wait_for(
                        client.get_messages(channel, limit=int(self.opts.get("max_messages") or 10)), self.CHANNEL_LIMIT)
                except Exception as e:
                    self.error(f"Error fetching messages from {channel}: {e or type(e).__name__}")
                    continue
                for msg in reversed(list(messages or [])):
                    self._report(channel, msg, event)
        finally:
            await client.disconnect()

    def _report(self, channel: str, msg, event: SpiderFootEvent) -> None:
        if (channel, msg.id) in self.results:
            return
        self.results[(channel, msg.id)] = True
        text = getattr(msg, "text", None) or ""
        if ("text" if text else "media") not in self._parse_keywords(self.opts.get("message_types", "text")):
            return
        wanted = self._parse_keywords(self.opts.get("filter_keywords", ""))
        if wanted and not any(kw in text.lower() for kw in wanted):
            return
        severity = next((sev for kw, sev in self._parse_severity_map(self.opts.get("severity_keywords", "")).items()
                         if kw in text.lower()), "info")
        sender_id = getattr(msg, "sender_id", "?")
        sender = getattr(msg, "sender", None)
        sender_name = getattr(sender, "username", None) or getattr(sender, "first_name", None) or str(sender_id)
        self.notifyListeners(SpiderFootEvent("TELEGRAM_MESSAGE", f"[{channel}] {sender_name} ({sender_id}): {text}\nSeverity: {severity}",
                                             self.__name__, event))

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: nothing to test over the web."""
        return KeyCheck(NO_TEST, "Telegram checks the API ID and hash only when a Telegram account signs in with them, so they "
                                 "cannot be tested here. A scan will show whether they work.")

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["ROOT"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["TELEGRAM_MESSAGE"]

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Read the channels once, at the start of the scan."""
        if self.errorState or event.eventType != "ROOT":
            return
        try:
            asyncio.run(self._read_channels(event))
        except Exception as e:
            self.error(f"Could not reach Telegram: {e or type(e).__name__}")
            self.errorState = True

# End of sfp_telegram class
