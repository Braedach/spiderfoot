from __future__ import annotations

"""SpiderFoot plug-in module: ipqualityscore."""

# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_ipqualityscore
# Purpose:      Spiderfoot module to check whether a target is malicious
#               using IPQualityScore API
#
# Author:      Krishnasis Mandal <krishnasis@hotmail.com>
#
# Created:     2020-10-07
# Copyright:   (c) Steve Micallef
# Licence:     MIT
# -------------------------------------------------------------------------------
import json
from urllib.parse import quote

from spiderfoot import SpiderFootEvent, SpiderFootHelpers, phone_facts
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin
from spiderfoot.key_check import KeyCheck, http_check, opt, classify
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)


class sfp_ipqualityscore(SpiderFootAsyncPlugin):

    """Determine if target is malicious using IPQualityScore API"""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('IPQualityScore', 'https://www.ipqualityscore.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        "name": "IPQualityScore",
        "summary": "Determine if target is malicious using IPQualityScore API. For phone numbers it also reports the carrier, line type, owner name and linked email addresses where IPQualityScore has them, whether the number is in leaked data, and its prepaid, VoIP and activity flags.",
        "dataSource": {
            "keyRecommendation": {
                "basis": "source",
                "reason": "Fraud and leak flags for phone numbers, e-mail addresses and IP addresses; for phones "
                          "sometimes the owner's name.",
                "plan": "Free plan with a small allowance.",
            },
            "website": "https://www.ipqualityscore.com/",
            "model": "FREE_AUTH_LIMITED",
            "references": [
                "https://www.ipqualityscore.com/documentation/overview"
            ],
            "apiKeyInstructions": [
                "Visit https://www.ipqualityscore.com/",
                "Click on 'Plans'",
                "Register a free account",
                "Visit https://www.ipqualityscore.com/user/settings",
                "Your API key will be listed under 'API Key'"
            ],
            "favIcon": "https://www.ipqualityscore.com/templates/img/icons/fav/favicon-32x32.png",
            "logo": "https://www.ipqualityscore.com/templates/img/logo.png",
            "description": "IPQualityScore's suite of fraud prevention tools automate quality control "
            "to prevent bots, fake accounts, fraudsters, suspicious transactions, "
            "& malicious users without interrupting the user experience.",
        },
    }

    opts = {
        "api_key": "",
        "abuse_score_threshold": 85,
        "strictness": 0,
        "associated_emails": True,
    }

    optdescs = {
        "api_key": "IPQualityScore API Key",
        "abuse_score_threshold": "Minimum abuse score for target to be considered malicious (0 - 100)",
        "strictness": "Depth of the reputation checks to be performed on the target (0 - 2)",
        "associated_emails": "Report the email addresses IPQualityScore links to a phone number, so other modules look "
                             "them up too. They come from IPQualityScore's own records (plans that include them), not "
                             "proof that the number's owner uses them.",
    }

    errorState = False

    def setup(self, sfc: SpiderFoot, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup of a fixed address (uses one lookup of the quota)."""
        from urllib.parse import quote, urlencode

        def judge(body):
            if isinstance(body, dict) and body.get("success") is False:
                return classify("IPQualityScore", str(body.get("message") or "request failed"))
            return None
        return http_check(self, f"https://ipqualityscore.com/api/json/ip/{quote(opt(self, 'api_key'), safe='')}/8.8.8.8",
                          service="IPQualityScore", spends_quota=True, judge=judge)

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return [
            "DOMAIN_NAME",
            "EMAILADDR",
            "IP_ADDRESS",
            "PHONE_NUMBER",
        ]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return [
            "EMAILADDR_DISPOSABLE",
            "EMAILADDR_COMPROMISED",
            "GEOINFO",
            "MALICIOUS_PHONE_NUMBER",
            "MALICIOUS_EMAILADDR",
            "MALICIOUS_IPADDR",
            "MALICIOUS_INTERNET_NAME",
            "PHONE_NUMBER_TYPE",
            "PHONE_NUMBER_COMPROMISED",
            "PROVIDER_TELCO",
            "HUMAN_NAME",
            "EMAILADDR",
            "DESCRIPTION_ABSTRACT",
            "RAW_RIR_DATA"
        ]

    def handle_error_response(self, qry: str, res: dict) -> None:
        """Handle error response."""
        try:
            error_info = json.loads(res["content"])
        except Exception as e:
            error_info = None
        if error_info:
            error_message = error_info.get("message")
        else:
            error_message = None
        if error_message:
            error_str = f", message {error_message}"
        else:
            error_str = ""
        self.error(
            f"Failed to get results for {qry}, code {res['code']}{error_str}")

    def query(self, qry: str, eventName: str) -> dict | None:
        """Query the data source."""
        queryString = ""
        if eventName == "PHONE_NUMBER":
            number = quote(phone_facts.e164(qry), safe="+")
            queryString = f"https://ipqualityscore.com/api/json/phone/{self.opts['api_key']}/{number}?strictness={self.opts['strictness']}"
        elif eventName == "EMAILADDR":
            queryString = f"https://ipqualityscore.com/api/json/email/{self.opts['api_key']}/{qry}?strictness={self.opts['strictness']}"
        elif eventName in ['IP_ADDRESS', 'DOMAIN_NAME']:
            queryString = f"https://ipqualityscore.com/api/json/ip/{self.opts['api_key']}/{qry}?strictness={self.opts['strictness']}"

        res = self.fetch_url(
            queryString,
            timeout=self.opts["_fetchtimeout"],
            useragent="SpiderFoot",
        )

        if not res['content']:
            self.info(f"No IPQualityScore info found for {qry}")
            return None

        try:
            r = json.loads(res['content'])
            if res["code"] != "200" or not r.get("success"):
                self.handle_error_response(qry, res)
                return None
            return r
        except Exception as e:
            self.error(
                f"Error processing JSON response from IPQualityScore: {e}")

        return None

    def getGeoInfo(self, data: dict) -> dict:
        """Get GeoInfo."""
        geoInfo = ""

        city = data.get('city')
        country = data.get('country')
        if not country:
            country = data.get('country_code')
        zipcode = data.get('zip_code')
        region = data.get('region')

        if city:
            geoInfo += city + ", "
        if region:
            geoInfo += region + ", "
        if country:
            geoInfo += country + " "
        if zipcode:
            geoInfo += zipcode

        return geoInfo

    # The phone flags worth saying in words, in the order they are listed
    _PHONE_FLAGS = (
        ("VOIP", "VoIP line"),
        ("prepaid", "prepaid"),
        ("risky", "flagged as risky"),
        ("recent_abuse", "recent abuse reported"),
        ("spammer", "reported as a spammer"),
        ("leaked", "found in leaked data"),
        ("do_not_call", "on a do-not-call list"),
    )

    def handlePhone(self, event: SpiderFootEvent, data: dict) -> None:
        """Report everything IPQualityScore says about a phone number."""
        def emit(etype: str, value: str) -> None:
            self.notifyListeners(SpiderFootEvent(etype, value, self.__name__, event))

        number = event.data
        emit("RAW_RIR_DATA", json.dumps(data, indent=2, default=str))

        if data.get('valid') is False:
            self.debug(f"IPQualityScore says {number} is not a valid phone number.")
            return

        fraud_score = data.get('fraud_score') or 0
        flags = [label for key, label in self._PHONE_FLAGS if data.get(key) is True]
        if data.get('active') is False:
            flags.insert(0, "not active")

        if fraud_score >= self.opts['abuse_score_threshold'] or data.get('recent_abuse') or data.get('spammer'):
            desc = (f"IPQualityScore [{number}]\n - FRAUD SCORE: {fraud_score}\n - ACTIVE: {data.get('active')}\n"
                    f" - RISKY: {data.get('risky')}\n - RECENT ABUSE: {data.get('recent_abuse')}\n"
                    f" - SPAMMER: {data.get('spammer')}\n - VOIP: {data.get('VOIP')}\n - PREPAID: {data.get('prepaid')}")
            emit("MALICIOUS_PHONE_NUMBER", desc)

        line_type = phone_facts.line_type(data.get('line_type'))
        if line_type:
            emit("PHONE_NUMBER_TYPE", line_type)

        carrier = phone_facts.clean(data.get('carrier'))
        if carrier:
            emit("PROVIDER_TELCO", carrier)

        geoInfo = self.getGeoInfo({k: phone_facts.clean(data.get(k)) for k in
                                   ('city', 'region', 'country', 'country_code', 'zip_code')})
        if geoInfo.strip():
            emit("GEOINFO", geoInfo.strip())

        # The name IPQualityScore holds for the number's owner (reverse lookup; not every plan or country)
        name = phone_facts.clean(data.get('name'))
        if name:
            emit("HUMAN_NAME", name)

        if data.get('leaked') is True:
            emit("PHONE_NUMBER_COMPROMISED", f"{number} [IPQualityScore - leaked data]")

        if self.opts.get('associated_emails', True):
            linked = data.get('associated_email_addresses')
            emails = linked.get('emails') if isinstance(linked, dict) else None
            for email in emails or []:
                email = phone_facts.clean(email)
                if email and SpiderFootHelpers.validEmail(email):
                    emit("EMAILADDR", email)

        details = []
        status = phone_facts.clean(data.get('active_status'))
        if status:
            details.append(status)
        if flags:
            details.append(", ".join(flags))
        activity = phone_facts.clean(data.get('user_activity'))
        if activity:
            details.append(f"user activity {activity.lower()}")
        if details:
            emit("DESCRIPTION_ABSTRACT", f"IPQualityScore on {number} (fraud score {fraud_score}): " + "; ".join(details) + ".")

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Handle an event received by this module."""
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        if self.errorState:
            return

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if self.opts["api_key"] == "":
            self.error(
                f"You enabled {self.__class__.__name__} but did not set an API Key!"
            )
            self.errorState = True
            return

        if eventData in self.results:
            self.debug(f"Skipping {eventData} as already mapped.")
            return
        self.results[eventData] = True

        data = self.query(eventData, eventName)
        if not data:
            return

        if eventName == "PHONE_NUMBER":
            self.handlePhone(event, data)
            return

        fraudScore = data.get('fraud_score') or 0
        recentAbuse = data.get('recent_abuse')
        botStatus = data.get('bot_status')
        malicious = False
        maliciousDesc = ""

        if fraudScore >= self.opts['abuse_score_threshold'] or recentAbuse or botStatus:
            evt = SpiderFootEvent(
                "RAW_RIR_DATA", str(data), self.__name__, event)
            self.notifyListeners(evt)
            malicious = True
            maliciousDesc = f"IPQualityScore [{eventData}]\n"

        if eventName == "EMAILADDR":
            if malicious:
                maliciousDesc += f" - FRAUD SCORE: {fraudScore}\n - HONEYPOT: {data.get('honeypot')}\n - SPAM TRAP SCORE: {data.get('spam_trap_score')}\n - RECENT ABUSE: {recentAbuse}"
                evt = SpiderFootEvent(
                    "MALICIOUS_EMAILADDR", maliciousDesc, self.__name__, event)
                self.notifyListeners(evt)

            if data.get('disposable'):
                evt = SpiderFootEvent(
                    "EMAILADDR_DISPOSABLE", eventData, self.__name__, event)
                self.notifyListeners(evt)

            if data.get('leaked'):
                evt = SpiderFootEvent(
                    "EMAILADDR_COMPROMISED", f"{eventData} [Unknown]", self.__name__, event)
                self.notifyListeners(evt)

        elif eventName in ['IP_ADDRESS', 'DOMAIN_NAME']:
            if malicious:
                maliciousDesc += f" - FRAUD SCORE: {fraudScore}\n - BOT STATUS: {botStatus}\n - RECENT ABUSE: {recentAbuse}\n - ABUSE VELOCITY: {data.get('abuse_velocity')}\n - VPN: {data.get('vpn')}\n - ACTIVE VPN: {data.get('active_vpn')}\n - TOR: {data.get('tor')}\n - ACTIVE TOR: {data.get('active_tor')}"

                if eventName == "IP_ADDRESS":
                    evt = SpiderFootEvent(
                        "MALICIOUS_IPADDR", maliciousDesc, self.__name__, event)
                elif eventName == "DOMAIN_NAME":
                    evt = SpiderFootEvent(
                        "MALICIOUS_INTERNET_NAME", maliciousDesc, self.__name__, event)
                self.notifyListeners(evt)

            geoInfo = self.getGeoInfo(data)
            if geoInfo:
                evt = SpiderFootEvent("GEOINFO", geoInfo, self.__name__, event)
                self.notifyListeners(evt)

# End of sfp_ipqualityscore class
