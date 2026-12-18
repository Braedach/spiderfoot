"""SpiderFoot plug-in module: Scamalytics IP fraud risk."""

from __future__ import annotations

import json
from urllib.parse import quote, urlencode

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, classify, http_check, no_key, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

# Scamalytics serves each account from one node, chosen at sign-up.
NODES = {"us": "api11", "api11": "api11", "eu": "api12", "api12": "api12"}

# watched event -> (reported when the score is at or over the threshold, reported when external lists flag it)
REPORTS = {
    "IP_ADDRESS": ("MALICIOUS_IPADDR", "BLACKLISTED_IPADDR"),
    "IPV6_ADDRESS": ("MALICIOUS_IPADDR", "BLACKLISTED_IPADDR"),
    "AFFILIATE_IPADDR": ("MALICIOUS_AFFILIATE_IPADDR", "BLACKLISTED_AFFILIATE_IPADDR"),
    "AFFILIATE_IPV6_ADDRESS": ("MALICIOUS_AFFILIATE_IPADDR", "BLACKLISTED_AFFILIATE_IPADDR"),
}
AFFILIATES = ("AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS")

# external lists in the answer: (source, field that is true when it lists the address)
LISTS = (("ipsum", "ip_blacklisted"), ("spamhaus_drop", "ip_blacklisted"), ("firehol", "ip_blacklisted_30"),
         ("ip2proxy_lite", "ip_blacklisted"), ("x4bnet", "is_blacklisted_spambot"))

PROXY_TYPES = {"PUB", "WEB"}  # IP2Proxy types that are open or web proxies


class sfp_scamalytics(SpiderFootAsyncPlugin):

    """Score IP addresses for fraud risk with Scamalytics, and report VPN, Tor, proxy and data-centre addresses."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_username', 'api_key',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Scamalytics', 'https://scamalytics.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Scamalytics",
        'summary': "Score IP addresses for fraud risk (0 to 100) with Scamalytics, with the risk of their ISP, and "
                   "report VPN, Tor, proxy and data-centre addresses.",
        'dataSource': {
            'website': "https://scamalytics.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': ["https://docs.scamalytics.com/ip-fraud-risk-api/v3/",
                           "https://scamalytics.com/ip/api/pricing"],
            'apiKeyInstructions': [
                "Visit https://scamalytics.com/ip/api/pricing and sign up for the free plan (5,000 lookups a month)",
                "Scamalytics emails the API username, the API key and the node (US api11 or EU api12) of the account",
                "Enter all three here",
            ],
            'description': "Scamalytics scores IP addresses for fraud risk from the traffic it sees on dating, "
            "e-commerce and other sites, gives the risk of the address's ISP, and adds proxy, VPN, Tor, data-centre "
            "and blocklist data from about ten other sources.",
        },
    }

    opts = {
        'api_username': '',
        'api_key': '',
        'api_node': 'us',
        'score_threshold': 60,
        'report_anonymisers': True,
        'check_affiliates': False,
    }

    optdescs = {
        'api_username': "Scamalytics API username (it is part of the lookup address).",
        'api_key': "Scamalytics API key.",
        'api_node': "The node your account is on: 'us' (api11) or 'eu' (api12). Scamalytics names it in the sign-up "
                    "email.",
        'score_threshold': "Report an address as malicious at this fraud score or higher (0 to 100). Scamalytics "
                           "calls 20 to 59 medium, 60 to 89 high and 90 or more very high.",
        'report_anonymisers': "Report addresses Scamalytics identifies as VPN, Tor, proxy or data-centre addresses.",
        'check_affiliates': "Also look up affiliate addresses. Each lookup costs one credit of the monthly allowance.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return list(REPORTS)

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        reported = {name for pair in REPORTS.values() for name in pair}
        return sorted(reported | {"VPN_HOST", "TOR_EXIT_NODE", "PROXY_HOST", "PROVIDER_HOSTING", "RAW_RIR_DATA"})

    def _node(self) -> str | None:
        return NODES.get(opt(self, "api_node").lower())

    def _lookup_url(self, ip: str, test: bool = False) -> str:
        params = [("key", opt(self, "api_key")), ("ip", ip)] + ([("test", "1")] if test else [])
        return f"https://{self._node()}.scamalytics.com/v3/{quote(opt(self, 'api_username'), safe='')}?{urlencode(params)}"

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one lookup in Scamalytics' test mode, which spends no credit."""
        if not opt(self, "api_username"):
            return no_key("Enter the Scamalytics API username as well as the key.")
        if not self._node():
            return no_key("The Scamalytics node must be 'us' or 'eu'.")

        def judge(body):
            info = body.get("scamalytics") if isinstance(body, dict) else None
            if isinstance(info, dict) and info.get("status") == "error":
                return classify("Scamalytics", str(info.get("error") or "request failed"))
            return None
        return http_check(self, self._lookup_url("8.8.8.8", test=True), service="Scamalytics",
                          refused_codes=("401", "403", "404"), judge=judge)

    def query(self, ip: str) -> dict | None:
        """The Scamalytics answer for an address; None when it was not checked."""
        res = self.fetch_url(self._lookup_url(ip), timeout=self.opts.get("_fetchtimeout", 15),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        code = str(res.get("code") or "")

        try:
            body = json.loads(res.get("content") or "{}")
        except ValueError:
            body = {}
        info = body.get("scamalytics") if isinstance(body, dict) else None
        message = str(info.get("error") or "") if isinstance(info, dict) else ""

        if code in ("401", "403", "404"):
            self.error(f"Scamalytics refused the API username, key or node ({message or 'HTTP ' + code}); "
                       f"{ip} and the addresses after it were not checked.")
            self.errorState = True
            return None
        if code != "200" or not isinstance(info, dict):
            self.error(f"Scamalytics answered HTTP {code or 'nothing'}{': ' + message if message else ''}; "
                       f"{ip} was not checked.")
            return None
        if info.get("status") != "ok":
            if "credit" in message.lower() or "limit" in message.lower():
                self.error(f"Scamalytics says the credits are used up ({message}); {ip} and the addresses after it "
                           "were not checked.")
                self.errorState = True
            else:
                self.error(f"Scamalytics could not check {ip}: {message or 'unknown error'}.")
            return None
        return body

    @staticmethod
    def _lists(body: dict) -> list:
        """The external lists in the answer that flag the address."""
        extra = body.get("external_datasources") or {}
        names = []
        for source, field in LISTS:
            entry = extra.get(source)
            if isinstance(entry, dict) and entry.get(field) is True:
                count = entry.get("num_blacklists") if source == "ipsum" else None
                names.append(f"{source} ({count} lists)" if count else source)
        return names

    @staticmethod
    def _anonymisers(body: dict) -> dict:
        """Which of VPN, Tor, proxy and data centre the answer says the address is."""
        info = body.get("scamalytics") or {}
        flags = info.get("scamalytics_proxy") or {}
        extra = body.get("external_datasources") or {}
        x4b = extra.get("x4bnet") or {}
        types = {str((extra.get(s) or {}).get("proxy_type") or "").upper() for s in ("ip2proxy", "ip2proxy_lite")}
        return {
            "VPN_HOST": bool(flags.get("is_vpn") or x4b.get("is_vpn") or "VPN" in types),
            "TOR_EXIT_NODE": bool(x4b.get("is_tor") or "TOR" in types),
            "PROXY_HOST": bool(flags.get("is_resproxy") or (extra.get("firehol") or {}).get("is_proxy")
                               or types & PROXY_TYPES),
            "PROVIDER_HOSTING": bool(flags.get("is_datacenter") or x4b.get("is_datacenter") or "DCH" in types),
        }

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Look up each address once per scan."""
        if self.errorState:
            return

        if not opt(self, "api_key") or not opt(self, "api_username"):
            self.error("You enabled sfp_scamalytics but did not set the API username and key!")
            self.errorState = True
            return
        if not self._node():
            self.error(f"sfp_scamalytics: the node '{opt(self, 'api_node')}' is not 'us' or 'eu'; nothing was checked.")
            self.errorState = True
            return

        if event.eventType in AFFILIATES and not self.opts.get("check_affiliates"):
            return

        ip = event.data
        if ip in self.results:
            return
        self.results[ip] = True

        body = self.query(ip)
        if not body:
            return

        info = body["scamalytics"]
        try:
            score = int(info.get("scamalytics_score"))
        except (TypeError, ValueError):
            score = None
        lists = self._lists(body)
        name = getattr(self, '__name__', self.__class__.__name__)
        malicious, blacklisted = REPORTS[event.eventType]
        reported = []

        if score is not None and score >= int(self.opts.get("score_threshold", 60)):
            lines = [f"Scamalytics [{ip}]", f" - FRAUD SCORE: {score} ({info.get('scamalytics_risk') or 'unknown'})"]
            isp = info.get("scamalytics_isp")
            if isp:
                lines.append(f" - ISP: {isp}, risk {info.get('scamalytics_isp_score')} "
                             f"({info.get('scamalytics_isp_risk') or 'unknown'})")
            if info.get("scamalytics_url"):
                lines.append(f"<SFURL>{info['scamalytics_url']}</SFURL>")
            reported.append(SpiderFootEvent(malicious, "\n".join(lines), name, event))

        if lists:
            reported.append(SpiderFootEvent(blacklisted, f"Scamalytics [{ip}]: listed by {', '.join(lists)}",
                                            name, event))

        if self.opts.get("report_anonymisers") and event.eventType not in AFFILIATES:
            for kind, found in self._anonymisers(body).items():
                if not found:
                    continue
                if kind == "PROVIDER_HOSTING":
                    provider = info.get("scamalytics_isp") or info.get("scamalytics_org") or "Data centre"
                    reported.append(SpiderFootEvent(kind, f"{provider}: {ip}", name, event))
                else:
                    reported.append(SpiderFootEvent(kind, ip, name, event))

        if not reported:
            self.debug(f"Scamalytics: {ip} scored {score}, nothing to report")
            return

        raw = {k: v for k, v in info.items() if k != "credits"}
        self.notifyListeners(SpiderFootEvent("RAW_RIR_DATA", json.dumps(raw), name, event))
        for evt in reported:
            self.notifyListeners(evt)

# End of sfp_scamalytics class
