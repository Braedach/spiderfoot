"""SpiderFoot plug-in module: Cloudflare Threat Intelligence (Intel API: domain and IP intelligence, passive DNS,
WHOIS and ASN data)."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, classify, http_check, limited, no_key, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

API = "https://api.cloudflare.com/client/v4"

# Cloudflare error codes that mean the token is wrong or lacks a permission (sent with HTTP 400, 401 or 403).
AUTH_ERRORS = {6003, 6111, 9106, 9109, 10000, 10001}

# Cloudflare's "Security threats" category; in it, Anonymizer and Private IP Address are not threats in themselves.
THREATS = 21
NOT_THREATS = {68, 134}

# Passive DNS goes back at most this many days on the plans checked (the API refuses an older start).
PDNS_MAX_DAYS = 7

# Cloudflare IP lists and what each one means for an address.
IP_LISTS = {"tor": "TOR_EXIT_NODE", "vpn": "VPN_HOST", "open_proxies": "PROXY_HOST", "anonymizer": "PROXY_HOST",
            "malware": "MALICIOUS", "botnetcc": "MALICIOUS"}

IP_EVENTS = ("IP_ADDRESS", "IPV6_ADDRESS")
AFFILIATE_IP_EVENTS = ("AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS")
MALICIOUS = {"DOMAIN_NAME": "MALICIOUS_INTERNET_NAME", "INTERNET_NAME": "MALICIOUS_INTERNET_NAME",
             "IP_ADDRESS": "MALICIOUS_IPADDR", "IPV6_ADDRESS": "MALICIOUS_IPADDR",
             "AFFILIATE_IPADDR": "MALICIOUS_AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS": "MALICIOUS_AFFILIATE_IPADDR"}


def _errors(body) -> list:
    return [e for e in (body.get("errors") or []) if isinstance(e, dict)] if isinstance(body, dict) else []


def _used_up(errors: list) -> bool:
    """True when the account's monthly Intel lookups are used up. Cloudflare sends that as HTTP 403 too, with
    "intel.api_domain_limit exceeded", although the token is good."""
    return any(re.search(r"intel\..*limit exceeded", str(e.get("message")), re.IGNORECASE) for e in errors)


def _names(items) -> list:
    return list(dict.fromkeys(str(i.get("name")) for i in items or [] if isinstance(i, dict) and i.get("name")))


def _threats(items) -> list:
    """The names of the risk categories that are threats (malware, phishing, C2 and so on)."""
    return [str(i["name"]) for i in items or [] if isinstance(i, dict) and i.get("name")
            and i.get("super_category_id") == THREATS and i.get("id") not in NOT_THREATS]


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class sfp_cloudflare_intel(SpiderFootAsyncPlugin):

    """Look domains and addresses up in Cloudflare's Threat Intelligence: categories and threats, passive DNS,
    WHOIS and the networks an AS owns."""

    module_type = ModuleType(
        category=Category.REPUTATION_SYSTEMS,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_token', 'account_id')),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Cloudflare Threat Intelligence', 'https://developers.cloudflare.com/security-center/intel-apis/',
                        ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Cloudflare Threat Intelligence",
        'summary': "Look the target's domains and addresses up in Cloudflare's Intel API: the categories Cloudflare "
                   "gives them and any threat (malware, phishing, command and control), Tor, VPN and proxy "
                   "addresses, the host names seen on an address in the last week, WHOIS, and the networks an AS "
                   "owns.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'scans',
                'reason': "Co-hosted sites, domain categories, and malware, proxy and VPN lists, from Cloudflare's "
                          "own traffic.",
                'plan': "Free account: 100 calls a month, so large scans use it up.",
            },
            'website': "https://developers.cloudflare.com/security-center/intel-apis/",
            'model': "FREE_AUTH_LIMITED",
            'references': ["https://developers.cloudflare.com/security-center/intel-apis/",
                           "https://developers.cloudflare.com/api/resources/intel/"],
            'apiKeyInstructions': [
                "Open [API Tokens](https://dash.cloudflare.com/profile/api-tokens) in Cloudflare (a free account is "
                "enough)",
                "Press Create Token, then choose Custom token",
                "Name it spiderfoot",
                "Add these three permissions, all set to Read (one token serves both Cloudflare Radar and Cloudflare "
                "Threat Intelligence):\n"
                "Account > Radar\n"
                "Account > URL Scanner\n"
                "Account > Intel",
                "Under account resources, choose your own account only",
                "Create the token and enter it here; Cloudflare shows it only once",
                "Enter your account ID as well (on the dashboard's account home page)",
            ],
            'description': "Cloudflare's Intel API gives what Cloudflare knows of a domain or address from the "
            "traffic it handles and its resolvers: content and security categories, the lists of Tor, VPN, proxy, "
            "malware and botnet addresses it keeps, passive DNS, WHOIS and the networks each AS announces. "
            "Source: Cloudflare Threat Intelligence.",
        },
    }

    opts = {
        'api_token': '',
        'account_id': '',
        'whois': True,
        'passive_dns': True,
        'passive_dns_days': PDNS_MAX_DAYS,
        'maxcohost': 100,
        'netblocks': True,
        'max_netblocks': 500,
        'check_hosts': False,
        'check_affiliates': False,
    }

    optdescs = {
        'api_token': "Cloudflare API token with the Account > Intel > Read permission.",
        'account_id': "Your Cloudflare account ID (the Intel API is asked through your account).",
        'whois': "Report the WHOIS record of the target's domains.",
        'passive_dns': "Report the host names Cloudflare saw on the target's IPv4 addresses (passive DNS).",
        'passive_dns_days': f"How many days of passive DNS to read (1 to {PDNS_MAX_DAYS}; Cloudflare refuses more).",
        'maxcohost': "Report no co-hosted sites for an address that more than this many host names share, as it is "
                     "likely shared hosting or a CDN.",
        'netblocks': "Report the networks an AS the target owns announces.",
        'max_netblocks': "Report no networks for an AS that announces more than this many (a large provider).",
        'check_hosts': "Also look up each host name the scan finds, not only the domains. Each is one request.",
        'check_affiliates': "Also look up affiliate addresses. Each is one request.",
    }

    results = None
    errorState = False
    limitReached = False    # the monthly lookups are used up: only WHOIS, which may still answer, is asked

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.limitReached = False
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "INTERNET_NAME", *IP_EVENTS, *AFFILIATE_IP_EVENTS, "BGP_AS_OWNER"]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["DESCRIPTION_ABSTRACT", "MALICIOUS_INTERNET_NAME", "MALICIOUS_IPADDR", "MALICIOUS_AFFILIATE_IPADDR",
                "TOR_EXIT_NODE", "VPN_HOST", "PROXY_HOST", "PROVIDER_HOSTING", "BGP_AS_MEMBER", "DOMAIN_WHOIS",
                "DOMAIN_REGISTRAR", "CO_HOSTED_SITE", "INTERNET_NAME", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER",
                "RAW_RIR_DATA"]

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {opt(self, 'api_token')}", "Accept": "application/json"}

    def _account(self) -> str:
        return f"{API}/accounts/{quote(opt(self, 'account_id'), safe='')}/intel"

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one ASN overview (AS13335), which needs the Intel Read permission."""
        if not opt(self, "api_token"):
            return no_key("Enter a Cloudflare API token with the Account > Intel > Read permission.")
        if not opt(self, "account_id"):
            return no_key("Enter your Cloudflare account ID as well as the token.")

        def judge(body):
            if isinstance(body, dict) and body.get("success") is False:
                return classify("Cloudflare", "; ".join(str(e.get("message")) for e in _errors(body)))
            return None

        def used_up(body):    # HTTP 403 is also how Cloudflare says the lookups are used up
            if _used_up(_errors(body)):
                return limited("Cloudflare", "the account's monthly Intel lookups are used up")
            return None
        return http_check(self, f"{self._account()}/asn/13335", headers=self._headers(), service="Cloudflare",
                          refused_codes=("400", "401", "403"), judge=judge, refused_judge=used_up)

    def get(self, path: str, what: str, params: dict | None = None):
        """One Intel API request; the answer's result, None when it failed. A refused token or account stops the
        module. Once the monthly lookups are used up, only WHOIS is still asked."""
        if self.errorState or (self.limitReached and path != "/whois"):
            return None
        url = f"{self._account()}{path}" + (f"?{urlencode(params)}" if params else "")
        res = self.fetch_url(url, headers=self._headers(), timeout=self.opts.get("_fetchtimeout", 15),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        code = str(res.get("code") or "")
        try:
            body = json.loads(res.get("content") or "{}")
        except ValueError:
            body = {}
        errors = _errors(body)
        message = "; ".join(str(e.get("message")) for e in errors) or f"HTTP {code or 'no answer'}"
        if _used_up(errors):
            self._lookups_used_up(path, message)
            return None
        if code in ("401", "403") or any(e.get("code") in AUTH_ERRORS for e in errors):
            self.error(f"Cloudflare refused the API token or account ID ({message}); the token needs Account > "
                       f"Intel > Read on that account. {what} and everything after it were not checked.")
            self.errorState = True
            return None
        if code == "429":
            self.error(f"Cloudflare's rate limit is reached (HTTP 429); {what} and everything after it were not "
                       "checked.")
            self.errorState = True
            return None
        if code == "404":
            return None
        if code != "200" or not isinstance(body, dict):
            self.error(f"Cloudflare Intel answered {message}; {what} was not checked.")
            return None
        return body.get("result")

    def _lookups_used_up(self, path: str, message: str) -> None:
        """Say once that the monthly lookups are used up. WHOIS has still answered then, so it goes on until it is
        refused too."""
        whois_on = bool(self.opts.get("whois")) and path != "/whois"
        if not self.limitReached:
            self.limitReached = True
            self._quota_logged = True    # the module's outcome then says "quota used up"
            then = ("Only WHOIS records are still asked for." if whois_on
                    else "No more lookups are made in this scan.")
            self.error(f"Cloudflare Intel API quota exceeded ({message}): the account's monthly Intel lookups are used "
                       f"up (100 on the Free, Pro and Business plans). The token is valid. {then}")
        if not whois_on:
            self.errorState = True

    def emit(self, kind: str, data: str, parent: SpiderFootEvent) -> SpiderFootEvent:
        evt = SpiderFootEvent(kind, data, getattr(self, '__name__', self.__class__.__name__), parent)
        self.notifyListeners(evt)
        return evt

    # domains

    def domain(self, name: str, event: SpiderFootEvent) -> None:
        info = self.get("/domain", f"the domain {name}", {"domain": name})
        if not isinstance(info, dict) or not info:
            return
        slim = {k: v for k, v in info.items() if k not in ("resolves_to_refs",)}
        self.emit("RAW_RIR_DATA", json.dumps({"cloudflare_intel_domain": name, **slim}), event)

        risks, categories = _names(info.get("risk_type")), _names(info.get("content_categories"))
        threats = _threats(info.get("risk_type"))
        app = (info.get("application") or {}).get("name")
        history = [h for h in info.get("resolution_history") or [] if isinstance(h, dict) and _public(str(h.get("IP")))]

        lines = [f"Cloudflare Intel: {name}"]
        if categories:
            lines.append(f" - Categories: {', '.join(categories)}")
        if risks:
            lines.append(f" - Security categories: {', '.join(risks)}")
        if app:
            lines.append(f" - Application: {app}")
        if history:
            ips = sorted({str(h["IP"]) for h in history})
            first = min(str(h.get("FirstObserved") or "")[:10] for h in history)
            last = max(str(h.get("LastObserved") or "")[:10] for h in history)
            shown = ", ".join(ips[:10]) + (f" and {len(ips) - 10} more" if len(ips) > 10 else "")
            lines.append(f" - Resolved to {len(ips)} addresses between {first} and {last}: {shown}")
        if len(lines) > 1:
            lines.append("Source: Cloudflare Threat Intelligence")
            self.emit("DESCRIPTION_ABSTRACT", "\n".join(lines), event)
        if threats:
            self.emit(MALICIOUS[event.eventType],
                      f"Cloudflare Intel: {name} is categorised as {', '.join(threats)}\n"
                      "Source: Cloudflare Threat Intelligence", event)

    def whois(self, name: str, event: SpiderFootEvent) -> None:
        record = self.get("/whois", f"the WHOIS of {name}", {"domain": name})
        if not isinstance(record, dict) or not record.get("found"):
            return
        fields = (("Domain", "domain"), ("Registrar", "registrar_name"), ("Registrar (as given)", "registrar"),
                  ("Registrant", "registrant"), ("Registrant organisation", "registrant_org"),
                  ("Registrant country", "registrant_country"), ("Created", "created_date"),
                  ("Updated", "updated_date"), ("Expires", "expiration_date"), ("Name servers", "nameservers"),
                  ("Status", "status"), ("DNSSEC", "dnssec"), ("WHOIS server", "whois_server"))
        lines = []
        for label, key in fields:
            value = record.get(key)
            if value in (None, "", []):
                continue
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            lines.append(f"{label}: {value}")
        if lines:
            self.emit("DOMAIN_WHOIS", "\n".join(lines) + "\nSource: Cloudflare Threat Intelligence", event)
        registrar = record.get("registrar_name") or record.get("registrar")
        if registrar:
            self.emit("DOMAIN_REGISTRAR", str(registrar), event)

    # addresses

    def address(self, ip: str, event: SpiderFootEvent) -> None:
        family = "ipv6" if ":" in ip else "ipv4"
        result = self.get("/ip", f"the address {ip}", {family: ip})
        info = result[0] if isinstance(result, list) and result and isinstance(result[0], dict) else None
        if not info:
            return
        self.emit("RAW_RIR_DATA", json.dumps({"cloudflare_intel_ip": ip, **info}), event)
        affiliate = event.eventType in AFFILIATE_IP_EVENTS

        owner = info.get("belongs_to_ref") or {}
        if owner.get("value") and not affiliate:
            self.emit("BGP_AS_MEMBER", str(owner["value"]), event)
            if owner.get("type") == "hosting_provider":
                self.emit("PROVIDER_HOSTING", f"{owner.get('description') or 'AS' + str(owner['value'])} "
                                              f"(AS{owner['value']}): {ip}", event)

        lists = [str(x).lower() for x in info.get("ip_lists") or []]
        bad = [x for x in lists if IP_LISTS.get(x) == "MALICIOUS"]
        bad += _threats(info.get("risk_types"))
        summary = info.get("threat_summary")
        if summary:
            items = summary if isinstance(summary, list) else [summary]
            bad += [str(i.get("name") or i.get("category") or json.dumps(i)) if isinstance(i, dict) else str(i)
                    for i in items]
        if not affiliate:
            for kind in sorted({IP_LISTS[x] for x in lists if IP_LISTS.get(x) not in (None, "MALICIOUS")}):
                self.emit(kind, ip, event)
        if bad:
            self.emit(MALICIOUS[event.eventType], f"Cloudflare Intel: {ip} is listed as {', '.join(dict.fromkeys(bad))}"
                      "\nSource: Cloudflare Threat Intelligence", event)

    def passive_dns(self, ip: str, event: SpiderFootEvent) -> None:
        days = max(1, min(int(self.opts.get("passive_dns_days") or PDNS_MAX_DAYS), PDNS_MAX_DAYS))
        end = datetime.now(timezone.utc).date()
        # the API counts the limit from now, so the start is one day inside it
        start = end - timedelta(days=days - 1)
        limit = int(self.opts.get("maxcohost") or 100)
        params = {"ipv4": ip, "start": start.isoformat(), "end": end.isoformat(), "per_page": min(limit + 1, 100)}
        result = self.get("/dns", f"passive DNS of {ip}", params)
        if not isinstance(result, dict):
            return
        records = [r for r in result.get("reverse_records") or [] if isinstance(r, dict) and r.get("hostname")]
        total = int(result.get("count") or len(records))
        if not records:
            return
        target = self.getTarget()
        hosts = sorted({str(r["hostname"]).lower().rstrip(".") for r in records})
        own = [h for h in hosts if target and target.matches(h, includeChildren=True)]
        others = [h for h in hosts if h not in own]
        self.emit("RAW_RIR_DATA", json.dumps({"cloudflare_intel_passive_dns": ip, "from": start.isoformat(),
                                              "to": end.isoformat(), "count": total, "records": records}), event)
        for host in own:
            self.emit("INTERNET_NAME", host, event)
        if total > limit:
            self.debug(f"Cloudflare Intel: {total} host names on {ip} in the last {days} days, more than {limit}; "
                       "likely shared hosting, so no co-hosted sites are reported")
            return
        for host in others:
            self.emit("CO_HOSTED_SITE", host, event)

    # networks

    def netblocks(self, asn: str, event: SpiderFootEvent) -> None:
        number = asn.upper().removeprefix("AS").strip()
        if not number.isdigit():
            return
        info = self.get(f"/asn/{number}/subnets", f"the networks of AS{number}")
        if not isinstance(info, dict):
            return
        subnets = [str(s) for s in info.get("subnets") or []]
        total = int(info.get("ipv4_subnet_count") or 0) + int(info.get("ipv6_subnet_count") or 0) or len(subnets)
        limit = int(self.opts.get("max_netblocks") or 500)
        if total > limit:
            self.debug(f"Cloudflare Intel: AS{number} announces {total} networks, more than {limit}; none reported")
            return
        for net in subnets:
            self.emit("NETBLOCKV6_OWNER" if ":" in net else "NETBLOCK_OWNER", net, event)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Domains: categories, threats and WHOIS. Addresses: lists, threats and passive DNS. AS: networks."""
        if self.errorState:
            return
        if not opt(self, "api_token") or not opt(self, "account_id"):
            self.error("You enabled sfp_cloudflare_intel but did not set an API token and account ID!")
            self.errorState = True
            return
        kind, data = event.eventType, event.data.strip().lower().rstrip(".")
        if not data or f"{kind}:{data}" in self.results:
            return
        if kind == "INTERNET_NAME" and not self.opts.get("check_hosts"):
            return
        if kind in AFFILIATE_IP_EVENTS and not self.opts.get("check_affiliates"):
            return
        self.results[f"{kind}:{data}"] = True

        if kind == "BGP_AS_OWNER":
            if self.opts.get("netblocks"):
                self.netblocks(data, event)
            return
        if kind in IP_EVENTS or kind in AFFILIATE_IP_EVENTS:
            if not _public(data):
                return
            self.address(data, event)
            if kind == "IP_ADDRESS" and self.opts.get("passive_dns") and not self.errorState:
                self.passive_dns(data, event)
            return
        self.domain(data, event)
        if kind == "DOMAIN_NAME" and self.opts.get("whois") and not self.errorState:
            self.whois(data, event)

# End of sfp_cloudflare_intel class
