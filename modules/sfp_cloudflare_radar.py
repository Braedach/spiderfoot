"""SpiderFoot plug-in module: Cloudflare Radar (domain rank and categories, network details, URL Scanner results)."""

from __future__ import annotations

import json
from urllib.parse import quote, urlencode, urlsplit

from spiderfoot import SpiderFootEvent
from spiderfoot.key_check import KeyCheck, classify, http_check, no_key, opt
from spiderfoot.module_type import (
    Category, Contact, Cost, Key, KeyNeed, ModuleType, Network, Reach, ReachOut, Reliability, Results, Service,
    Speed,
)
from spiderfoot.plugins.async_plugin import SpiderFootAsyncPlugin

API = "https://api.cloudflare.com/client/v4"
RADAR = "https://radar.cloudflare.com"

# Cloudflare error codes that mean the token is wrong or lacks a permission (sent with HTTP 400, 401 or 403).
AUTH_ERRORS = {6003, 6111, 9106, 9109, 10000, 10001}

# Radar's AS categories that mean the network hosts other people's servers.
HOSTING_CATEGORIES = {"HOSTING_CLOUD_CONTENT", "HOSTING", "CLOUD", "CDN", "DATA_CENTER"}

IP_EVENTS = ("IP_ADDRESS", "IPV6_ADDRESS")
MALICIOUS = {"DOMAIN_NAME": "MALICIOUS_INTERNET_NAME", "INTERNET_NAME": "MALICIOUS_INTERNET_NAME"}


def _host(url: str) -> str:
    host = (urlsplit(url if "://" in (url or "") else "//" + (url or "")).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def _errors(body) -> list:
    return [e for e in (body.get("errors") or []) if isinstance(e, dict)] if isinstance(body, dict) else []


class sfp_cloudflare_radar(SpiderFootAsyncPlugin):

    """Look domains and addresses up in Cloudflare Radar: popularity rank, categories, network and URL scans."""

    module_type = ModuleType(
        category=Category.SEARCH_ENGINES,
        contacts={Contact.THIRD_PARTY},
        reach=Reach.PUBLIC,
        invasive=False,
        key=Key(KeyNeed.REQUIRED, ('api_token',)),
        speed=Speed.NORMAL,
        network=Network.DIRECT,
        reliability=Reliability.NORMAL,
        results=Results.GENERAL,
        service=Service('Cloudflare Radar', 'https://radar.cloudflare.com/', ReachOut.ONE, Cost.FREE_WITH_KEY),
    )

    meta = {
        'name': "Cloudflare Radar",
        'summary': "Look the target's domains and addresses up in Cloudflare Radar: the domain's popularity rank and "
                   "content categories, the network (AS) an address belongs to, and what Cloudflare's URL Scanner "
                   "found when others scanned the domain.",
        'dataSource': {
            'keyRecommendation': {
                'basis': 'scans',
                'reason': "The network and hosting company behind an address, and how popular a domain is.",
                'plan': "Free account; one token serves both Cloudflare modules.",
            },
            'website': "https://radar.cloudflare.com/",
            'model': "FREE_AUTH_LIMITED",
            'references': ["https://developers.cloudflare.com/radar/",
                           "https://developers.cloudflare.com/api/resources/radar/",
                           "https://developers.cloudflare.com/radar/investigate/url-scanner/"],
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
                "For URL Scanner results also enter your account ID (on the dashboard's account home page)",
            ],
            'description': "Cloudflare Radar publishes what Cloudflare sees of the Internet: a ranking of the most "
            "used domains with their content categories, the networks (autonomous systems) addresses belong to, "
            "and the results of URL scans that people run with Cloudflare's URL Scanner. Source: Cloudflare Radar.",
        },
    }

    opts = {
        'api_token': '',
        'account_id': '',
        'url_scans': True,
        'max_url_scans': 20,
        'check_hosts': False,
    }

    optdescs = {
        'api_token': "Cloudflare API token with the Account > Radar > Read permission (and Account > URL Scanner > "
                     "Read for URL Scanner results).",
        'account_id': "Cloudflare account ID. Needed only for URL Scanner results; leave empty to skip them.",
        'url_scans': "Look up public URL Scanner results for the target's domains (needs the account ID).",
        'max_url_scans': "Read at most this many recent URL scans per domain.",
        'check_hosts': "Also look up URL scans of each host name the scan finds, not only the domains. Each is one "
                       "request.",
    }

    results = None
    errorState = False

    def setup(self, sfc, userOpts: dict = None) -> None:
        """Set up the module."""
        super().setup(sfc, userOpts or {})
        self.errorState = False
        self.urlScansOff = False
        self.results = self.tempStorage()

    def watchedEvents(self) -> list:
        """Return the list of events this module watches."""
        return ["DOMAIN_NAME", "INTERNET_NAME", *IP_EVENTS]

    def producedEvents(self) -> list:
        """Return the list of events this module produces."""
        return ["DESCRIPTION_ABSTRACT", "BGP_AS_MEMBER", "PROVIDER_HOSTING",
                "MALICIOUS_INTERNET_NAME", "RAW_RIR_DATA"]

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {opt(self, 'api_token')}", "Accept": "application/json"}

    def testApiKey(self) -> KeyCheck:
        """The "Test key" button: one Radar rank lookup, which needs the Radar Read permission."""
        if not opt(self, "api_token"):
            return no_key("Enter a Cloudflare API token with the Account > Radar > Read permission.")

        def judge(body):
            if isinstance(body, dict) and body.get("success") is False:
                return classify("Cloudflare Radar", "; ".join(str(e.get("message")) for e in _errors(body)))
            return None
        return http_check(self, f"{API}/radar/ranking/domain/cloudflare.com", headers=self._headers(),
                          service="Cloudflare Radar", refused_codes=("400", "401", "403"), judge=judge)

    def get(self, path: str, what: str, params: dict | None = None):
        """One API request; the answer's body (the whole JSON), None when it failed. A refused token stops the
        module; a refusal of URL Scanner alone stops only the URL Scanner lookups."""
        url = f"{API}{path}" + (f"?{urlencode(params)}" if params else "")
        res = self.fetch_url(url, headers=self._headers(), timeout=self.opts.get("_fetchtimeout", 15),
                             useragent=self.opts.get("_useragent", "SpiderFoot")) or {}
        code = str(res.get("code") or "")
        try:
            body = json.loads(res.get("content") or "{}")
        except ValueError:
            body = {}
        errors = _errors(body)
        message = "; ".join(str(e.get("message")) for e in errors) or f"HTTP {code or 'no answer'}"
        refused = code in ("401", "403") or any(e.get("code") in AUTH_ERRORS for e in errors)
        if refused and "/urlscanner/" in path:
            self.error(f"Cloudflare refused the URL Scanner lookup ({message}); the token needs Account > URL "
                       "Scanner > Read on that account. URL Scanner results are skipped for this scan.")
            self.urlScansOff = True
            return None
        if refused:
            self.error(f"Cloudflare refused the API token ({message}); it needs Account > Radar > Read. {what} and "
                       "everything after it were not checked.")
            self.errorState = True
            return None
        if code == "429":
            self.error(f"Cloudflare's rate limit is reached (HTTP 429); {what} and everything after it were not "
                       "checked.")
            self.errorState = True
            return None
        if code == "404":
            return {}
        if code != "200":
            self.error(f"Cloudflare Radar answered {message}; {what} was not checked.")
            return None
        return body

    def emit(self, kind: str, data: str, parent: SpiderFootEvent) -> SpiderFootEvent:
        evt = SpiderFootEvent(kind, data, getattr(self, '__name__', self.__class__.__name__), parent)
        self.notifyListeners(evt)
        return evt

    def domain_rank(self, domain: str, event: SpiderFootEvent) -> None:
        body = self.get(f"/radar/ranking/domain/{quote(domain, safe='')}", f"the rank of {domain}",
                        {"includeTopLocations": "true"})
        details = ((body or {}).get("result") or {}).get("details_0") or {}
        rank, bucket = details.get("rank"), details.get("bucket")
        categories = [c.get("name") for c in details.get("categories") or [] if isinstance(c, dict) and c.get("name")]
        places = [p for p in details.get("top_locations") or [] if isinstance(p, dict) and p.get("rank")]
        if not (rank or bucket or categories):
            return
        self.emit("RAW_RIR_DATA", json.dumps({"cloudflare_radar_domain": domain, **details}), event)
        lines = [f"Cloudflare Radar: {domain}"]
        if rank:
            lines.append(f" - Popularity rank: {rank}")
        if bucket:
            lines.append(f" - In Cloudflare's top {int(bucket):,} domains" if str(bucket).isdigit()
                         else f" - Rank bucket: {bucket}")
        if categories:
            lines.append(f" - Categories: {', '.join(categories)}")
        if places:
            best = sorted(places, key=lambda p: p["rank"])[:3]
            lines.append(" - Ranked highest in: " + ", ".join(
                f"{p.get('locationName') or p.get('locationCode')} (#{p['rank']})" for p in best))
        lines.append(f"<SFURL>{RADAR}/domains/domain/{quote(domain, safe='')}</SFURL>")
        lines.append("Source: Cloudflare Radar")
        self.emit("DESCRIPTION_ABSTRACT", "\n".join(lines), event)

    def address(self, ip: str, event: SpiderFootEvent) -> None:
        body = self.get("/radar/entities/asns/ip", f"the network of {ip}", {"ip": ip})
        asn = ((body or {}).get("result") or {}).get("asn") or {}
        number = asn.get("asn")
        if not number:
            return
        slim = {k: asn.get(k) for k in ("asn", "name", "aka", "orgName", "country", "countryName", "category",
                                        "source", "website")}
        self.emit("RAW_RIR_DATA", json.dumps({"cloudflare_radar_ip": ip, **slim}), event)
        self.emit("BGP_AS_MEMBER", str(number), event)
        owner = asn.get("aka") or asn.get("orgName") or asn.get("name") or f"AS{number}"
        if str(asn.get("category") or "").upper() in HOSTING_CATEGORIES:
            self.emit("PROVIDER_HOSTING", f"{owner} (AS{number}): {ip}", event)

    def url_scans(self, host: str, event: SpiderFootEvent) -> None:
        account = opt(self, "account_id")
        size = max(1, min(int(self.opts.get("max_url_scans") or 20), 100))
        body = self.get(f"/accounts/{quote(account, safe='')}/urlscanner/v2/search",
                        f"the URL scans of {host}", {"q": f'page.domain:"{host}"', "size": size})
        scans = [s for s in (body or {}).get("results") or [] if isinstance(s, dict)]
        bad = []
        for scan in scans:
            task, page = scan.get("task") or {}, scan.get("page") or {}
            if not (scan.get("verdicts") or {}).get("malicious"):
                continue
            # a scan counts only when the page it ended on, or the address scanned, is the host itself
            if _host(host) not in (_host(page.get("url") or ""), _host(task.get("url") or "")):
                continue
            bad.append(scan)
        if not scans:
            return
        self.emit("RAW_RIR_DATA", json.dumps({"cloudflare_url_scanner": host, "scans": len(scans),
                                              "malicious": [s.get("_id") or (s.get("task") or {}).get("uuid")
                                                            for s in bad]}), event)
        if not bad:
            return
        lines = [f"Cloudflare URL Scanner: {len(bad)} of the last {len(scans)} public scans of {host} were judged "
                 "malicious"]
        for scan in bad[:5]:
            task = scan.get("task") or {}
            link = scan.get("result") or f"{RADAR}/scan/{task.get('uuid')}"
            lines.append(f" - {task.get('url') or host} on {str(task.get('time') or '')[:10]} <SFURL>{link}</SFURL>")
        lines.append("Source: Cloudflare Radar URL Scanner")
        self.emit(MALICIOUS[event.eventType], "\n".join(lines), event)

    def handleEvent(self, event: SpiderFootEvent) -> None:
        """Rank and URL scans for domains, network details for addresses."""
        if self.errorState:
            return
        if not opt(self, "api_token"):
            self.error("You enabled sfp_cloudflare_radar but did not set an API token!")
            self.errorState = True
            return
        data = event.data.strip().lower().rstrip(".")
        key = f"{event.eventType}:{data}"
        if not data or key in self.results:
            return
        self.results[key] = True

        if event.eventType in IP_EVENTS:
            self.address(data, event)
            return
        if event.eventType == "DOMAIN_NAME":
            self.domain_rank(data, event)
        elif not self.opts.get("check_hosts"):
            return
        if self.errorState or self.urlScansOff or not self.opts.get("url_scans") or not opt(self, "account_id"):
            return
        self.url_scans(data, event)

# End of sfp_cloudflare_radar class
