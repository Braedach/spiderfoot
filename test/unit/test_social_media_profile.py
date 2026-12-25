"""The Social Media profile on a domain: the links to the target's profiles are on its own web site."""
from __future__ import annotations

import pytest

from modules.sfp_social import profile_of, sfp_social
from modules.sfp_spider import sfp_spider
from spiderfoot import SpiderFoot, SpiderFootEvent, SpiderFootHelpers, SpiderFootTarget
from spiderfoot.scan.scan_profile import get_profile_manager

SITE = {
    "https://acme.example": '<a href="/about">About</a> <a href="https://www.facebook.com/AcmePtyLtd/">Facebook</a>',
    "https://acme.example/about": '<a href="https://au.linkedin.com/company/acme-pty-ltd/">LinkedIn</a>'
                                  '<a href="https://x.com/acme?ref=site">X</a><a href="https://twitter.com/acme">Twitter</a>'
                                  '<a href="https://www.facebook.com/sharer/sharer.php?u=https://acme.example">Share</a>',
}


def _module(cls, target, kind, found, **opts):
    module = cls()
    module.__name__ = cls.__name__
    module.setup(SpiderFoot({"_useragent": "x", "_fetchtimeout": 5, "_internettlds": ["example", "com"]}),
                 {"_useragent": "x", "_fetchtimeout": 5, **opts})
    module.setTarget(SpiderFootTarget(target, kind))
    module.info = module.error = module.debug = lambda *a, **kw: None
    module.notifyListeners = found.append
    return module


def _crawl(target, kind):
    """What the profile's crawler and social module find, starting from the host name acme.example."""
    options = get_profile_manager().get("social-media").module_options["sfp_spider"]
    pages, asked, results = [], [], []
    spider = _module(sfp_spider, target, kind, pages, **options)

    def fetch(url, **kw):
        asked.append(url)
        body = SITE.get(url.rstrip("/"))
        return {"content": body, "code": "200" if body else None, "headers": {}, "realurl": url}
    spider.fetch_url = fetch
    root = SpiderFootEvent("ROOT", target, "", None)
    spider.handleEvent(SpiderFootEvent("INTERNET_NAME", "acme.example", "sfp_whois", root))
    social = _module(sfp_social, target, kind, results)
    for event in pages:
        if event.eventType in social.watchedEvents():
            social.handleEvent(event)
    return asked, [(e.eventType, e.data) for e in results]


def test_a_domain_scan_finds_the_profiles_linked_on_the_site():
    _, found = _crawl("acme.example", "INTERNET_NAME")
    assert sorted(d for t, d in found if t == "USERNAME") == ["AcmePtyLtd", "acme", "acme-pty-ltd"]
    media = [d for t, d in found if t == "SOCIAL_MEDIA"]
    assert len(media) == 3 and any(d.startswith("LinkedIn (Company): <SFURL>https://au.linkedin.com") for d in media)


@pytest.mark.parametrize("target,kind", [("Pat Example", "HUMAN_NAME"), ("pat", "USERNAME"), ("pat@acme.example", "EMAILADDR"),
                                         ("+61400000000", "PHONE_NUMBER"), ("192.0.2.1", "IP_ADDRESS")])
def test_other_scans_crawl_nothing(target, kind):
    """Every host name counts as the target's own in a scan of a name or phone number, so a crawler would visit strangers."""
    assert _crawl(target, kind) == ([], [])


def test_the_crawler_is_unchanged_in_other_profiles():
    assert sfp_spider.opts["domainscansonly"] is False
    assert "domainscansonly" not in get_profile_manager().get("quick-recon").module_options["sfp_spider"]


def test_the_profile_says_that_it_contacts_the_target():
    profile = get_profile_manager().get("social-media")
    catalog = SpiderFootHelpers.loadModulesAsDict("modules", ["sfp_template.py"])
    assert "sfp_spider" in profile.resolve_modules(catalog)
    assert "only contact with the target" in profile.description and "passive" not in profile.tags


@pytest.mark.parametrize("url,expected", [
    ("https://www.linkedin.com/in/pat-example-1a2b/", ("LinkedIn (Individual)", "pat-example-1a2b", True)),
    ("https://github.com/acme", ("Github", "acme", True)),
    ("https://github.com/acme/tool", ("Github", "acme", True)),
    ("https://github.com/orgs/acme/people", ("Github", "acme", True)),
    ("https://m.facebook.com/profile.php?v=info&id=1000", ("Facebook", "1000", False)),
    ("https://www.facebook.com/groups/acme.fans/", ("Facebook", "acme.fans", False)),
    ("https://twitter.com/#!/acme", ("Twitter", "acme", True)),
    ("https://x.com/acme?lang=en", ("Twitter", "acme", True)),
    ("https://www.youtube.com/@AcmeTV/videos", ("YouTube", "AcmeTV", True)),
    ("https://www.youtube.com/channel/UCabc_123-x", ("YouTube", "UCabc_123-x", False)),
    ("https://www.instagram.com/acme.official/", ("Instagram", "acme.official", True)),
    ("https://www.tiktok.com/@acme?lang=en", ("TikTok", "acme", True)),
    ("https://bsky.app/profile/acme.example", ("Bluesky", "acme.example", True)),
    ("https://t.me/acme_news", ("Telegram", "acme_news", True)),
    ("https://web.archive.org/web/2020/https://twitter.com/acme", ("Twitter", "acme", True)),
    ("https://l.example/?to=https%3A%2F%2Finstagram.com%2Facme", ("Instagram", "acme", True)),
    ("https://twitter.com/intent/tweet?text=hello", None),
    ("https://twitter.com/share?url=x", None),
    ("https://www.facebook.com/sharer/sharer.php?u=https%3A%2F%2Facme.example", None),
    ("https://www.instagram.com/p/Cabc123/", None),
    ("https://www.youtube.com/watch?v=abc", None),
    ("https://notfacebook.com/acme", None),
    ("https://facebook.com/", None),
    ("https://[broken", None),
])
def test_links_to_profiles_are_recognised(url, expected):
    assert profile_of(url) == expected
