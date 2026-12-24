# -*- coding: utf-8 -*-
"""
The SAML sign-in flow (under development; a provider is off until an administrator turns it on).

1. ``login``: keep a one-time record of this sign-in in Redis, tie it to this browser with a cookie, go to the provider.
2. ``acs``: the provider's page posts its answer here. Check it, keep the identity under a one-time ticket, go to ``finish``.
3. ``finish``: only the browser that started the sign-in gets the session, and only now is an account made.

Step 3 is separate because a browser does not send a SameSite=Lax cookie with a form posted from another site.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import asdict

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from spiderfoot.auth import saml
from spiderfoot.auth.models import SSOProvider

log = logging.getLogger("spiderfoot.auth.saml")

router = APIRouter(prefix="/sso/saml")

COOKIE = "sf_saml"
LOGIN_SECONDS = 600
TICKET_SECONDS = 60
_LOGIN = "sf:saml:login:"
_TICKET = "sf:saml:ticket:"
_USED = "sf:saml:used:"


def _back(error: str) -> RedirectResponse:
    """To the sign-in page, with a code that the page has a sentence for. The reason is in the log only."""
    return RedirectResponse(url=f"/login?error={error}", status_code=303, headers={"Cache-Control": "no-store"})


def _reason(error: Exception) -> str:
    """The reason for the log, on one line: it can quote the answer, which anyone can send."""
    return "".join(c if c.isprintable() else "?" for c in str(error)[:300])


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _redis():
    from spiderfoot.auth import routes
    return routes._get_redis()


def _service():
    from spiderfoot.auth import routes
    return routes._get_auth_svc()


def _provider(provider_id: str) -> SSOProvider:
    provider = _service().get_sso_provider(provider_id)
    if not provider or provider.protocol != "saml" or not provider.enabled:
        raise HTTPException(status_code=404, detail="Provider not found or disabled")
    return provider


def _take(store, key: str) -> dict | None:
    """Read a one-time record and remove it in the same step, so that two requests cannot both use it."""
    with store.pipeline(transaction=True) as pipe:
        value, _ = pipe.get(key).delete(key).execute()
    return json.loads(value) if value else None


@router.get("/login/{provider_id}")
async def saml_login(provider_id: str, request: Request):
    """Start a SAML sign-in: redirects to the provider."""
    provider = _provider(provider_id)
    store = _redis()
    if not store:
        log.error("SAML sign-in needs Redis (SF_REDIS_URL) to keep track of sign-ins")
        return _back("saml_unavailable")

    browser = request.cookies.get(COOKIE, "")
    if not re.fullmatch(r"[\w-]{43}", browser):      # a second tab keeps the first tab's cookie
        browser = secrets.token_urlsafe(32)
    relay_state = secrets.token_urlsafe(32)
    try:
        url, request_id = saml.login_url(provider, relay_state)
        store.setex(_LOGIN + relay_state, LOGIN_SECONDS, json.dumps(
            {"provider": provider.id, "request": request_id, "browser": _hash(browser)}))
    except Exception:
        log.exception("Could not start a SAML sign-in with provider %s", provider.id)
        return _back("saml_unavailable")

    response = RedirectResponse(url=url, status_code=302, headers={"Cache-Control": "no-store"})
    response.set_cookie(COOKIE, browser, max_age=LOGIN_SECONDS, path=saml.ROUTES, httponly=True, samesite="lax",
                        secure=provider.sp_acs_url.startswith("https://"))
    return response


@router.post("/acs/{provider_id}")
async def saml_acs(
    provider_id: str,
    SAMLResponse: str = Form(default=""),
    RelayState: str = Form(default=""),
):
    """Assertion consumer service: the provider's answer arrives here."""
    provider = _provider(provider_id)
    store = _redis()
    if not store:
        return _back("saml_unavailable")
    try:
        started = _take(store, _LOGIN + RelayState) if re.fullmatch(r"[\w-]{43}", RelayState) else None
        if not started or started["provider"] != provider.id:
            log.warning("SAML answer for provider %s belongs to no open sign-in", provider.id)
            return _back("saml_expired")
        identity = saml.read_response(provider, SAMLResponse, started["request"])
        lifetime = max(int(identity.expires_at - time.time()) + 1, 1)
        used = f"{_USED}{provider.id}:{_hash(identity.assertion_id)}"
        if not store.set(used, "1", nx=True, ex=lifetime):
            raise saml.SamlError("This assertion was used before")
        ticket = secrets.token_urlsafe(32)
        store.setex(_TICKET + ticket, TICKET_SECONDS, json.dumps(
            {"provider": provider.id, "browser": started["browser"], "identity": asdict(identity)}))
    except saml.SamlError as e:
        log.warning("SAML answer from provider %s refused: %s", provider.id, _reason(e))
        return _back("saml_refused")
    except Exception:
        log.exception("SAML answer from provider %s could not be handled", provider.id)
        return _back("saml_unavailable")
    return RedirectResponse(url=f"{saml.ROUTES}/finish?ticket={ticket}", status_code=303,
                            headers={"Cache-Control": "no-store"})


@router.get("/finish")
async def saml_finish(request: Request, ticket: str = ""):
    """Open the session, in the browser that started the sign-in."""
    store = _redis()
    if not store:
        return _back("saml_unavailable")
    try:
        done = _take(store, _TICKET + ticket) if re.fullmatch(r"[\w-]{43}", ticket) else None
        if not done:
            return _back("saml_expired")
        if not hmac.compare_digest(_hash(request.cookies.get(COOKIE, "")), done["browser"]):
            log.warning("SAML sign-in finished in another browser, or at another address, than it was started in")
            return _back("saml_browser")
        provider = _provider(done["provider"])
        service = _service()
        user = service.process_saml_identity(provider, saml.SamlIdentity(**done["identity"]))
        client = request.client.host if request.client else ""
        tokens = service._issue_login(user, client, request.headers.get("user-agent", ""), "saml")
    except HTTPException:
        raise
    except ValueError as e:
        log.warning("SAML sign-in refused: %s", _reason(e))
        return _back("saml_account")
    except Exception:
        log.exception("SAML sign-in could not be finished")
        return _back("saml_unavailable")
    # In the fragment, which browsers do not send to servers (as the OpenID Connect sign-in does)
    response = RedirectResponse(url=f"/#access_token={tokens['access_token']}&refresh_token={tokens['refresh_token']}",
                                status_code=303, headers={"Cache-Control": "no-store"})
    response.delete_cookie(COOKIE, path=saml.ROUTES)
    return response


@router.get("/metadata/{provider_id}")
async def saml_metadata(provider_id: str):
    """This SpiderFoot's SAML metadata, to import at the provider. Works before the provider is turned on; holds no secrets."""
    provider = _service().get_sso_provider(provider_id)
    if not provider or provider.protocol != "saml":
        raise HTTPException(status_code=404, detail="Provider not found")
    try:
        return Response(content=saml.metadata(provider), media_type="application/samlmetadata+xml")
    except Exception as e:
        log.warning("SAML metadata for provider %s: %s", provider_id, e)
        raise HTTPException(status_code=409, detail="The provider's settings are not complete") from e
