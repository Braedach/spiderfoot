"""Notifications: where messages go, which events send one, and what was sent.

Reading needs ``notification:read`` and everything else ``notification:write`` (``auth/route_policy.py``). Secrets are
never returned: a destination lists the names of the secrets it has.

What decides where SpiderFoot connects inside the network is the administrator's: the mail server (``/config/mail-server``)
and sending to private addresses.
"""
from __future__ import annotations

from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from spiderfoot.auth.rbac import has_permission
from spiderfoot.notifications import destinations, engine, store

from ..dependencies import SafeId, get_api_key

router = APIRouter(prefix="/notifications", tags=["notifications"], dependencies=[Depends(get_api_key)])
mail_router = APIRouter(prefix="/config/mail-server", tags=["configuration"], dependencies=[Depends(get_api_key)])

MAX_ITEMS = 100             # destinations, and rules


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class DestinationCreate(_Body):
    name: str = Field(..., min_length=1, max_length=100)
    kind: str
    enabled: bool = True
    values: dict[str, Any] = Field(default_factory=dict, description="The fields that GET /notifications/kinds lists for this kind")


class DestinationUpdate(_Body):
    name: str | None = Field(None, min_length=1, max_length=100)
    enabled: bool | None = None
    values: dict[str, Any] | None = Field(None, description="All fields. A secret that is left out keeps its saved value")


class RuleBody(_Body):
    name: str = Field(..., min_length=1, max_length=100)
    enabled: bool = True
    events: list[str] = Field(..., min_length=1)
    min_risk: Literal["", "HIGH", "MEDIUM", "LOW", "INFO"] = Field(
        "", description="Only for scan.finished: correlations at this risk level or higher")
    only_new: bool = Field(False, description="Only for scan.finished: count what the previous scan of the target did not find")
    targets: list[str] = Field(default_factory=list, max_length=100, description="Empty for every target. A domain covers its subdomains")
    destinations: list[str] = Field(..., min_length=1)

    @field_validator("events")
    @classmethod
    def _known_events(cls, v: list[str]) -> list[str]:
        unknown = [e for e in v if e not in engine.EVENTS]
        if unknown:
            raise ValueError(f"Unknown event: {', '.join(unknown)}")
        return list(dict.fromkeys(v))

    @field_validator("targets")
    @classmethod
    def _targets(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(t.strip() for t in v if t.strip()))


class SettingsBody(_Body):
    public_url: str = Field("", max_length=500, description="Address of this SpiderFoot, for the links in messages")
    only_if_unset: bool = False

    @field_validator("public_url")
    @classmethod
    def _web_address(cls, v: str) -> str:
        parts = urlsplit(v)
        if v and (parts.scheme not in ("http", "https") or not parts.hostname or parts.username or
                  any(c in v for c in " <>|\"\\")):
            raise ValueError("must be a web address such as https://spiderfoot.example.com")
        return f"{parts.scheme}://{parts.netloc}{parts.path}".rstrip("/") if v else ""


def _found(item: dict[str, Any] | None, what: str) -> dict[str, Any]:
    if item is None:
        raise HTTPException(404, f"{what} not found")
    return item


def _shown(d: dict[str, Any]) -> dict[str, Any]:
    secrets = store.read_secrets(d)
    return {**{k: d[k] for k in ("id", "name", "kind", "enabled", "created", "last_ok", "last_error", "last_error_at")},
            "values": d["settings"], "secrets_set": sorted(secrets or {}), "unreadable": secrets is None,
            "points_to": "" if secrets is None else destinations.describe(d["kind"], d["settings"], secrets)}


def _checked(kind: str, values: dict[str, Any], saved: dict[str, str] | None = None) -> tuple[dict, dict]:
    try:
        return destinations.clean(kind, values, saved)
    except destinations.Invalid as e:
        raise HTTPException(422, str(e)) from None


def _check_private(request: Request, settings: dict, secrets: dict, saved: tuple[dict, dict | None] | None = None) -> None:
    """Only an administrator lets messages go to a private address, or changes where such a destination sends."""
    user = getattr(request.state, "user", None)         # nobody when sign-in is switched off
    if settings.get("private_network") and (settings, secrets) != saved and user is not None and \
            not has_permission(user.role, "config:write"):
        raise HTTPException(403, "Only an administrator can set up messages to an address on your own network")


# The handlers are plain functions: they wait for the database or a remote server, which FastAPI then does in a thread.

@router.get("/kinds")
def list_kinds() -> dict[str, Any]:
    """The kinds of destination with their form fields, and the events a rule can ask for."""
    return {"kinds": [{"id": k, **v} for k, v in destinations.KINDS.items()],
            "events": [{"id": k, **v} for k, v in engine.EVENTS.items()]}


@router.get("/feed")
def feed(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
    """The latest events, newest first, whether or not a rule sent them anywhere."""
    return {"events": store.list_events(limit)}


@router.get("/settings")
def get_settings() -> dict[str, Any]:
    """The address that links in messages open, and whether there is a mail server for email destinations."""
    return {"public_url": store.get_setting("public_url"), "mail_server_set": store.get_mail_server() is not None}


@router.put("/settings")
def put_settings(body: SettingsBody) -> dict[str, Any]:
    if not (body.only_if_unset and store.get_setting("public_url")):
        store.set_setting("public_url", body.public_url)
    return get_settings()


# ---- destinations

@router.get("/destinations")
def list_destinations() -> dict[str, Any]:
    return {"destinations": [_shown(d) for d in store.list_destinations()]}


@router.post("/destinations", status_code=201)
def create_destination(request: Request, body: DestinationCreate) -> dict[str, Any]:
    settings, secrets = _checked(body.kind, body.values)
    _check_private(request, settings, secrets)
    if len(store.list_destinations()) >= MAX_ITEMS:
        raise HTTPException(409, f"There can be at most {MAX_ITEMS} destinations")
    destination_id = store.add_destination(body.name, body.kind, body.enabled, settings, secrets)
    return _shown(_found(store.get_destination(destination_id), "Destination"))


@router.patch("/destinations/{destination_id}")
def update_destination(request: Request, destination_id: SafeId, body: DestinationUpdate) -> dict[str, Any]:
    d = _found(store.get_destination(destination_id), "Destination")
    enabled = d["enabled"] if body.enabled is None else body.enabled
    if body.values is None and body.name is None:
        store.set_destination_enabled(destination_id, enabled)
    else:
        saved = store.read_secrets(d)
        if saved is None and body.values is None:
            raise HTTPException(409, "The saved address or password can no longer be read: enter it again")
        settings, secrets = (d["settings"], saved) if body.values is None else _checked(d["kind"], body.values, saved)
        _check_private(request, settings, secrets or {}, (d["settings"], saved))
        store.update_destination(destination_id, body.name or d["name"], enabled, settings, secrets or {})
    return _shown(_found(store.get_destination(destination_id), "Destination"))


@router.delete("/destinations/{destination_id}", status_code=204)
def delete_destination(destination_id: SafeId) -> None:
    _found(store.get_destination(destination_id), "Destination")
    store.delete_destination(destination_id)


@router.post("/destinations/{destination_id}/test")
def test_destination(destination_id: SafeId) -> dict[str, Any]:
    """Send a test message now and say how it went."""
    error = engine.send_test(_found(store.get_destination(destination_id), "Destination"))
    return {"ok": not error, "error": error}


# ---- rules

def _rule_values(body: RuleBody) -> dict[str, Any]:
    known = {d["id"] for d in store.list_destinations()}
    wanted = list(dict.fromkeys(body.destinations))
    if not set(wanted) <= known:
        raise HTTPException(422, "A destination of this rule no longer exists")
    return {**body.model_dump(), "destinations": wanted}


@router.get("/rules")
def list_rules() -> dict[str, Any]:
    return {"rules": store.list_rules()}


@router.post("/rules", status_code=201)
def create_rule(body: RuleBody) -> dict[str, Any]:
    if len(store.list_rules()) >= MAX_ITEMS:
        raise HTTPException(409, f"There can be at most {MAX_ITEMS} rules")
    return _found(store.get_rule(store.save_rule(_rule_values(body))), "Rule")


@router.put("/rules/{rule_id}")
def replace_rule(rule_id: SafeId, body: RuleBody) -> dict[str, Any]:
    _found(store.get_rule(rule_id), "Rule")
    store.save_rule(_rule_values(body), rule_id)
    return _found(store.get_rule(rule_id), "Rule")


@router.delete("/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: SafeId) -> None:
    _found(store.get_rule(rule_id), "Rule")
    store.delete_rule(rule_id)


# ---- what was sent

@router.get("/deliveries")
def list_deliveries(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                    status: Literal["", "waiting", "sent", "failed"] = "", destination: str = "") -> dict[str, Any]:
    """Messages of the last 30 days, newest first."""
    rows, total = store.list_deliveries(limit, offset, status, destination)
    return {"deliveries": rows, "total": total}


@router.post("/deliveries/{delivery_id}/retry")
def retry_delivery(delivery_id: SafeId) -> dict[str, bool]:
    """Queue a message that failed again."""
    if not store.retry_delivery(delivery_id):
        raise HTTPException(409, "Only a message that failed can be sent again")
    return {"queued": True}


# ---- the mail server, a global setting

class MailServerBody(_Body):
    values: dict[str, Any] = Field(..., description="The fields that GET lists. A password that is left out keeps its saved value")


class MailTestBody(_Body):
    to: str = Field(..., max_length=2000)


@mail_router.get("")
def get_mail_server() -> dict[str, Any]:
    """The mail server for email notifications, with its form fields. The password is never returned."""
    server = store.get_mail_server()
    secrets = server["secrets"] if server else {}
    return {"set": server is not None, "values": server["settings"] if server else {}, "secrets_set": sorted(secrets or {}),
            "unreadable": secrets is None, "fields": destinations.MAIL_FIELDS}


@mail_router.put("")
def put_mail_server(body: MailServerBody) -> dict[str, Any]:
    server = store.get_mail_server()
    try:
        settings, secrets = destinations.clean_mail_server(body.values, server["secrets"] if server else None)
    except destinations.Invalid as e:
        raise HTTPException(422, str(e)) from None
    store.set_mail_server(settings, secrets)
    return get_mail_server()


@mail_router.delete("", status_code=204)
def delete_mail_server() -> None:
    store.delete_mail_server()


@mail_router.post("/test")
def test_mail_server(body: MailTestBody) -> dict[str, Any]:
    """Send a test message through the saved mail server and say how it went."""
    try:
        destinations.check_recipients(body.to)
    except destinations.Invalid as e:
        raise HTTPException(422, str(e)) from None
    error = engine.send_test({"kind": "email", "name": body.to, "settings": {"to": body.to}})
    return {"ok": not error, "error": error}
