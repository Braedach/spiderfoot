"""Watched domains: add, look at, check now, remove. The checks themselves are in ``spiderfoot.scan.subdomain_monitor``."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from spiderfoot.scan import subdomain_monitor as monitor

from ..dependencies import get_api_key

router = APIRouter(prefix="/monitor", tags=["monitoring"], dependencies=[Depends(get_api_key)])

MAX_DOMAINS = 200


class DomainCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str = Field(..., min_length=1, max_length=253)
    interval_hours: float = Field(24, ge=1, le=720)


class DomainUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    interval_hours: float | None = Field(None, ge=1, le=720)


def _watched(domain: str) -> dict[str, Any]:
    row = monitor.get_domain(domain.strip().rstrip(".").lower())
    if row is None:
        raise HTTPException(404, "This domain is not watched")
    return row


# Plain functions: they wait for the database, which FastAPI then does in a thread.

@router.get("/domains")
def list_domains() -> dict[str, Any]:
    return {"domains": monitor.list_domains()}


@router.post("/domains", status_code=201)
def add_domain(body: DomainCreate) -> dict[str, Any]:
    """Watch a domain. Its first check starts at once and only notes what is there."""
    domain = monitor.normalise(body.domain)
    if domain is None:
        raise HTTPException(422, "Enter a domain name, such as example.com")
    if len(monitor.list_domains()) >= MAX_DOMAINS:
        raise HTTPException(409, f"At most {MAX_DOMAINS} domains can be watched")
    if not monitor.add_domain(domain, body.interval_hours):
        raise HTTPException(409, f"{domain} is watched already")
    monitor.start_check(domain)
    return _watched(domain)


@router.get("/changes")
def list_all_changes(limit: int = Query(100, ge=1, le=1000)) -> dict[str, Any]:
    """The latest changes of every watched domain, newest first."""
    return {"changes": monitor.list_changes(limit=limit)}


@router.get("/domains/{domain}")
def get_domain(domain: str) -> dict[str, Any]:
    """One domain with its hosts and its latest changes."""
    row = _watched(domain)
    return {**row, "host_list": monitor.list_hosts(row["domain"]), "changes": monitor.list_changes(row["domain"], 200)}


@router.patch("/domains/{domain}")
def update_domain(domain: str, body: DomainUpdate) -> dict[str, Any]:
    name = _watched(domain)["domain"]
    monitor.update_domain(name, body.enabled, body.interval_hours)
    return _watched(name)


@router.delete("/domains/{domain}", status_code=204)
def remove_domain(domain: str) -> None:
    """Stop watching a domain, and delete its hosts and changes."""
    monitor.remove_domain(_watched(domain)["domain"])


@router.post("/domains/{domain}/check", status_code=202)
def check_now(domain: str) -> dict[str, Any]:
    name = _watched(domain)["domain"]
    if not monitor.start_check(name):
        raise HTTPException(409, "A check of this domain is under way")
    return _watched(name)
