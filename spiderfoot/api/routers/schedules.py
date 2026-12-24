# -*- coding: utf-8 -*-
"""
Scan Schedule router — Manage recurring scan schedules.

Provides REST endpoints for creating, listing, updating, and deleting
recurring scan schedules. ``spiderfoot/scan/schedules.py`` keeps them and starts the scans.

Endpoints:
  GET    /api/v1/schedules         - List all schedules
  POST   /api/v1/schedules         - Create a new schedule
  GET    /api/v1/schedules/{id}    - Get schedule details
  PUT    /api/v1/schedules/{id}    - Update a schedule
  DELETE /api/v1/schedules/{id}    - Delete a schedule
  POST   /api/v1/schedules/{id}/trigger - Manually trigger a scheduled scan
"""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from spiderfoot.scan import schedules

from ..dependencies import get_api_key, SafeId

log = logging.getLogger("spiderfoot.api.schedules")

router = APIRouter(prefix="/schedules", tags=["schedules"])

api_key_dep = Depends(get_api_key)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class ScheduleCreateRequest(BaseModel):
    """Request body for creating a recurring scan schedule."""
    name: str = Field(..., min_length=1, max_length=200, description="Schedule name")
    target: str = Field(..., description="Scan target")
    profile: str | None = Field(None, description="Scan profile to run (empty: every module that does not probe the target)")
    scope: Literal["external", "internal"] = Field("external", description="Internal: the target is on this network")
    engine: str | None = Field(None, description="Scan engine file to use instead of a profile")
    modules: list[str] | None = Field(None, description="Module list to use instead of a profile")
    interval_hours: float = Field(24.0, ge=0.25, le=8760, description="Run every N hours")
    enabled: bool = Field(True, description="Whether the schedule is active")
    description: str = ""
    tags: list[str] = []
    notify_on_change: bool = Field(True, description="Kept with the schedule, but has no effect: notification rules decide which scans send a message")
    max_runs: int = Field(0, ge=0, description="Max runs (0 = unlimited)")


class ScheduleUpdateRequest(BaseModel):
    """Request body for updating a schedule — all fields optional."""
    name: str | None = Field(None, min_length=1, max_length=200, description="Schedule name")
    target: str | None = Field(None, description="Scan target")
    profile: str | None = Field(None, description="Scan profile to run (empty: every module that does not probe the target)")
    scope: Literal["external", "internal"] | None = Field(None, description="Internal: the target is on this network")
    engine: str | None = Field(None, description="Scan engine file to use instead of a profile")
    modules: list[str] | None = Field(None, description="Module list to use instead of a profile")
    interval_hours: float | None = Field(None, ge=0.25, le=8760, description="Run every N hours")
    enabled: bool | None = Field(None, description="Whether the schedule is active")
    description: str | None = Field(None)
    tags: list[str] | None = Field(None)
    notify_on_change: bool | None = Field(None, description="Kept with the schedule, but has no effect: notification rules decide which scans send a message")
    max_runs: int | None = Field(None, ge=0, description="Max runs (0 = unlimited)")


class ScheduleResponse(BaseModel):
    """Schedule detail response."""
    id: str
    name: str
    target: str
    profile: str | None = None
    scope: str = "external"
    engine: str | None = None
    modules: list[str] | None = None
    interval_hours: float
    enabled: bool
    description: str = ""
    tags: list[str] = []
    notify_on_change: bool = True
    max_runs: int = 0
    runs_completed: int = 0
    last_run_at: float | None = None
    next_run_at: float | None = None
    last_scan_id: str | None = None
    last_error: str = ""
    created_at: float = 0


class ScheduleListResponse(BaseModel):
    schedules: list[ScheduleResponse]
    total: int


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


def _check(schedule: dict[str, Any]) -> None:
    """Refuse a schedule whose scan could not start, while the person who made it is there to read why."""
    try:
        schedules.plan(schedule)
    except schedules.ScheduleError as e:
        raise HTTPException(status_code=422, detail=e.reason) from e


@router.get("", response_model=ScheduleListResponse)
async def list_schedules(
    api_key: str = api_key_dep,
) -> ScheduleListResponse:
    """List all scan schedules."""
    found = schedules.list_all()
    return ScheduleListResponse(schedules=[ScheduleResponse(**s) for s in found], total=len(found))


@router.post("", status_code=201, response_model=ScheduleResponse)
async def create_schedule(
    request: ScheduleCreateRequest,
    api_key: str = api_key_dep,
) -> ScheduleResponse:
    """Create a new recurring scan schedule."""
    schedule_id = str(uuid.uuid4())
    now = time.time()

    schedule_data = {
        "id": schedule_id,
        "name": request.name,
        "target": request.target,
        "profile": request.profile,
        "scope": request.scope,
        "engine": request.engine,
        "modules": request.modules,
        "interval_hours": request.interval_hours,
        "enabled": request.enabled,
        "description": request.description,
        "tags": request.tags,
        "notify_on_change": request.notify_on_change,
        "max_runs": request.max_runs,
        "runs_completed": 0,
        "last_run_at": None,
        "next_run_at": now + (request.interval_hours * 3600),
        "created_at": now,
    }

    _check(schedule_data)
    schedules.store(schedule_data)

    log.info("Created scan schedule '%s' for target '%s'", request.name, request.target)
    return ScheduleResponse(**schedule_data)


@router.get("/{schedule_id}", response_model=ScheduleResponse)
async def get_schedule(
    schedule_id: SafeId,
    api_key: str = api_key_dep,
) -> ScheduleResponse:
    """Get schedule details."""
    data = schedules.get(schedule_id)
    if not data:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return ScheduleResponse(**data)


@router.put("/{schedule_id}", response_model=ScheduleResponse)
@router.patch("/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    schedule_id: SafeId,
    request: ScheduleUpdateRequest,
    api_key: str = api_key_dep,
) -> ScheduleResponse:
    """Update an existing schedule (partial update — only supplied fields change)."""
    existing = schedules.get(schedule_id)
    if not existing:
        raise HTTPException(status_code=404, detail="Schedule not found")

    updates = request.model_dump(exclude_unset=True)
    schedule_data = {**existing, **updates}

    if updates.keys() & {"target", "profile", "scope", "engine", "modules"}:
        _check(schedule_data)
    # A new interval, or a schedule switched back on, counts from now
    if "interval_hours" in updates or (schedule_data["enabled"] and not existing["enabled"]):
        schedule_data["next_run_at"] = time.time() + (schedule_data["interval_hours"] * 3600)

    schedules.store(schedule_data)
    log.info("Updated scan schedule '%s'", schedule_id)
    return ScheduleResponse(**schedule_data)


@router.delete("/{schedule_id}", status_code=204)
async def delete_schedule(
    schedule_id: SafeId,
    api_key: str = api_key_dep,
) -> None:
    """Delete a schedule."""
    data = schedules.get(schedule_id)
    if not data:
        raise HTTPException(status_code=404, detail="Schedule not found")
    schedules.delete(schedule_id)
    log.info("Deleted scan schedule '%s'", schedule_id)


@router.post("/{schedule_id}/trigger", response_model=dict)
async def trigger_schedule(
    schedule_id: SafeId,
    api_key: str = api_key_dep,
) -> dict[str, Any]:
    """Manually trigger a scheduled scan immediately."""
    data = schedules.get(schedule_id)
    if not data:
        raise HTTPException(status_code=404, detail="Schedule not found")

    try:
        scan_id = schedules.start_scan(data)
    except schedules.ScheduleError as e:
        raise HTTPException(status_code=422, detail=e.reason) from e
    except Exception as e:
        log.exception("Failed to start the scan of schedule %s", schedule_id)
        raise HTTPException(status_code=500, detail="Failed to start the scan") from e
    return {"scan_id": scan_id, "message": "Scheduled scan started"}
