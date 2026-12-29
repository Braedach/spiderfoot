"""Settings > Network Tuning: GET /api/v1/tuning/status, what the scan worker found and how it slowed down lately."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from spiderfoot import tuning

from ..dependencies import get_api_key

router = APIRouter()


@router.get("/tuning/status", summary="Scan worker capacity and recent slowdowns")
def tuning_status(api_key: str = Depends(get_api_key)) -> dict:
    return tuning.status()
