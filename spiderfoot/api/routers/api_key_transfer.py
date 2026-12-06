"""Export and import the modules' API keys as one passphrase-encrypted file (administrators only).

POST /api/v1/settings/api-keys/export   {passphrase}                                -> the encrypted file
POST /api/v1/settings/api-keys/import   {bundle, passphrase, apply, overwrite}      -> what it would do / what it did

An import only ever sets credential options of modules that exist here, adds keys that are blank, and replaces a key that
already has a value only when ``overwrite`` is set. It never deletes. Values are not returned or logged.
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..api_key_bundle import BundleError, MAX_BUNDLE_BYTES, collect, decrypt, encrypt, plan
from ..dependencies import get_api_key, get_app_config

log = logging.getLogger("spiderfoot.api.api_key_transfer")


def require_admin(request: Request) -> None:
    user = getattr(request.state, "user", None)
    role = getattr(getattr(user, "role", None), "value", getattr(user, "role", None))
    if role != "admin":
        raise HTTPException(status_code=403, detail="Administrator access required")


router = APIRouter(dependencies=[Depends(get_api_key), Depends(require_admin)])


class ExportRequest(BaseModel):
    passphrase: str = Field(..., min_length=1, max_length=256)


class ImportRequest(BaseModel):
    bundle: dict[str, Any]
    passphrase: str = Field(..., min_length=1, max_length=256)
    apply: bool = Field(False, description="False = preview only")
    overwrite: bool = Field(False, description="Replace a key that already has a value")


def _modules() -> dict:
    return get_app_config().get_config().get("__modules__", {})


@router.post("/settings/api-keys/export", summary="Export the modules' API keys as an encrypted file")
def export_keys(body: ExportRequest):
    items = collect(_modules())
    try:
        bundle = encrypt(items, body.passphrase)
    except BundleError as e:
        raise HTTPException(status_code=422, detail=e.public_message) from e
    log.info("api_keys.exported count=%d", len(items))
    return {"bundle": bundle, "count": len(items)}


@router.post("/settings/api-keys/import", summary="Preview or apply an API key file")
def import_keys(body: ImportRequest):
    import json
    if len(json.dumps(body.bundle)) > MAX_BUNDLE_BYTES:
        raise HTTPException(status_code=413, detail="The file is too large.")
    try:
        items = decrypt(body.bundle, body.passphrase)
    except BundleError as e:
        raise HTTPException(status_code=422, detail=e.public_message) from e

    modules = _modules()
    steps = plan(items, modules, body.overwrite)
    counts: dict[str, int] = {}
    for s in steps:
        counts[s["action"]] = counts.get(s["action"], 0) + 1

    applied = 0
    if body.apply:
        values = {(i["module"], i["option"]): i["value"] for i in items}
        by_module: dict[str, dict[str, str]] = {}
        for s in steps:
            if s["action"] in ("add", "overwrite"):
                by_module.setdefault(s["module"], {})[s["option"]] = values[(s["module"], s["option"])]
        config = get_app_config()
        for mod, opts in by_module.items():
            if config.set_module_options(mod, opts):
                applied += len(opts)
        log.info("api_keys.imported applied=%d counts=%s", applied, counts)
    return {"applied": applied if body.apply else 0, "dry_run": not body.apply, "counts": counts, "items": steps}
