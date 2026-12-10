from __future__ import annotations

"""FastAPI router for workspace management, target handling, and multi-scan operations."""

from typing import Literal

from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException, Body, Request, UploadFile, File
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
import ipaddress
import json
import re
from io import BytesIO
from spiderfoot.workspace import SpiderFootWorkspace
from spiderfoot import SpiderFootHelpers
from ..dependencies import get_app_config, get_api_key, optional_auth, safe_filename, SafeId, get_scan_service
from ..models import WorkspaceRequest, TargetRequest
from ..pagination import PaginationParams, paginate
from ..schemas import (
    WorkspaceCreateResponse, WorkspaceDetailResponse,
)
import logging

router = APIRouter()
log = logging.getLogger(__name__)

api_key_dep = Depends(get_api_key)
optional_auth_dep = Depends(optional_auth)

metadata_body = Body(...)

MAX_LAUNCH_TARGETS = 20


class WorkspaceLaunchRequest(BaseModel):
    """Which of a workspace's targets to scan. Each runs the search built for its type, as New Scan does."""

    target_ids: list[str] = Field(..., description="Target IDs of this workspace to scan", max_length=MAX_LAUNCH_TARGETS)
    scope: Literal["external", "internal"] = Field("external", description="Where the targets are (as on New Scan)")
    authorised_to_test: bool | None = Field(
        None, description="Required (true) when any of the searches runs a module that tests the target actively.")


def _normalise_target(value: str, target_type: str) -> tuple[str, str] | None:
    """The value and type to store for a target, or None when the value is not of that type.

    A username or an AS number is not recognisable from the bare text (``jdoe`` reads as a host name, ``AS13335`` too),
    so those are checked against the type the person chose.
    """
    v = (value or "").strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        v = v[1:-1].strip()
    if not v or len(v) > 1024 or '"' in v:
        return None
    if target_type == "USERNAME":
        v = v.removeprefix("@")
        return (v, target_type) if re.fullmatch(r"[^\s@/\\]{1,100}", v) else None
    if target_type == "HUMAN_NAME":
        ok = len(v) <= 100 and any(c.isalpha() for c in v) and not re.search(r"[\d@/\\:]", v)
        return (v, target_type) if ok else None
    if target_type == "BGP_AS_OWNER":
        m = re.fullmatch(r"(?i)(?:AS)?(\d{1,10})", v)
        return (m.group(1), target_type) if m else None
    if target_type == "IPV6_ADDRESS":
        try:
            return (v, target_type) if ipaddress.ip_address(v).version == 6 else None
        except ValueError:
            return None
    if target_type in ("NETBLOCK_OWNER", "NETBLOCKV6_OWNER"):
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            return None
        return (v, "NETBLOCKV6_OWNER" if net.version == 6 else "NETBLOCK_OWNER") if "/" in v else None
    return (v, target_type) if SpiderFootHelpers.targetTypeFromString(v) == target_type else None


def _scan_target(target: dict) -> str:
    """A workspace target written the way a scan takes it (a name or username goes in quote marks)."""
    value = str(target.get("value") or "").strip()
    if target.get("type") in ("HUMAN_NAME", "USERNAME"):
        return '"' + value.strip('"') + '"'
    return value


def _launch_plan(workspace, scope: str) -> list[dict]:
    """For each target: the search a launch would run, how many modules, and which of them test the target actively."""
    from spiderfoot.scan.scan_profile import apply_reach_rule, get_profile_manager, search_type_for_target_type
    from .scan import _configured_modules, _get_all_modules_dict, invasive_modules

    sf_config = get_app_config().get_config()
    all_modules, configured = _get_all_modules_dict(), _configured_modules()
    plan = []
    for t in workspace.get_targets():
        item = {"target_id": t["target_id"], "value": t["value"], "type": t["type"], "search": None, "profile": None,
                "module_count": 0, "invasive_modules": [], "requires_authorisation": False}
        search = search_type_for_target_type(t["type"])
        profile = get_profile_manager().get(search["profile"]) if search else None
        if profile:
            modules = profile.resolve_modules(all_modules, configured)
            modules, _ = apply_reach_rule(sf_config.get("__modules__") or {}, modules, scope == "internal")
            invasive = invasive_modules(modules)
            item.update(search=search["label"], profile=profile.name, module_count=len(modules),
                        invasive_modules=invasive,
                        requires_authorisation=bool(invasive) or bool(getattr(profile, "requires_authorisation", False)))
        plan.append(item)
    return plan


@router.get("/workspaces")
async def list_workspaces(
    params: PaginationParams = Depends(),
    api_key: str = optional_auth_dep,
) -> dict:
    """List all workspaces with pagination support."""
    try:
        config = get_app_config()
        workspaces = SpiderFootWorkspace.list_workspaces(config.get_config())
        return paginate(workspaces, params)
    except Exception as e:
        log.error("Failed to list workspaces: %s", e)
        raise HTTPException(status_code=500, detail="Failed to list workspaces") from e


@router.post("/workspaces", status_code=201, response_model=WorkspaceCreateResponse)
async def create_workspace(workspace_request: WorkspaceRequest, api_key: str = api_key_dep) -> WorkspaceCreateResponse:
    """Create a new workspace with the given name and description."""
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), name=workspace_request.name)
        workspace.description = workspace_request.description
        workspace.save_workspace()
        return WorkspaceCreateResponse(
            workspace_id=workspace.workspace_id,
            name=workspace.name,
            description=workspace.description or "",
            created_time=workspace.created_time,
        )
    except Exception as e:
        log.error("Failed to create workspace: %s", e)
        raise HTTPException(status_code=500, detail="Failed to create workspace") from e


@router.get("/workspaces/{workspace_id}", response_model=WorkspaceDetailResponse)
async def get_workspace(workspace_id: SafeId, api_key: str = optional_auth_dep) -> dict:
    """Retrieve workspace details including targets, scans, and metadata."""
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        return {
            "workspace_id": workspace.workspace_id,
            "name": workspace.name,
            "description": workspace.description,
            "created_time": workspace.created_time,
            "modified_time": workspace.modified_time,
            "targets": workspace.get_targets(),
            "scans": workspace.get_scans(),
            "metadata": workspace.metadata
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to get workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to get workspace") from e


@router.put("/workspaces/{workspace_id}")
async def update_workspace(
    workspace_id: SafeId,
    name: str | None = None,
    description: str | None = None,
    api_key: str = api_key_dep,
) -> dict:
    """
    Update workspace details (name, description).

    Args:
        workspace_id (str): Workspace ID.
        name (str | None): New workspace name.
        description (str | None): New workspace description.
        api_key (str): API key for authentication.

    Returns:
        dict: Success message.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        if name is not None:
            workspace.name = name
        if description is not None:
            workspace.description = description
        workspace.save_workspace()
        return {"success": True, "message": "Workspace updated successfully"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to update workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to update workspace") from e


@router.get("/workspaces/{workspace_id}/summary")
async def get_workspace_summary(workspace_id: SafeId, api_key: str = optional_auth_dep) -> dict:
    """
    Get workspace summary.

    Args:
        workspace_id (str): Workspace ID.
        api_key (str): API key for authentication.

    Returns:
        dict: Workspace summary.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        summary = workspace.get_workspace_summary()
        return {"success": True, "summary": summary}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to get workspace summary for %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to get workspace summary") from e


@router.delete("/workspaces/{workspace_id}")
async def delete_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """Delete a workspace by its ID."""
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        workspace.delete_workspace()
        return {"message": "Workspace deleted successfully"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to delete workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to delete workspace") from e


@router.post("/workspaces/{workspace_id}/targets", status_code=201)
async def add_target(workspace_id: SafeId, target_request: TargetRequest, api_key: str = api_key_dep) -> dict:
    """Add a validated target to the specified workspace."""
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        normalised = _normalise_target(target_request.target, target_request.target_type)
        if not normalised:
            raise HTTPException(status_code=422, detail=f"'{target_request.target}' is not a valid "
                                                        f"{target_request.target_type} target")
        value, target_type = normalised
        existing = workspace.find_target(value)
        if existing:
            return {"target_id": existing["target_id"], "message": "Target already in workspace"}
        target_id = workspace.add_target(value, target_type, target_request.metadata)
        return {
            "target_id": target_id,
            "message": "Target added successfully"
        }
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to add target to workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to add target") from e


@router.get("/workspaces/{workspace_id}/targets")
async def list_targets(
    workspace_id: SafeId,
    params: PaginationParams = Depends(),
    api_key: str = optional_auth_dep,
) -> dict:
    """List all targets in a workspace with pagination support."""
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        targets = workspace.get_targets()
        return paginate(targets, params)
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to list targets for workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to list targets") from e


@router.delete("/workspaces/{workspace_id}/targets/{target_id}")
async def remove_target(workspace_id: SafeId, target_id: str, api_key: str = api_key_dep) -> dict:
    """Remove a target from the specified workspace."""
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        success = workspace.remove_target(target_id)
        if not success:
            raise HTTPException(status_code=404, detail="Target not found")
        return {"message": "Target removed successfully"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except HTTPException:
        raise
    except Exception as e:
        log.error("Failed to remove target %s from workspace %s: %s", target_id, workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to remove target") from e


@router.get("/workspaces/{workspace_id}/launch-plan")
def get_launch_plan(workspace_id: SafeId, scope: Literal["external", "internal"] = "external",
                    api_key: str = optional_auth_dep) -> dict:
    """What launching a scan of each target would run."""
    try:
        workspace = SpiderFootWorkspace(get_app_config().get_config(), workspace_id)
        return {"targets": _launch_plan(workspace, scope), "max_targets": MAX_LAUNCH_TARGETS}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to plan a launch for workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to plan the launch") from e


@router.post("/workspaces/{workspace_id}/multi-scan")
async def start_multi_scan(
    workspace_id: SafeId,
    launch: WorkspaceLaunchRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    api_key: str = api_key_dep,
    svc=Depends(get_scan_service),
) -> dict:
    """Start one scan for each chosen target and add it to the workspace.

    Each scan is created exactly as New Scan creates it (the search for the target's type, its profile settings, the
    scope and the authorisation check). Nothing starts unless every chosen target can be scanned.
    """
    from .scan import ScanRequest, create_scan

    try:
        workspace = SpiderFootWorkspace(get_app_config().get_config(), workspace_id)
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    chosen_ids = list(dict.fromkeys(launch.target_ids))
    if not chosen_ids:
        raise HTTPException(status_code=400, detail="Choose at least one target to scan")
    plan = {p["target_id"]: p for p in _launch_plan(workspace, launch.scope)}
    unknown = [i for i in chosen_ids if i not in plan]
    if unknown:
        raise HTTPException(status_code=422, detail="Not a target of this workspace: " + ", ".join(unknown))
    chosen = [plan[i] for i in chosen_ids]
    no_search = [p["value"] for p in chosen if not p["profile"]]
    if no_search:
        raise HTTPException(status_code=422, detail="There is no search for this kind of target: " + ", ".join(no_search))
    active = [p["value"] for p in chosen if p["requires_authorisation"]]
    if active and launch.authorised_to_test is not True:
        raise HTTPException(status_code=422, detail="These searches test the target actively: " + ", ".join(active) +
                                                    ". Confirm that you are authorised to test them "
                                                    "(authorised_to_test = true).")

    workspace.auto_correlate = False        # the new scans have no results yet
    targets = {t["target_id"]: t for t in workspace.get_targets()}
    started, failed = [], []
    for p in chosen:
        target = targets[p["target_id"]]
        try:
            scan = await create_scan(request, ScanRequest(
                name=f"{workspace.name}: {p['value']}"[:256], target=_scan_target(target), profile=p["profile"],
                scope=launch.scope, authorised_to_test=True if p["requires_authorisation"] else None,
            ), background_tasks, api_key, svc)
        except HTTPException as e:
            failed.append({"target_id": p["target_id"], "value": p["value"], "error": str(e.detail)})
            continue
        entry = {"target_id": p["target_id"], "value": p["value"], "scan_id": scan.id}
        try:
            workspace.add_scan(scan.id, p["target_id"], {"launched_from_workspace": True})
        except Exception as e:
            log.error("Scan %s started but could not be added to workspace %s: %s", scan.id, workspace_id, e)
            entry["warning"] = "Started, but not added to the workspace: link it from the Scans tab"
        started.append(entry)
    return {"started": started, "failed": failed,
            "message": f"{len(started)} scan(s) started" + (f", {len(failed)} could not start" if failed else "")}


@router.delete("/workspaces/{workspace_id}/scans/{scan_id}")
async def remove_scan_from_workspace(workspace_id: SafeId, scan_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Remove a scan from a workspace.

    Args:
        workspace_id (str): Workspace ID.
        scan_id (str): Scan ID.
        api_key (str): API key for authentication.

    Returns:
        dict: Success message.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        success = workspace.remove_scan(scan_id)
        if not success:
            raise HTTPException(status_code=404, detail="Scan not found in workspace")
        return {"message": "Scan removed from workspace successfully"}
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to remove scan %s from workspace %s: %s", scan_id, workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to remove scan from workspace") from e


@router.post("/workspaces/{workspace_id}/scans/{scan_id}")
async def link_scan_to_workspace(workspace_id: SafeId, scan_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Link an existing scan to a workspace for cross-scan correlation.

    Args:
        workspace_id (str): Workspace ID.
        scan_id (str): Scan ID to link.
        api_key (str): API key for authentication.

    Returns:
        dict: Success message.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        success = workspace.import_single_scan(scan_id)
        if not success:
            return {"message": "Scan already linked to workspace"}
        return {"message": "Scan linked to workspace successfully"}
    except LookupError as e:
        raise HTTPException(status_code=404, detail="Scan not found") from e
    except ValueError as e:
        log.warning("Workspace not found: %s", e)
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to link scan %s to workspace %s: %s", scan_id, workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to link scan to workspace") from e


@router.post("/workspaces/{workspace_id}/correlations/run")
async def run_workspace_correlations(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """Run the cross-scan correlation rules across the workspace's linked scans.

    The rules that compare scans with each other (``scope: workspace``) can not run inside one scan. They run here, over
    every linked scan, and their findings are stored on the workspace; no scan is changed. Linking, unlinking and
    deleting a scan do this automatically.
    """
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        findings = workspace.refresh_correlations()
        return {
            "message": f"Cross-scan correlation complete for workspace {workspace_id}",
            "scans": len(workspace.get_scan_ids()),
            "results": len(findings),
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Cross-scan correlation failed for workspace %s: %s", workspace_id, e, exc_info=True)
        raise HTTPException(status_code=500, detail="Cross-scan correlation failed") from e


@router.post("/workspaces/{workspace_id}/set-active")
async def set_active_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Set the active workspace for the current session/user.

    Args:
        workspace_id (str): Workspace ID.
        api_key (str): API key for authentication.

    Returns:
        dict: Success message.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        SpiderFootWorkspace(config.get_config(), workspace_id)
        return {"message": f"Workspace {workspace_id} set as active"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to set active workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to set active workspace") from e


@router.patch("/workspaces/{workspace_id}/metadata")
async def update_workspace_metadata(
    workspace_id: SafeId,
    metadata: dict = metadata_body,
    api_key: str = api_key_dep
) -> dict:
    """
    Update workspace metadata (key/value pairs).

    Args:
        workspace_id (str): Workspace ID.
        metadata (dict): Metadata to update.
        api_key (str): API key for authentication.

    Returns:
        dict: Success message and updated metadata.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        workspace = SpiderFootWorkspace(config.get_config(), workspace_id)
        if not isinstance(metadata, dict):
            raise HTTPException(status_code=422, detail="Metadata must be a dictionary")
        workspace.metadata.update(metadata)
        workspace.save_workspace()
        return {"success": True, "metadata": workspace.metadata}
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to update metadata for workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to update workspace metadata") from e


@router.post("/workspaces/{workspace_id}/clone", status_code=201)
async def clone_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Clone a workspace (name, description, metadata, and targets).

    Args:
        workspace_id (str): Workspace ID to clone.
        api_key (str): API key for authentication.

    Returns:
        dict: New workspace info.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        orig = SpiderFootWorkspace(config.get_config(), workspace_id)
        new_name = orig.name + " (Clone)"
        new_workspace = SpiderFootWorkspace(config.get_config(), name=new_name)
        new_workspace.description = orig.description
        new_workspace.metadata = dict(orig.metadata)
        new_workspace.save_workspace()
        # Clone targets
        for t in orig.get_targets():
            new_workspace.add_target(t['value'], t['type'], t.get('metadata', {}))
        return {
            "workspace_id": new_workspace.workspace_id,
            "name": new_workspace.name,
            "description": new_workspace.description,
            "created_time": new_workspace.created_time,
            "metadata": new_workspace.metadata,
            "message": "Workspace cloned successfully"
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to clone workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to clone workspace") from e


@router.get("/workspaces/{workspace_id}/export")
async def export_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> StreamingResponse:
    """
    Export a workspace as a downloadable JSON file: its details, targets and scans, with each scan's results.

    Importing the file on the same install links the scans again; the results are a record of what each scan found.

    Args:
        workspace_id (str): Workspace ID to export.
        api_key (str): API key for authentication.

    Returns:
        StreamingResponse: JSON file download.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        ws = SpiderFootWorkspace(config.get_config(), workspace_id)
        full = ws.export_data()
        export_data = {
            "format": 2,                                    # 1 (6.2.0 and earlier): details and targets only
            "workspace_id": ws.workspace_id,
            "name": ws.name,
            "description": ws.description,
            "created_time": ws.created_time,
            "modified_time": ws.modified_time,
            "metadata": ws.metadata,
            "targets": ws.get_targets(),
            "scans": full.get("scans", []),
            "scan_results": full.get("scan_results", {}),
        }
        file_bytes = BytesIO(json.dumps(export_data, ensure_ascii=False, indent=2).encode("utf-8"))
        file_bytes.seek(0)
        return StreamingResponse(
            file_bytes,
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename={safe_filename(f'workspace-{ws.workspace_id}.json')}",
                "Pragma": "no-cache"
            }
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to export workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to export workspace") from e


@router.post("/workspaces/import", status_code=201)
async def import_workspace(
    file: UploadFile = File(...),
    api_key: str = api_key_dep
) -> dict:
    """
    Import a workspace from a JSON file upload (a workspace export).

    Targets are added again. Each scan in the file that exists in this install's database is linked to the new
    workspace; the others are listed in ``scans_missing`` (a scan's results cannot be imported). An export from 6.2.0
    or earlier has no scans.

    Args:
        file (UploadFile): JSON file to import.
        api_key (str): API key for authentication.

    Returns:
        dict: New workspace info.

    Raises:
        HTTPException: On error.
    """
    try:
        content = await file.read()
        data = json.loads(content)
        config = get_app_config()
        name = data.get("name", "Imported Workspace")
        description = data.get("description", "")
        metadata = data.get("metadata", {})
        targets = data.get("targets", [])
        scan_ids = [s.get("scan_id") for s in data.get("scans") or [] if isinstance(s, dict)]
        if any(not isinstance(s, str) or not s or len(s) > 64 for s in scan_ids):
            raise ValueError("invalid scan id in the file")
        new_workspace = SpiderFootWorkspace(config.get_config(), name=name)
        new_workspace.description = description
        new_workspace.metadata = dict(metadata)
        new_workspace.save_workspace()
        for t in targets:
            new_workspace.add_target(t['value'], t['type'], t.get('metadata', {}))
        linked, missing = [], []
        for scan_id in dict.fromkeys(scan_ids):            # in order, each once
            try:
                new_workspace.import_single_scan(scan_id)
                linked.append(scan_id)
            except LookupError:
                missing.append(scan_id)
        return {
            "workspace_id": new_workspace.workspace_id,
            "name": new_workspace.name,
            "description": new_workspace.description,
            "created_time": new_workspace.created_time,
            "metadata": new_workspace.metadata,
            "scans_linked": linked,
            "scans_missing": missing,
            "message": "Workspace imported successfully"
        }
    except Exception as e:
        log.error("Failed to import workspace: %s", e)
        raise HTTPException(status_code=400, detail="Failed to import workspace") from e


@router.post("/workspaces/{workspace_id}/clear")
async def clear_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Remove all scans and targets from a workspace.

    Args:
        workspace_id (str): Workspace ID to clear.
        api_key (str): API key for authentication.

    Returns:
        dict: Success message.

    Raises:
        HTTPException: On error.
    """
    try:
        config = get_app_config()
        ws = SpiderFootWorkspace(config.get_config(), workspace_id)
        ws.auto_correlate = False
        # Remove all scans
        for scan_id in list(ws.get_scan_ids()):
            ws.remove_scan(scan_id)
        # Remove all targets
        for target in list(ws.get_targets()):
            ws.remove_target(target['target_id'])
        ws.correlations = []
        ws.save_workspace()
        return {"success": True, "message": "Workspace cleared (all scans and targets removed)"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to clear workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to clear workspace") from e


@router.post("/workspaces/{workspace_id}/archive")
async def archive_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Archive a workspace (set archived flag in metadata).
    """
    try:
        config = get_app_config()
        ws = SpiderFootWorkspace(config.get_config(), workspace_id)
        ws.metadata['archived'] = True
        ws.save_workspace()
        return {"success": True, "message": "Workspace archived"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to archive workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to archive workspace") from e


@router.post("/workspaces/{workspace_id}/unarchive")
async def unarchive_workspace(workspace_id: SafeId, api_key: str = api_key_dep) -> dict:
    """
    Unarchive a workspace (unset archived flag in metadata).
    """
    try:
        config = get_app_config()
        ws = SpiderFootWorkspace(config.get_config(), workspace_id)
        ws.metadata['archived'] = False
        ws.save_workspace()
        return {"success": True, "message": "Workspace unarchived"}
    except ValueError as e:
        raise HTTPException(status_code=404, detail="Workspace not found") from e
    except Exception as e:
        log.error("Failed to unarchive workspace %s: %s", workspace_id, e)
        raise HTTPException(status_code=500, detail="Failed to unarchive workspace") from e
