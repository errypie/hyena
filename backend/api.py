import asyncio
import json
import sqlite3
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from .diagnostics import MESSAGES
from .collector import LiveTrafficCollector
from .config import AppConfig, LLMConfig, RoleConfig, TargetConfig, TLSConfig, load_config_from_yaml_str
from .har_importer import parse_har_data
from .llm_agents import LLMAgentSuite, probe_all_llm_services
from .mitm_manager import (
    MitmCaRequest,
    MitmManager,
    MitmManagerError,
    MitmSettings,
    MitmStartRequest,
    MitmStopRequest,
)
from .rbac_engine import evaluate_deterministic, run_scan_pipeline
from .storage import Storage

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"

storage: Optional[Storage] = None
live_collector = LiveTrafficCollector()
mitm_manager = MitmManager(live_collector, settings_file=BASE_DIR / "data" / "mitm_settings.json")
_running_tasks: Dict[str, asyncio.Task] = {}
_stopping: Dict[str, str] = {}
# Retry only the terminal status write, never the work itself.
_pending_finishes: Dict[str, str] = {}


def get_store() -> Storage:
    global storage
    if storage is None:
        candidate = Storage(str(BASE_DIR / "data" / "hyena.db"))
        candidate.recover_interrupted()
        storage = candidate
    for scan_id, status in list(_pending_finishes.items()):
        storage.finish_active(scan_id, status)
        _pending_finishes.pop(scan_id, None)
    return storage


def task_done(scan_id, task, store):
    _running_tasks.pop(scan_id, None)
    reason = _stopping.pop(scan_id, None)
    # Consume escaped exceptions even when the pipeline failed before its own try block.
    if not task.cancelled():
        task.exception()
    status = reason or "failed"
    try:
        store.finish_active(scan_id, status)
    except (sqlite3.Error, OSError):
        _pending_finishes[scan_id] = status


@asynccontextmanager
async def lifespan(_app):
    try:
        get_store()
    except (OSError, sqlite3.Error):
        # Keep the diagnostic endpoint available if the database cannot open.
        pass
    try:
        yield
    finally:
        tasks = list(_running_tasks.items())
        for scan_id, task in tasks:
            if not task.done() and scan_id not in _stopping:
                _stopping[scan_id] = "interrupted"
                task.cancel()
        if tasks:
            await asyncio.gather(*(t for _, t in tasks), return_exceptions=True)


app = FastAPI(
    lifespan=lifespan,
    title="Hyena — API Discovery & RBAC Matrix Auditor",
    description="Multi-Role API Discovery, Contextual Fuzzing & Admin vs User Access Control Matrix (with gigacode-serve LLM integration)",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def api_error(http_status, code, **extra):
    return JSONResponse(status_code=http_status, content={"code": code, "detail": MESSAGES[code], **extra})


@app.exception_handler(MitmManagerError)
async def mitm_manager_failure(_request, exc: MitmManagerError):
    return JSONResponse(status_code=exc.http_status, content=exc.to_payload())


@app.exception_handler(StarletteHTTPException)
async def http_failure(_request, exc):
    code = exc.detail if isinstance(exc.detail, str) and exc.detail in MESSAGES else (
        "NOT_FOUND" if exc.status_code == 404 else "CONFIG_INVALID"
    )
    return api_error(exc.status_code, code)


@app.exception_handler(RequestValidationError)
async def validation_failure(_request, _exc):
    return api_error(422, "CONFIG_INVALID")


@app.exception_handler(sqlite3.Error)
@app.exception_handler(OSError)
async def database_failure(_request, _exc):
    return api_error(503, "DATABASE_UNAVAILABLE")


@app.exception_handler(Exception)
async def unexpected_failure(_request, _exc):
    return api_error(500, "INTERNAL_ERROR")


class StartScanRequest(BaseModel):
    config_yaml: Optional[str] = None
    config: Optional[Dict[str, Any]] = None
    # role_name -> raw HAR JSON string (uploaded from DevTools via Web UI)
    har_uploads: Optional[Dict[str, str]] = None
    use_collector: bool = False
    reuse_domain_endpoints: bool = False
    group_name: str = ""


class MergeScansRequest(BaseModel):
    scan_ids: Optional[List[str]] = None
    domain: Optional[str] = None
    group_name: Optional[str] = None
    target_name: Optional[str] = None
    target_group: Optional[str] = None
    delete_sources: bool = False


class ExtraRoleAuthInput(BaseModel):
    name: str
    privilege_level: Optional[int] = None
    cookies: str = ""
    headers: Dict[str, str] = {}


class UpdateScanMetaRequest(BaseModel):
    group_name: Optional[str] = None
    target_name: Optional[str] = None


class RenameGroupRequest(BaseModel):
    old_name: str
    new_name: str = ""


class DeleteGroupRequest(BaseModel):
    group_name: str


class CollectorIngestRequest(BaseModel):
    events: list = []
    role: Optional[str] = None


class CollectorStartScanRequest(BaseModel):
    target_name: str = "Live Proxy Scan"
    group_name: str = ""
    base_url: Optional[str] = None
    crawl_enabled: bool = False
    fuzzing_enabled: bool = True
    check_idor: bool = True
    reuse_domain_endpoints: bool = True
    include_unauth: bool = True
    llm_provider: str = "auto"
    extra_roles: Optional[List[ExtraRoleAuthInput]] = None


class InspectHarRequest(BaseModel):
    har_json: str
    role_name: str = "admin"
    allowed_hosts: Optional[list] = None


class HumanDecisionRequest(BaseModel):
    method: str
    normalized_path: str
    decision: str  # confirmed_bug | expected_ok | false_positive | ignore
    expected_min_role: Optional[str] = None
    note: str = ""


@app.get("/api/health")
async def health():
    active = sum(not task.done() for task in _running_tasks.values())
    try:
        await asyncio.to_thread(get_store().check_database)
    except (sqlite3.Error, OSError):
        return api_error(503, "DATABASE_UNAVAILABLE", status="error", database="error", active_scans=active)
    return {"status": "ok", "database": "ok", "active_scans": active}


@app.get("/api/llm/probe")
async def probe_llm(
    qwen_url: str = Query("http://127.0.0.1:4170"),
    base_url: str = Query("http://127.0.0.1:8765/proxy/v1"),
    api_key: str = Query("local"),
) -> Dict[str, Any]:
    try:
        result = await probe_all_llm_services(qwen_url=qwen_url, gigacode_url=base_url, api_key=api_key)
        if result.get("ready") and result.get("models"):
            return result
        return {**result, "ready": False, "code": "SERVICE_UNAVAILABLE", "detail": MESSAGES["SERVICE_UNAVAILABLE"]}
    except Exception:
        pass
    return {"ready": False, "code": "SERVICE_UNAVAILABLE", "detail": MESSAGES["SERVICE_UNAVAILABLE"]}


@app.get("/api/config/default")
async def get_default_config() -> Dict[str, str]:
    demo_cfg = BASE_DIR / "config.demo.yaml"
    example_cfg = BASE_DIR / "config.example.yaml"
    target_file = demo_cfg if demo_cfg.exists() else example_cfg
    return {
        "filename": target_file.name,
        "yaml": target_file.read_text(encoding="utf-8") if target_file.exists() else "",
        "example_yaml": example_cfg.read_text(encoding="utf-8") if example_cfg.exists() else "",
    }


@app.get("/api/scans")
async def list_scans(
    limit: Optional[int] = Query(None, ge=1, le=100),
    offset: int = Query(0, ge=0, le=2**31 - 1),
    q: str = Query("", max_length=256),
    group: str = Query("", max_length=120),
) -> Dict[str, Any]:
    return await asyncio.to_thread(get_store().history, limit, offset, q, group)


@app.post("/api/har/inspect")
async def inspect_har(req: InspectHarRequest) -> Dict[str, Any]:
    """Quickly parse an uploaded DevTools HAR file so the UI can auto-fill base_url, cookies & headers."""
    try:
        raw = json.loads(req.har_json)
        allowed = {str(h).lower() for h in (req.allowed_hosts or []) if h}
        parsed = parse_har_data(raw, role_name=req.role_name, allowed_hosts=allowed or None)
        cookie_str = "; ".join(f"{k}={v}" for k, v in parsed["extracted_cookies"].items())
        return {
            "endpoints_count": len(parsed["endpoints"]),
            "inferred_base_url": parsed["inferred_base_url"],
            "cookie_string": cookie_str,
            "extracted_headers": parsed["extracted_headers"],
            "js_hints_count": len(parsed["js_hints"]),
        }
    except Exception:
        raise HTTPException(400, "CONFIG_INVALID") from None


@app.post("/api/scans")
async def start_scan(req: StartScanRequest) -> Dict[str, Any]:
    try:
        if req.config_yaml:
            cfg = load_config_from_yaml_str(req.config_yaml)
        elif req.config:
            cfg = AppConfig.model_validate(req.config)
        else:
            raise ValueError("Передайте config_yaml или config")
    except Exception:
        raise HTTPException(400, "CONFIG_INVALID") from None

    if not cfg.roles:
        raise HTTPException(400, "CONFIG_INVALID") from None

    parsed_har_uploads: Dict[str, Dict[str, Any]] = {}
    if req.har_uploads:
        for role_name, har_text in req.har_uploads.items():
            if not har_text:
                continue
            try:
                parsed_har_uploads[role_name] = json.loads(har_text)
            except Exception:
                raise HTTPException(400, "CONFIG_INVALID") from None

    scan_id = uuid.uuid4().hex[:12]
    store = get_store()
    store.create_scan(scan_id, cfg.target.name, cfg.target.base_url, cfg.model_dump(), group_name=req.group_name)

    snap = live_collector.export_for_scan() if req.use_collector else None
    task = asyncio.create_task(
        run_scan_pipeline(
            scan_id,
            cfg,
            store,
            har_uploads=parsed_har_uploads,
            collector_snapshot=snap,
            reuse_domain_endpoints=req.reuse_domain_endpoints,
        )
    )
    _running_tasks[scan_id] = task
    task.add_done_callback(lambda done: task_done(scan_id, done, store))

    return {"scan_id": scan_id, "status": "queued"}


# ---------------- Live Traffic Collector & Forward-MITM Manager ----------------

@app.post("/api/collector/ingest")
async def collector_ingest(req: CollectorIngestRequest) -> Dict[str, Any]:
    if not isinstance(req.events, list):
        raise HTTPException(400, "CONFIG_INVALID")
    accepted = live_collector.ingest_events(
        [e for e in req.events if isinstance(e, dict)],
        explicit_role=req.role,
    )
    return {"status": "ok", "accepted": accepted}


@app.get("/api/collector/status")
async def collector_status() -> Dict[str, Any]:
    return live_collector.public_status()


@app.post("/api/collector/clear")
async def collector_clear() -> Dict[str, str]:
    live_collector.reset()
    return {"status": "cleared"}


@app.post("/api/collector/role-auth")
async def collector_set_role_auth(req: ExtraRoleAuthInput) -> Dict[str, Any]:
    rname = (req.name or "").strip()
    if not rname or rname.lower() == "unauth":
        raise HTTPException(400, "CONFIG_INVALID")
    probe = RoleConfig(name=rname, cookies=req.cookies or "", headers=dict(req.headers or {}))
    clean_cookie = probe.raw_cookie_header()
    clean_headers = {
        str(k).strip(): str(v).strip()
        for k, v in (req.headers or {}).items()
        if str(k).strip() and str(v).strip()
    }
    if not clean_cookie and not clean_headers:
        raise HTTPException(400, "CONFIG_INVALID")
    live_collector.ingest_events(
        [],
        explicit_role=rname,
        explicit_cookie=clean_cookie or None,
        explicit_headers=clean_headers or None,
    )
    return live_collector.public_status()


@app.delete("/api/collector/role-auth/{role_name}")
async def collector_delete_role_auth(role_name: str) -> Dict[str, Any]:
    live_collector.remove_role_auth(role_name)
    return live_collector.public_status()


@app.get("/api/mitm/status")
async def mitm_status() -> Dict[str, Any]:
    return await mitm_manager.status()


@app.post("/api/mitm/settings")
async def mitm_save_settings(req: MitmSettings) -> Dict[str, Any]:
    return await mitm_manager.save_settings(req)


@app.post("/api/mitm/start")
async def mitm_start(req: MitmStartRequest = MitmStartRequest()) -> Dict[str, Any]:
    return await mitm_manager.start(req)


@app.post("/api/mitm/stop")
async def mitm_stop(req: MitmStopRequest = MitmStopRequest()) -> Dict[str, Any]:
    return await mitm_manager.stop(stop_browser=req.stop_browser)


@app.post("/api/mitm/trust-ca")
async def mitm_trust_ca(req: Optional[MitmCaRequest] = None) -> Dict[str, Any]:
    return await mitm_manager.trust_ca(req)


@app.post("/api/mitm/untrust-ca")
async def mitm_untrust_ca(req: Optional[MitmCaRequest] = None) -> Dict[str, Any]:
    return await mitm_manager.untrust_ca(req)


@app.post("/api/collector/start-scan")
async def collector_start_scan(req: CollectorStartScanRequest) -> Dict[str, Any]:
    snap = live_collector.export_for_scan()
    base_url = (req.base_url or snap.get("inferred_base_url") or "").strip()
    if not base_url.startswith(("http://", "https://")):
        raise HTTPException(400, "CONFIG_INVALID")

    roles_auth = snap.get("roles_auth") or {}
    priv_defaults = {"admin": 100, "user": 10, "user_a": 10, "user_b": 10}
    merged_roles: Dict[str, RoleConfig] = {}

    for rname, rdata in roles_auth.items():
        if rname.lower() == "unauth":
            continue
        merged_roles[rname] = RoleConfig(
            name=rname,
            privilege_level=priv_defaults.get(rname.lower(), 10),
            cookies=rdata.get("cookie_header") or "",
            headers=dict(rdata.get("headers") or {}),
        )

    for er in req.extra_roles or []:
        rname = (er.name or "").strip()
        if not rname or rname.lower() == "unauth":
            continue
        lvl = (
            int(er.privilege_level)
            if er.privilege_level is not None
            else priv_defaults.get(rname.lower(), 10)
        )
        probe_rc = RoleConfig(
            name=rname,
            privilege_level=lvl,
            cookies=er.cookies or "",
            headers=dict(er.headers or {}),
        )
        clean_c = probe_rc.raw_cookie_header()
        clean_h = {
            str(k).strip(): str(v).strip()
            for k, v in (er.headers or {}).items()
            if str(k).strip() and str(v).strip()
        }
        if not clean_c and not clean_h:
            continue
        if rname in merged_roles:
            if clean_c:
                merged_roles[rname].cookies = clean_c
            if clean_h:
                merged_roles[rname].headers.update(clean_h)
            if er.privilege_level is not None:
                merged_roles[rname].privilege_level = lvl
        else:
            probe_rc.cookies = clean_c
            probe_rc.headers = clean_h
            merged_roles[rname] = probe_rc

        live_collector.ingest_events(
            [],
            explicit_role=rname,
            explicit_cookie=clean_c or None,
            explicit_headers=clean_h or None,
        )

    roles_cfg = list(merged_roles.values())
    if not roles_cfg:
        raise HTTPException(400, "CONFIG_INVALID")
    if req.include_unauth and not any(r.name.lower() == "unauth" for r in roles_cfg):
        roles_cfg.append(RoleConfig(name="unauth", privilege_level=0))

    snap = live_collector.export_for_scan()

    cfg = AppConfig(
        target=TargetConfig(
            name=req.target_name.strip() or base_url,
            base_url=base_url,
            allowed_hosts=snap.get("observed_hosts") or [],
        ),
        tls=TLSConfig(verify_ssl=False),
        roles=roles_cfg,
    )
    cfg.crawl.enabled = req.crawl_enabled
    cfg.fuzzing.enabled = req.fuzzing_enabled
    cfg.replay.check_idor = req.check_idor
    cfg.llm.provider = req.llm_provider

    scan_id = uuid.uuid4().hex[:12]
    store = get_store()
    store.create_scan(scan_id, cfg.target.name, cfg.target.base_url, cfg.model_dump(), group_name=req.group_name)

    task = asyncio.create_task(
        run_scan_pipeline(
            scan_id,
            cfg,
            store,
            collector_snapshot=snap,
            reuse_domain_endpoints=req.reuse_domain_endpoints,
        )
    )
    _running_tasks[scan_id] = task
    task.add_done_callback(lambda done: task_done(scan_id, done, store))
    return {"scan_id": scan_id, "status": "queued"}


async def _stop_and_delete_scan(scan_id: str, store: Storage) -> bool:
    task = _running_tasks.get(scan_id)
    if task and not task.done():
        _stopping[scan_id] = "cancelled"
        task.cancel()
        try:
            await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=3.0)
        except asyncio.TimeoutError:
            pass
    _running_tasks.pop(scan_id, None)
    _stopping.pop(scan_id, None)
    _pending_finishes.pop(scan_id, None)
    return await asyncio.to_thread(store.delete_scan, scan_id)


@app.patch("/api/scans/{scan_id}")
async def update_scan_meta(scan_id: str, req: UpdateScanMetaRequest) -> Dict[str, Any]:
    if req.group_name is None and req.target_name is None:
        raise HTTPException(400, "CONFIG_INVALID")
    store = get_store()
    try:
        updated = await asyncio.to_thread(
            store.update_scan_metadata,
            scan_id,
            group_name=req.group_name,
            target_name=req.target_name,
        )
    except ValueError:
        raise HTTPException(400, "CONFIG_INVALID") from None
    if not updated:
        raise HTTPException(404, "NOT_FOUND")
    scan = await asyncio.to_thread(store.get_scan, scan_id)
    return {"status": "updated", "scan": scan}


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str) -> Dict[str, Any]:
    store = get_store()
    deleted = await _stop_and_delete_scan(scan_id, store)
    if not deleted:
        raise HTTPException(404, "NOT_FOUND")
    return {"status": "deleted", "scan_id": scan_id}


@app.post("/api/scans/merge")
async def merge_scans_endpoint(req: MergeScansRequest) -> Dict[str, Any]:
    if not req.scan_ids and not (req.domain and req.domain.strip()) and not (req.group_name and req.group_name.strip()):
        raise HTTPException(400, "CONFIG_INVALID")

    def _eval_merged(endpoint_dict: Dict[str, Any], ordered_roles: List[Dict[str, Any]], resps: Dict[str, Dict[str, Any]]):
        rc_list = [RoleConfig(name=r["name"], privilege_level=int(r["privilege_level"])) for r in ordered_roles]
        assessment, _ = evaluate_deterministic(endpoint_dict, rc_list, resps)
        return assessment

    store = get_store()
    new_scan_id = uuid.uuid4().hex[:12]
    try:
        result = await asyncio.to_thread(
            store.merge_scans,
            new_scan_id,
            scan_ids=req.scan_ids,
            domain=req.domain,
            group_name=req.group_name,
            target_name=req.target_name,
            target_group=req.target_group,
            evaluator=_eval_merged,
        )
    except ValueError:
        raise HTTPException(400, "CONFIG_INVALID") from None

    if req.delete_sources:
        for src_id in result.get("source_scan_ids") or []:
            if src_id != new_scan_id:
                await _stop_and_delete_scan(src_id, store)

    return {"status": "merged", **result}


@app.post("/api/scans/groups/rename")
async def rename_scan_group(req: RenameGroupRequest) -> Dict[str, Any]:
    if not req.old_name or not req.old_name.strip():
        raise HTTPException(400, "CONFIG_INVALID")
    count = await asyncio.to_thread(get_store().rename_group, req.old_name, req.new_name)
    return {"status": "updated", "updated_count": count}


@app.post("/api/scans/groups/delete")
async def delete_scan_group(req: DeleteGroupRequest) -> Dict[str, Any]:
    if not req.group_name or not req.group_name.strip():
        raise HTTPException(400, "CONFIG_INVALID")
    store = get_store()
    ids = await asyncio.to_thread(store.list_scan_ids_by_group, req.group_name)
    deleted_count = 0
    for sid in ids:
        if await _stop_and_delete_scan(sid, store):
            deleted_count += 1
    return {"status": "deleted", "deleted_count": deleted_count}


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    task = _running_tasks.get(scan_id)
    if not task or task.done():
        record = get_store().get_scan(scan_id)
        if not record:
            raise HTTPException(404, "NOT_FOUND")
        if record["status"] == "cancelled":
            return {"status": "cancelled"}
        raise HTTPException(409, "TASK_INACTIVE")
    if scan_id not in _stopping:
        _stopping[scan_id] = "cancelled"
        task.cancel()
    return JSONResponse(status_code=202, content={"status": "cancelling"})


@app.get("/api/scans/{scan_id}/matrix")
async def get_scan_matrix(scan_id: str) -> Dict[str, Any]:
    data = await asyncio.to_thread(get_store().get_matrix, scan_id)
    if not data["scan"]:
        raise HTTPException(404, "NOT_FOUND")
    return data


@app.post("/api/scans/{scan_id}/decisions")
async def save_decision(scan_id: str, req: HumanDecisionRequest) -> Dict[str, str]:
    store = get_store()
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "NOT_FOUND")
    if req.decision not in ("confirmed_bug", "expected_ok", "false_positive", "ignore"):
        raise HTTPException(400, "CONFIG_INVALID") from None
    try:
        store.set_human_decision(
            scan["base_url"], req.method, req.normalized_path, req.decision,
            req.expected_min_role, req.note,
        )
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "SAVE_FAILED") from None
    return {"status": "saved"}


@app.get("/api/scans/{scan_id}/export")
async def export_report(
    scan_id: str, fmt: str = Query("markdown", alias="format")
) -> Any:
    data = await asyncio.to_thread(get_store().get_matrix, scan_id)
    if not data["scan"]:
        raise HTTPException(404, "NOT_FOUND")

    if fmt not in ("markdown", "json"):
        raise HTTPException(400, "CONFIG_INVALID")
    if fmt == "json":
        return data

    scan = data["scan"]
    roles = [r["name"] for r in data["roles"]]
    lines = [
        f"# Hyena RBAC Report: {scan['target_name']}",
        *([f"- **Group:** `{scan['group_name']}`"] if scan.get("group_name") else []),
        f"- **Target:** `{scan['base_url']}`",
        f"- **Scan ID:** `{scan['id']}` | **Status:** `{scan['status']}`",
        f"- **Stats:** {scan['stats']}",
        "",
        "## API Access Control Matrix",
        "",
        "| Method | Endpoint | " + " | ".join(roles) + " | Verdict | Confidence | Human Triage |",
        "| :--- | :--- | " + " | ".join([":---:"] * len(roles)) + " | :--- | :---: | :--- |",
    ]
    for row in data["rows"]:
        cells = []
        for rname in roles:
            rr = row["responses"].get(rname)
            if not rr:
                cells.append("—")
            elif rr.get("error"):
                cells.append("ERR")
            else:
                cells.append(f"`{rr.get('status_code')}` ({rr.get('body_size', 0)}B)")
        incomplete = bool(row.get("result_code"))
        a = {} if incomplete else row.get("assessment") or {}
        verdict = row.get("result_code") or a.get("verdict", "N/A")
        if a.get("severity"):
            verdict += f" ({a['severity']})"
        confidence = "—" if incomplete else f"{int(float(a.get('confidence', 0)) * 100)}%"
        hd = row.get("human_decision") or {}
        lines.append(
            f"| `{row['method']}` | `{row['normalized_path']}` | "
            + " | ".join(cells)
            + f" | **{verdict}** | "
            + f"{confidence} | `{hd.get('decision', 'pending')}` |"
        )

    flagged = [
        r for r in data["rows"]
        if not r.get("result_code") and (r.get("assessment") or {}).get("verdict") in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR")
    ]
    if flagged:
        lines.extend(["", "## Flagged Access Control Findings", ""])
        for row in flagged:
            a = row["assessment"]
            lines.append(f"### `{row['method']} {row['normalized_path']}` — {a['verdict']} ({a['severity'].upper()})")
            lines.append(f"- **Confidence:** {int(a['confidence'] * 100)}% | **Affected roles:** {', '.join(a.get('affected_roles') or [])}")
            lines.append(f"- **Analysis:** {a.get('llm_explanation', '')}")
            if a.get("validator_notes"):
                lines.append(f"- **Adversarial Validator ({a.get('validator_status')}):** {a['validator_notes']}")
            for rname in a.get("affected_roles") or []:
                rr = row["responses"].get(rname)
                if rr and rr.get("curl_command"):
                    lines.append(f"- **Reproduce (`{rname}`):** `{rr['curl_command']}`")
            lines.append("")

    return PlainTextResponse("\n".join(lines), media_type="text/markdown; charset=utf-8")


@app.api_route(
    "/api/{unknown_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def unknown_api_route(unknown_path: str) -> Any:
    raise HTTPException(404, "NOT_FOUND")


# Serve built React frontend if available (100% offline, no external CDNs)
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str) -> Any:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = (FRONTEND_DIST / full_path).resolve()
        if not candidate.is_relative_to(FRONTEND_DIST.resolve()):
            raise HTTPException(404, "NOT_FOUND")
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
