import asyncio
import json
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import AppConfig, LLMConfig, load_config_from_yaml_str
from .har_importer import parse_har_data
from .llm_agents import LLMAgentSuite
from .rbac_engine import run_scan_pipeline
from .storage import Storage

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"

app = FastAPI(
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

storage = Storage(str(BASE_DIR / "data" / "hyena.db"))
_running_tasks: Dict[str, asyncio.Task] = {}


class StartScanRequest(BaseModel):
    config_yaml: Optional[str] = None
    config: Optional[Dict[str, Any]] = None
    # role_name -> raw HAR JSON string (uploaded from DevTools via Web UI)
    har_uploads: Optional[Dict[str, str]] = None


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
async def health() -> Dict[str, Any]:
    return {"status": "ok", "active_scans": len([t for t in _running_tasks.values() if not t.done()])}


@app.get("/api/llm/probe")
async def probe_llm(
    base_url: str = Query("http://127.0.0.1:8765/proxy/v1"),
    api_key: str = Query("local"),
) -> Dict[str, Any]:
    suite = LLMAgentSuite(LLMConfig(enabled=True, base_url=base_url, api_key=api_key))
    try:
        return await suite.initialize()
    finally:
        await suite.close()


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
async def list_scans() -> Dict[str, Any]:
    return {"scans": storage.list_scans()}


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
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Некорректный HAR-файл: {exc}")


@app.post("/api/scans")
async def start_scan(req: StartScanRequest) -> Dict[str, Any]:
    try:
        if req.config_yaml:
            cfg = load_config_from_yaml_str(req.config_yaml)
        elif req.config:
            cfg = AppConfig.model_validate(req.config)
        else:
            raise ValueError("Передайте config_yaml или config")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Ошибка валидации конфигурации: {exc}")

    if not cfg.roles:
        raise HTTPException(status_code=400, detail="В конфиге должна быть указана хотя бы одна роль")

    parsed_har_uploads: Dict[str, Dict[str, Any]] = {}
    if req.har_uploads:
        for role_name, har_text in req.har_uploads.items():
            if not har_text:
                continue
            try:
                parsed_har_uploads[role_name] = json.loads(har_text)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Ошибка парсинга HAR для роли '{role_name}': {exc}")

    scan_id = uuid.uuid4().hex[:12]
    storage.create_scan(scan_id, cfg.target.name, cfg.target.base_url, cfg.model_dump())

    task = asyncio.create_task(run_scan_pipeline(scan_id, cfg, storage, har_uploads=parsed_har_uploads))
    _running_tasks[scan_id] = task
    task.add_done_callback(lambda _t, sid=scan_id: _running_tasks.pop(sid, None))

    return {"scan_id": scan_id, "status": "queued"}


@app.get("/api/scans/{scan_id}/matrix")
async def get_scan_matrix(scan_id: str) -> Dict[str, Any]:
    data = storage.get_matrix(scan_id)
    if not data["scan"]:
        raise HTTPException(status_code=404, detail="Скан не найден")
    return data


@app.post("/api/scans/{scan_id}/decisions")
async def save_decision(scan_id: str, req: HumanDecisionRequest) -> Dict[str, str]:
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Скан не найден")
    if req.decision not in ("confirmed_bug", "expected_ok", "false_positive", "ignore"):
        raise HTTPException(status_code=400, detail="Недопустимое значение decision")
    storage.set_human_decision(
        scan["base_url"],
        req.method,
        req.normalized_path,
        req.decision,
        req.expected_min_role,
        req.note,
    )
    return {"status": "saved"}


@app.get("/api/scans/{scan_id}/export")
async def export_report(
    scan_id: str, fmt: str = Query("markdown", alias="format")
) -> Any:
    data = storage.get_matrix(scan_id)
    if not data["scan"]:
        raise HTTPException(status_code=404, detail="Скан не найден")

    if fmt == "json":
        return data

    scan = data["scan"]
    roles = [r["name"] for r in data["roles"]]
    lines = [
        f"# Hyena RBAC Report: {scan['target_name']}",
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
        a = row.get("assessment") or {}
        hd = row.get("human_decision") or {}
        lines.append(
            f"| `{row['method']}` | `{row['normalized_path']}` | "
            + " | ".join(cells)
            + f" | **{a.get('verdict', 'N/A')}** ({a.get('severity', '')}) | "
            + f"{int(float(a.get('confidence', 0)) * 100)}% | `{hd.get('decision', 'pending')}` |"
        )

    flagged = [
        r for r in data["rows"]
        if (r.get("assessment") or {}).get("verdict") in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR")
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


# Serve built React frontend if available (100% offline, no external CDNs)
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str) -> Any:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.exists() and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
