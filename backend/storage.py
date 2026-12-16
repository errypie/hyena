import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Storage:
    """Thread-safe SQLite store (WAL mode) for scans, API map, role diffs, and analyst decisions."""

    def __init__(self, db_path: str = "data/rbac_atlas.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    status TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    progress INTEGER NOT NULL DEFAULT 0,
                    config_json TEXT NOT NULL,
                    stats_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS endpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    method TEXT NOT NULL,
                    normalized_path TEXT NOT NULL,
                    sample_url TEXT NOT NULL,
                    sample_body TEXT,
                    sample_content_type TEXT,
                    discovery_source TEXT NOT NULL,
                    discovered_by_roles_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    UNIQUE(scan_id, method, normalized_path),
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS role_responses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    endpoint_id INTEGER NOT NULL,
                    role_name TEXT NOT NULL,
                    privilege_level INTEGER NOT NULL,
                    status_code INTEGER,
                    content_type TEXT,
                    body_size INTEGER DEFAULT 0,
                    body_hash TEXT,
                    body_preview TEXT,
                    json_schema_summary TEXT,
                    redirect_location TEXT,
                    headers_json TEXT DEFAULT '{}',
                    elapsed_ms INTEGER DEFAULT 0,
                    error TEXT,
                    curl_command TEXT,
                    UNIQUE(endpoint_id, role_name),
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    endpoint_id INTEGER NOT NULL UNIQUE,
                    verdict TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    expected_min_role TEXT,
                    affected_roles_json TEXT NOT NULL DEFAULT '[]',
                    deterministic_flags_json TEXT NOT NULL DEFAULT '[]',
                    llm_explanation TEXT,
                    llm_evidence TEXT,
                    validator_status TEXT,
                    validator_notes TEXT,
                    analyzed_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS human_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    base_url TEXT NOT NULL,
                    method TEXT NOT NULL,
                    normalized_path TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    expected_min_role TEXT,
                    note TEXT DEFAULT '',
                    updated_at TEXT NOT NULL,
                    UNIQUE(base_url, method, normalized_path)
                );
                """
            )
            # Safe migration for existing databases created before sample_body support
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(endpoints)").fetchall()}
            if "sample_body" not in cols:
                conn.execute("ALTER TABLE endpoints ADD COLUMN sample_body TEXT")
            if "sample_content_type" not in cols:
                conn.execute("ALTER TABLE endpoints ADD COLUMN sample_content_type TEXT")

    # ---------------- Scans & Logs ----------------

    def create_scan(
        self, scan_id: str, target_name: str, base_url: str, config_dict: Dict[str, Any]
    ) -> None:
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, target_name, base_url, status, phase, progress, config_json, stats_json, created_at, updated_at)
                VALUES (?, ?, ?, 'queued', 'initializing', 0, ?, '{}', ?, ?)
                """,
                (scan_id, target_name, base_url, json.dumps(config_dict, ensure_ascii=False), now, now),
            )

    def update_scan(
        self,
        scan_id: str,
        *,
        status: Optional[str] = None,
        phase: Optional[str] = None,
        progress: Optional[int] = None,
        stats: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> None:
        fields = ["updated_at = ?"]
        values: List[Any] = [_utc_now()]
        if status is not None:
            fields.append("status = ?")
            values.append(status)
        if phase is not None:
            fields.append("phase = ?")
            values.append(phase)
        if progress is not None:
            fields.append("progress = ?")
            values.append(progress)
        if stats is not None:
            fields.append("stats_json = ?")
            values.append(json.dumps(stats, ensure_ascii=False))
        if error is not None:
            fields.append("error = ?")
            values.append(error)
        values.append(scan_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE id = ?", values)

    def add_log(self, scan_id: str, message: str, level: str = "INFO") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO scan_logs (scan_id, level, message, created_at) VALUES (?, ?, ?, ?)",
                (scan_id, level, message, _utc_now()),
            )

    def list_scans(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, target_name, base_url, status, phase, progress, stats_json, error, created_at, updated_at FROM scans ORDER BY created_at DESC"
            ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            item["stats"] = json.loads(item.pop("stats_json") or "{}")
            result.append(item)
        return result

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            logs = conn.execute(
                "SELECT level, message, created_at FROM scan_logs WHERE scan_id = ? ORDER BY id DESC LIMIT 120",
                (scan_id,),
            ).fetchall()
        data = dict(row)
        data["config"] = json.loads(data.pop("config_json") or "{}")
        data["stats"] = json.loads(data.pop("stats_json") or "{}")
        data["logs"] = [dict(l) for l in reversed(logs)]
        return data

    # ---------------- Endpoints & Responses ----------------

    def upsert_endpoint(
        self,
        scan_id: str,
        method: str,
        normalized_path: str,
        sample_url: str,
        discovery_source: str,
        discovered_by_role: str,
        tags: Optional[List[str]] = None,
        sample_body: Optional[str] = None,
        sample_content_type: Optional[str] = None,
    ) -> int:
        method = method.upper()
        tags = tags or []
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT id, discovered_by_roles_json, tags_json, discovery_source, sample_body, sample_content_type FROM endpoints WHERE scan_id = ? AND method = ? AND normalized_path = ?",
                (scan_id, method, normalized_path),
            ).fetchone()
            if existing:
                roles = set(json.loads(existing["discovered_by_roles_json"] or "[]"))
                roles.add(discovered_by_role)
                merged_tags = sorted(set(json.loads(existing["tags_json"] or "[]")) | set(tags))
                sources = set(existing["discovery_source"].split(","))
                sources.add(discovery_source)
                new_body = existing["sample_body"] or sample_body
                new_ct = existing["sample_content_type"] or sample_content_type
                conn.execute(
                    "UPDATE endpoints SET discovered_by_roles_json = ?, tags_json = ?, discovery_source = ?, sample_body = ?, sample_content_type = ? WHERE id = ?",
                    (
                        json.dumps(sorted(roles), ensure_ascii=False),
                        json.dumps(merged_tags, ensure_ascii=False),
                        ",".join(sorted(sources)),
                        new_body,
                        new_ct,
                        existing["id"],
                    ),
                )
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO endpoints (scan_id, method, normalized_path, sample_url, sample_body, sample_content_type, discovery_source, discovered_by_roles_json, tags_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    method,
                    normalized_path,
                    sample_url,
                    sample_body,
                    sample_content_type,
                    discovery_source,
                    json.dumps([discovered_by_role], ensure_ascii=False),
                    json.dumps(sorted(set(tags)), ensure_ascii=False),
                    _utc_now(),
                ),
            )
            return int(cur.lastrowid)

    def get_endpoints(self, scan_id: str) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM endpoints WHERE scan_id = ? ORDER BY normalized_path ASC, method ASC",
                (scan_id,),
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["discovered_by_roles"] = json.loads(item.pop("discovered_by_roles_json") or "[]")
            item["tags"] = json.loads(item.pop("tags_json") or "[]")
            out.append(item)
        return out

    def save_role_response(self, scan_id: str, endpoint_id: int, resp: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO role_responses (
                    scan_id, endpoint_id, role_name, privilege_level, status_code,
                    content_type, body_size, body_hash, body_preview, json_schema_summary,
                    redirect_location, headers_json, elapsed_ms, error, curl_command
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id, role_name) DO UPDATE SET
                    status_code=excluded.status_code,
                    content_type=excluded.content_type,
                    body_size=excluded.body_size,
                    body_hash=excluded.body_hash,
                    body_preview=excluded.body_preview,
                    json_schema_summary=excluded.json_schema_summary,
                    redirect_location=excluded.redirect_location,
                    headers_json=excluded.headers_json,
                    elapsed_ms=excluded.elapsed_ms,
                    error=excluded.error,
                    curl_command=excluded.curl_command
                """,
                (
                    scan_id,
                    endpoint_id,
                    resp["role_name"],
                    resp["privilege_level"],
                    resp.get("status_code"),
                    resp.get("content_type"),
                    resp.get("body_size", 0),
                    resp.get("body_hash"),
                    resp.get("body_preview"),
                    resp.get("json_schema_summary"),
                    resp.get("redirect_location"),
                    json.dumps(resp.get("headers", {}), ensure_ascii=False),
                    resp.get("elapsed_ms", 0),
                    resp.get("error"),
                    resp.get("curl_command"),
                ),
            )

    def save_assessment(self, scan_id: str, endpoint_id: int, assessment: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessments (
                    scan_id, endpoint_id, verdict, severity, confidence, expected_min_role,
                    affected_roles_json, deterministic_flags_json, llm_explanation, llm_evidence,
                    validator_status, validator_notes, analyzed_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    verdict=excluded.verdict,
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    expected_min_role=excluded.expected_min_role,
                    affected_roles_json=excluded.affected_roles_json,
                    deterministic_flags_json=excluded.deterministic_flags_json,
                    llm_explanation=excluded.llm_explanation,
                    llm_evidence=excluded.llm_evidence,
                    validator_status=excluded.validator_status,
                    validator_notes=excluded.validator_notes,
                    analyzed_by=excluded.analyzed_by,
                    updated_at=excluded.updated_at
                """,
                (
                    scan_id,
                    endpoint_id,
                    assessment["verdict"],
                    assessment["severity"],
                    float(assessment.get("confidence", 0.0)),
                    assessment.get("expected_min_role"),
                    json.dumps(assessment.get("affected_roles", []), ensure_ascii=False),
                    json.dumps(assessment.get("deterministic_flags", []), ensure_ascii=False),
                    assessment.get("llm_explanation", ""),
                    assessment.get("llm_evidence", ""),
                    assessment.get("validator_status"),
                    assessment.get("validator_notes"),
                    assessment.get("analyzed_by", "heuristic"),
                    _utc_now(),
                ),
            )

    # ---------------- Human Policy Baseline ----------------

    def set_human_decision(
        self,
        base_url: str,
        method: str,
        normalized_path: str,
        decision: str,
        expected_min_role: Optional[str] = None,
        note: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO human_decisions (base_url, method, normalized_path, decision, expected_min_role, note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(base_url, method, normalized_path) DO UPDATE SET
                    decision=excluded.decision,
                    expected_min_role=excluded.expected_min_role,
                    note=excluded.note,
                    updated_at=excluded.updated_at
                """,
                (base_url.rstrip("/"), method.upper(), normalized_path, decision, expected_min_role, note, _utc_now()),
            )

    def get_matrix(self, scan_id: str) -> Dict[str, Any]:
        scan = self.get_scan(scan_id)
        if not scan:
            return {"scan": None, "roles": [], "rows": []}

        base_url = scan["base_url"].rstrip("/")
        with self._lock, self._connect() as conn:
            endpoints = conn.execute(
                "SELECT * FROM endpoints WHERE scan_id = ? ORDER BY normalized_path ASC, method ASC",
                (scan_id,),
            ).fetchall()
            responses = conn.execute(
                "SELECT * FROM role_responses WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            assessments = conn.execute(
                "SELECT * FROM assessments WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            decisions = conn.execute(
                "SELECT * FROM human_decisions WHERE base_url = ?", (base_url,)
            ).fetchall()

        resp_by_ep: Dict[int, Dict[str, Any]] = {}
        role_meta: Dict[str, int] = {}
        for r in responses:
            item = dict(r)
            item["headers"] = json.loads(item.pop("headers_json") or "{}")
            resp_by_ep.setdefault(item["endpoint_id"], {})[item["role_name"]] = item
            role_meta[item["role_name"]] = item["privilege_level"]

        # Include configured roles even if scan is still running
        for rc in scan.get("config", {}).get("roles", []):
            role_meta.setdefault(rc["name"], rc.get("privilege_level", 0))

        ordered_roles = [
            {"name": name, "privilege_level": lvl}
            for name, lvl in sorted(role_meta.items(), key=lambda x: x[1], reverse=True)
        ]

        assess_by_ep: Dict[int, Dict[str, Any]] = {}
        for a in assessments:
            item = dict(a)
            item["affected_roles"] = json.loads(item.pop("affected_roles_json") or "[]")
            item["deterministic_flags"] = json.loads(item.pop("deterministic_flags_json") or "[]")
            assess_by_ep[item["endpoint_id"]] = item

        dec_by_key = {
            (d["method"], d["normalized_path"]): dict(d) for d in decisions
        }

        rows = []
        for ep in endpoints:
            ep_dict = dict(ep)
            ep_dict["discovered_by_roles"] = json.loads(ep_dict.pop("discovered_by_roles_json") or "[]")
            ep_dict["tags"] = json.loads(ep_dict.pop("tags_json") or "[]")
            ep_dict["responses"] = resp_by_ep.get(ep_dict["id"], {})
            ep_dict["assessment"] = assess_by_ep.get(ep_dict["id"])
            ep_dict["human_decision"] = dec_by_key.get((ep_dict["method"], ep_dict["normalized_path"]))
            rows.append(ep_dict)

        return {
            "scan": {
                "id": scan["id"],
                "target_name": scan["target_name"],
                "base_url": scan["base_url"],
                "status": scan["status"],
                "phase": scan["phase"],
                "progress": scan["progress"],
                "stats": scan["stats"],
                "error": scan["error"],
                "created_at": scan["created_at"],
                "updated_at": scan["updated_at"],
                "logs": scan["logs"],
            },
            "roles": ordered_roles,
            "rows": rows,
        }
