import json
import os
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .diagnostics import ACTIVE, MESSAGES, STATUS_CODES, read_field, report_row_state, scan_record, warning
from .report_privacy import (
    report_command, report_error, report_headers, report_log, report_request_headers,
    report_text, report_url, role_metadata,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clean_group_name(value: Optional[str]) -> str:
    return " ".join(str(value or "").strip().split())[:120]


def _extract_domain_key(base_url: Optional[str]) -> str:
    raw = str(base_url or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    if parsed.netloc:
        return parsed.netloc.lower()
    return raw.lower().rstrip("/")


class Storage:
    """Thread-safe SQLite store (WAL mode) for scans, API map, role diffs, and analyst decisions."""

    def __init__(self, db_path: str = "data/rbac_atlas.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _connect(self, *, create=False):
        # The SQLite connection context commits or rolls back but does not close.
        uri = self.db_path.resolve().as_uri() + ("?mode=rwc" if create else "?mode=rw")
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                yield conn

    def check_database(self) -> None:
        # mode=rw prevents a health check from creating a missing database.
        uri = self.db_path.resolve().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as conn:
            for table in ("scans", "scan_logs", "endpoints", "role_responses", "assessments", "human_decisions"):
                conn.execute(f"SELECT id FROM {table} LIMIT 1").fetchone()

    def _init_db(self) -> None:
        with self._lock, self._connect(create=True) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    group_name TEXT NOT NULL DEFAULT '',
                    base_url TEXT NOT NULL,
                    status TEXT NOT NULL,
                    owner_pid INTEGER,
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
                    effective_status INTEGER,
                    effective_meaning TEXT,
                    content_type TEXT,
                    body_size INTEGER DEFAULT 0,
                    body_hash TEXT,
                    body_preview TEXT,
                    json_schema_summary TEXT,
                    redirect_location TEXT,
                    headers_json TEXT DEFAULT '{}',
                    request_method TEXT,
                    request_url TEXT,
                    request_headers_json TEXT DEFAULT '{}',
                    request_body TEXT,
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
                    role_evaluations_json TEXT NOT NULL DEFAULT '{}',
                    user_hint TEXT DEFAULT '',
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
            conn.execute("BEGIN IMMEDIATE")
            scan_cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
            if "owner_pid" not in scan_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN owner_pid INTEGER")
            if "group_name" not in scan_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN group_name TEXT NOT NULL DEFAULT ''")
            conn.execute("CREATE INDEX IF NOT EXISTS scan_log_history ON scan_logs(scan_id, id DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS scan_history ON scans(created_at DESC, id DESC)")
            # Safe migration for existing databases created before sample_body / per-role request / effective_status support
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(endpoints)").fetchall()}
            if "sample_body" not in cols:
                conn.execute("ALTER TABLE endpoints ADD COLUMN sample_body TEXT")
            if "sample_content_type" not in cols:
                conn.execute("ALTER TABLE endpoints ADD COLUMN sample_content_type TEXT")

            rr_cols = {row["name"] for row in conn.execute("PRAGMA table_info(role_responses)").fetchall()}
            for col_name, col_def in (
                ("effective_status", "INTEGER"),
                ("effective_meaning", "TEXT"),
                ("request_method", "TEXT"),
                ("request_url", "TEXT"),
                ("request_headers_json", "TEXT DEFAULT '{}'"),
                ("request_body", "TEXT"),
            ):
                if col_name not in rr_cols:
                    conn.execute(f"ALTER TABLE role_responses ADD COLUMN {col_name} {col_def}")

            a_cols = {row["name"] for row in conn.execute("PRAGMA table_info(assessments)").fetchall()}
            for col_name, col_def in (
                ("role_evaluations_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("user_hint", "TEXT DEFAULT ''"),
            ):
                if col_name not in a_cols:
                    conn.execute(f"ALTER TABLE assessments ADD COLUMN {col_name} {col_def}")

    # ---------------- Scans & Logs ----------------

    def recover_interrupted(self) -> int:
        """Local SQLite deployment. Never relaunch work or interrupt a live owner."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            pending = conn.execute("SELECT id, owner_pid FROM scans WHERE status IN (?, ?)", ACTIVE).fetchall()
            count = 0
            for row in pending:
                pid = row["owner_pid"]
                if isinstance(pid, int) and 0 < pid < 2**31:
                    if os.name != "posix":
                        continue
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        continue
                    else:
                        continue
                conn.execute(
                    "UPDATE scans SET status='interrupted', phase='interrupted', error=?, updated_at=? WHERE id=?",
                    (MESSAGES["TASK_INTERRUPTED"], _utc_now(), row["id"]),
                )
                count += 1
            return count

    def finish_active(self, scan_id: str, status: str) -> None:
        """A callback must not overwrite an already committed terminal result."""
        code = STATUS_CODES[status]
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE scans SET status=?, phase=?, error=?, updated_at=? WHERE id=? AND status IN (?, ?)",
                (status, status, MESSAGES[code], _utc_now(), scan_id, *ACTIVE),
            )

    def create_scan(
        self,
        scan_id: str,
        target_name: str,
        base_url: str,
        config_dict: Dict[str, Any],
        group_name: str = "",
    ) -> None:
        now = _utc_now()
        clean_grp = _clean_group_name(group_name)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, owner_pid, target_name, group_name, base_url, status, phase, progress, config_json, stats_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'queued', 'initializing', 0, ?, '{}', ?, ?)
                """,
                (
                    scan_id,
                    os.getpid(),
                    target_name,
                    clean_grp,
                    base_url,
                    json.dumps(role_metadata(config_dict), ensure_ascii=False),
                    now,
                    now,
                ),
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
        if status in STATUS_CODES or status == "completed" or error is not None:
            fields.append("error = ?")
            values.append(MESSAGES.get(STATUS_CODES.get(status)) if status else report_text(error))
        values.append(scan_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE id = ?", values)
            if status == "completed":
                # Status and completeness become visible in the same transaction.
                snapshot = self._matrix(conn, scan_id, summary_only=True)
                if snapshot["scan"] and snapshot["scan"]["status"] == "partial":
                    conn.execute(
                        "UPDATE scans SET status='partial', error=? WHERE id=?",
                        (MESSAGES["RESULT_INCOMPLETE"], scan_id),
                    )

    def add_log(self, scan_id: str, message: str, level: str = "INFO") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO scan_logs (scan_id, level, message, created_at) VALUES (?, ?, ?, ?)",
                (scan_id, level, report_log(message, level), _utc_now()),
            )

    def history(
        self,
        limit: Optional[int] = None,
        offset: int = 0,
        query: str = "",
        group: Optional[str] = None,
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []
        if query.strip():
            term = query.strip().casefold()
            clauses.append(
                "(instr(casefold(target_name), ?) OR instr(casefold(base_url), ?) OR instr(casefold(COALESCE(group_name, '')), ?))"
            )
            params.extend([term, term, term])
        if group is not None and group != "":
            if group == "__none__":
                clauses.append("COALESCE(group_name, '') = ''")
            else:
                clauses.append("COALESCE(group_name, '') = ?")
                params.append(_clean_group_name(group))

        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock, self._connect() as conn:
            conn.create_function("casefold", 1, str.casefold)
            conn.execute("BEGIN")
            total = conn.execute("SELECT COUNT(*) FROM scans" + where, params).fetchone()[0]
            rows = conn.execute(
                "SELECT id, target_name, COALESCE(group_name, '') AS group_name, base_url, status, phase, progress, stats_json, error, created_at, updated_at "
                "FROM scans" + where + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                (*params, limit if limit is not None else -1, offset),
            ).fetchall()
            grp_rows = conn.execute(
                "SELECT COALESCE(group_name, '') AS g, COUNT(*) AS cnt FROM scans GROUP BY COALESCE(group_name, '') ORDER BY casefold(COALESCE(group_name, '')) ASC"
            ).fetchall()
            dom_rows = conn.execute(
                """
                SELECT s.id, s.base_url, s.created_at, e.method, e.normalized_path
                FROM scans s
                LEFT JOIN endpoints e ON e.scan_id = s.id
                ORDER BY s.created_at DESC, s.id DESC
                """
            ).fetchall()

        groups = [{"name": r["g"], "count": int(r["cnt"])} for r in grp_rows if r["g"]]
        unassigned_count = sum(int(r["cnt"]) for r in grp_rows if not r["g"])

        domain_map: Dict[str, Dict[str, Any]] = {}
        for dr in dom_rows:
            dkey = _extract_domain_key(dr["base_url"])
            if not dkey:
                continue
            entry = domain_map.setdefault(
                dkey,
                {
                    "domain": dkey,
                    "base_url": dr["base_url"],
                    "scan_ids": [],
                    "_seen_scans": set(),
                    "_unique_eps": set(),
                },
            )
            sid = str(dr["id"])
            if sid not in entry["_seen_scans"]:
                entry["_seen_scans"].add(sid)
                entry["scan_ids"].append(sid)
            if dr["method"] and dr["normalized_path"]:
                entry["_unique_eps"].add((str(dr["method"]).upper(), str(dr["normalized_path"])))

        domains = [
            {
                "domain": d["domain"],
                "base_url": d["base_url"],
                "scans_count": len(d["scan_ids"]),
                "unique_endpoints": len(d["_unique_eps"]),
                "scan_ids": d["scan_ids"],
            }
            for d in sorted(domain_map.values(), key=lambda x: (-len(x["_unique_eps"]), x["domain"]))
        ]

        return {
            "scans": [scan_record(dict(r)) for r in rows],
            "total": total,
            "offset": offset,
            "limit": limit,
            "groups": groups,
            "unassigned_count": unassigned_count,
            "domains": domains,
        }

    def update_scan_metadata(
        self,
        scan_id: str,
        *,
        group_name: Optional[str] = None,
        target_name: Optional[str] = None,
    ) -> bool:
        fields: List[str] = ["updated_at = ?"]
        values: List[Any] = [_utc_now()]
        if group_name is not None:
            fields.append("group_name = ?")
            values.append(_clean_group_name(group_name))
        if target_name is not None:
            cleaned_title = " ".join(str(target_name).strip().split())[:200]
            if not cleaned_title:
                raise ValueError("Empty target_name")
            fields.append("target_name = ?")
            values.append(cleaned_title)
        values.append(scan_id)
        with self._lock, self._connect() as conn:
            cur = conn.execute(f"UPDATE scans SET {', '.join(fields)} WHERE id = ?", values)
            return cur.rowcount > 0

    def rename_group(self, old_name: str, new_name: str) -> int:
        src = _clean_group_name(old_name)
        if not src:
            return 0
        dst = _clean_group_name(new_name)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE scans SET group_name = ?, updated_at = ? WHERE COALESCE(group_name, '') = ?",
                (dst, _utc_now(), src),
            )
            return int(cur.rowcount or 0)

    def list_scan_ids_by_group(self, group_name: str) -> List[str]:
        grp = _clean_group_name(group_name)
        if not grp:
            return []
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id FROM scans WHERE COALESCE(group_name, '') = ?",
                (grp,),
            ).fetchall()
            return [str(r["id"]) for r in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            exists = conn.execute("SELECT 1 FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not exists:
                return False
            conn.execute("DELETE FROM role_responses WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM assessments WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM endpoints WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM scan_logs WHERE scan_id = ?", (scan_id,))
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return True

    def export_known_domain_endpoints(
        self,
        base_url: str,
        *,
        exclude_scan_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Возвращает дедуплицированный каталог всех маршрутов (method, normalized_path),
        найденных ранее в любых сканах того же домена.
        """
        target_domain = _extract_domain_key(base_url)
        if not target_domain:
            return []

        with self._lock, self._connect() as conn:
            scan_rows = conn.execute(
                "SELECT id, base_url FROM scans ORDER BY created_at ASC, id ASC"
            ).fetchall()
            matching_ids = [
                str(r["id"])
                for r in scan_rows
                if _extract_domain_key(r["base_url"]) == target_domain
                and str(r["id"]) != (exclude_scan_id or "")
            ]
            if not matching_ids:
                return []

            placeholders = ",".join("?" for _ in matching_ids)
            ep_rows = conn.execute(
                f"SELECT * FROM endpoints WHERE scan_id IN ({placeholders}) ORDER BY id ASC",
                matching_ids,
            ).fetchall()

        merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for r in ep_rows:
            item = dict(r)
            method = str(item["method"]).upper()
            norm_path = str(item["normalized_path"])
            roles = set(read_field(item, "discovered_by_roles"))
            tags = set(read_field(item, "tags"))
            sources = {s.strip() for s in str(item.get("discovery_source") or "history").split(",") if s.strip()}

            key = (method, norm_path)
            if key not in merged:
                merged[key] = {
                    "method": method,
                    "normalized_path": norm_path,
                    "sample_url": item["sample_url"],
                    "sample_body": item.get("sample_body"),
                    "sample_content_type": item.get("sample_content_type"),
                    "discovered_by_roles": roles,
                    "tags": tags | {"domain-history"},
                    "sources": sources,
                }
            else:
                cur = merged[key]
                cur["discovered_by_roles"].update(roles)
                cur["tags"].update(tags)
                cur["sources"].update(sources)
                if item.get("sample_url"):
                    cur["sample_url"] = item["sample_url"]
                if item.get("sample_body"):
                    cur["sample_body"] = item["sample_body"]
                    cur["sample_content_type"] = item.get("sample_content_type")

        out: List[Dict[str, Any]] = []
        for val in merged.values():
            out.append(
                {
                    "method": val["method"],
                    "normalized_path": val["normalized_path"],
                    "sample_url": val["sample_url"],
                    "sample_body": val["sample_body"],
                    "sample_content_type": val["sample_content_type"],
                    "discovery_source": ",".join(sorted(val["sources"])) or "domain-history",
                    "discovered_by_roles": sorted(val["discovered_by_roles"]),
                    "tags": sorted(val["tags"]),
                }
            )
        return out

    def merge_scans(
        self,
        new_scan_id: str,
        *,
        scan_ids: Optional[List[str]] = None,
        domain: Optional[str] = None,
        group_name: Optional[str] = None,
        target_name: Optional[str] = None,
        target_group: Optional[str] = None,
        evaluator=None,
    ) -> Dict[str, Any]:
        """
        Собирает несколько сканов одного домена/группы в единую дедуплицированную карту API приложения
        без повторной отправки сетевых запросов.
        """
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            all_scans = conn.execute(
                "SELECT * FROM scans ORDER BY created_at ASC, id ASC"
            ).fetchall()

            selected_scans = []
            wanted_ids = set(scan_ids or [])
            wanted_domain = _extract_domain_key(domain) if domain else ""
            wanted_group = _clean_group_name(group_name) if group_name else ""

            for sr in all_scans:
                sid = str(sr["id"])
                if wanted_ids and sid in wanted_ids:
                    selected_scans.append(dict(sr))
                elif not wanted_ids and wanted_domain and _extract_domain_key(sr["base_url"]) == wanted_domain:
                    selected_scans.append(dict(sr))
                elif not wanted_ids and not wanted_domain and wanted_group and _clean_group_name(sr["group_name"]) == wanted_group:
                    selected_scans.append(dict(sr))

            if not selected_scans:
                raise ValueError("Нет подходящих сканов для объединения")

            latest_scan = selected_scans[-1]
            base_url = str(latest_scan["base_url"])
            dom_label = _extract_domain_key(base_url) or base_url
            final_title = " ".join(str(target_name or "").strip().split())[:200] or f"Сводная карта · {dom_label}"
            final_group = (
                _clean_group_name(target_group)
                if target_group is not None
                else (_clean_group_name(group_name) if group_name else _clean_group_name(latest_scan.get("group_name")))
            )

            # Собираем объединение ролей по всем исходным сканам
            role_privs: Dict[str, int] = {}
            src_ids = [str(s["id"]) for s in selected_scans]
            for s in selected_scans:
                cfg = read_field(dict(s), "config")
                for rc in cfg.get("roles", []):
                    rname = rc.get("name")
                    if isinstance(rname, str) and rname:
                        role_privs[rname] = max(role_privs.get(rname, 0), int(rc.get("privilege_level", 0)))

            placeholders = ",".join("?" for _ in src_ids)
            ep_rows = conn.execute(
                f"SELECT * FROM endpoints WHERE scan_id IN ({placeholders}) ORDER BY id ASC",
                src_ids,
            ).fetchall()
            rr_rows = conn.execute(
                f"SELECT * FROM role_responses WHERE scan_id IN ({placeholders}) ORDER BY id ASC",
                src_ids,
            ).fetchall()
            as_rows = conn.execute(
                f"SELECT * FROM assessments WHERE scan_id IN ({placeholders}) ORDER BY id ASC",
                src_ids,
            ).fetchall()

            # Сопоставление старого endpoint_id -> (method, normalized_path) и порядка скана
            scan_order = {sid: idx for idx, sid in enumerate(src_ids)}
            ep_key_by_old_id: Dict[int, Tuple[str, str]] = {}
            merged_eps: Dict[Tuple[str, str], Dict[str, Any]] = {}

            for er in ep_rows:
                ed = dict(er)
                old_id = int(ed["id"])
                key = (str(ed["method"]).upper(), str(ed["normalized_path"]))
                ep_key_by_old_id[old_id] = key
                roles_set = set(read_field(dict(ed), "discovered_by_roles"))
                tags_set = set(read_field(dict(ed), "tags"))
                srcs_set = {x.strip() for x in str(ed.get("discovery_source") or "merged").split(",") if x.strip()}
                s_idx = scan_order.get(str(ed["scan_id"]), 0)

                if key not in merged_eps:
                    merged_eps[key] = {
                        "method": key[0],
                        "normalized_path": key[1],
                        "sample_url": ed["sample_url"],
                        "sample_body": ed.get("sample_body"),
                        "sample_content_type": ed.get("sample_content_type"),
                        "roles": roles_set,
                        "tags": tags_set | {"merged"},
                        "sources": srcs_set,
                        "_last_idx": s_idx,
                    }
                else:
                    cur = merged_eps[key]
                    cur["roles"].update(roles_set)
                    cur["tags"].update(tags_set)
                    cur["sources"].update(srcs_set)
                    if s_idx >= cur["_last_idx"] and ed.get("sample_url"):
                        cur["sample_url"] = ed["sample_url"]
                        cur["_last_idx"] = s_idx
                    if ed.get("sample_body"):
                        cur["sample_body"] = ed["sample_body"]
                        cur["sample_content_type"] = ed.get("sample_content_type")

            # Лучший ответ для каждой пары (endpoint_key, role_name)
            def _resp_tier(rd: Dict[str, Any]) -> int:
                if rd.get("error") or not rd.get("status_code"):
                    return 0
                if int(rd["status_code"]) == 401 and int(rd.get("privilege_level") or 0) > 0:
                    return 1
                return 2

            best_resps: Dict[Tuple[Tuple[str, str], str], Tuple[Tuple[int, int], Dict[str, Any]]] = {}
            roles_seen_per_scan_ep: Dict[int, Set[str]] = {}
            for rr in rr_rows:
                rd = dict(rr)
                old_ep_id = int(rd["endpoint_id"])
                ep_key = ep_key_by_old_id.get(old_ep_id)
                if not ep_key:
                    continue
                rname = str(rd["role_name"])
                priv = int(rd.get("privilege_level") or 0)
                role_privs[rname] = max(role_privs.get(rname, 0), priv)
                roles_seen_per_scan_ep.setdefault(old_ep_id, set()).add(rname)

                rank = (_resp_tier(rd), scan_order.get(str(rd["scan_id"]), 0))
                prev = best_resps.get((ep_key, rname))
                if prev is None or rank >= prev[0]:
                    best_resps[(ep_key, rname)] = (rank, rd)

            # Лучшая исходная оценка для каждого endpoint_key
            verdict_priority = {
                "VULNERABLE_BFLA": 5,
                "VULNERABLE_UNAUTH": 5,
                "POTENTIAL_IDOR": 5,
                "SUSPICIOUS_REVIEW": 4,
                "OK_PROTECTED": 3,
                "OK_PUBLIC": 3,
                "OK_NOT_FOUND": 2,
                "SESSION_EXPIRED": 1,
            }
            best_assess: Dict[Tuple[str, str], Tuple[Tuple[int, int, int, int], Dict[str, Any], int]] = {}
            for ar in as_rows:
                ad = dict(ar)
                old_ep_id = int(ad["endpoint_id"])
                ep_key = ep_key_by_old_id.get(old_ep_id)
                if not ep_key:
                    continue
                role_cov = len(roles_seen_per_scan_ep.get(old_ep_id, set()))
                is_llm = 1 if str(ad.get("analyzed_by") or "").startswith("llm") else 0
                v_prio = verdict_priority.get(str(ad.get("verdict") or ""), 2)
                s_idx = scan_order.get(str(ad["scan_id"]), 0)
                rank = (role_cov, v_prio, is_llm, s_idx)
                prev = best_assess.get(ep_key)
                if prev is None or rank >= prev[0]:
                    best_assess[ep_key] = (rank, ad, role_cov)

            ordered_roles = [
                {"name": name, "privilege_level": lvl}
                for name, lvl in sorted(role_privs.items(), key=lambda x: x[1], reverse=True)
            ]
            if not ordered_roles:
                ordered_roles = [{"name": "admin", "privilege_level": 100}]

            now = _utc_now()
            conn.execute(
                """
                INSERT INTO scans (id, owner_pid, target_name, group_name, base_url, status, phase, progress, config_json, stats_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'running', 'merging', 50, ?, '{}', ?, ?)
                """,
                (
                    new_scan_id,
                    os.getpid(),
                    final_title,
                    final_group,
                    base_url,
                    json.dumps({"roles": ordered_roles}, ensure_ascii=False),
                    now,
                    now,
                ),
            )

            # Вставляем дедуплицированные эндпоинты, ответы ролей и оценки
            anomalies = 0
            review = 0
            ok_cnt = 0

            for ep_key in sorted(merged_eps.keys(), key=lambda k: (k[1], k[0])):
                ep_info = merged_eps[ep_key]
                cur = conn.execute(
                    """
                    INSERT INTO endpoints (scan_id, method, normalized_path, sample_url, sample_body, sample_content_type, discovery_source, discovered_by_roles_json, tags_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        new_scan_id,
                        ep_info["method"],
                        ep_info["normalized_path"],
                        ep_info["sample_url"],
                        ep_info["sample_body"],
                        ep_info["sample_content_type"],
                        ",".join(sorted(ep_info["sources"])) or "merged",
                        json.dumps(sorted(ep_info["roles"]), ensure_ascii=False),
                        json.dumps(sorted(ep_info["tags"]), ensure_ascii=False),
                        now,
                    ),
                )
                new_ep_id = int(cur.lastrowid)

                merged_role_resps_for_ep: Dict[str, Dict[str, Any]] = {}
                for r_obj in ordered_roles:
                    rname = r_obj["name"]
                    chosen = best_resps.get((ep_key, rname))
                    if not chosen:
                        continue
                    rd = chosen[1]
                    merged_role_resps_for_ep[rname] = rd
                    conn.execute(
                        """
                        INSERT INTO role_responses (
                            scan_id, endpoint_id, role_name, privilege_level, status_code,
                            effective_status, effective_meaning, content_type, body_size, body_hash,
                            body_preview, json_schema_summary, redirect_location, headers_json,
                            request_method, request_url, request_headers_json, request_body,
                            elapsed_ms, error, curl_command
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            new_scan_id,
                            new_ep_id,
                            rname,
                            int(rd.get("privilege_level") or r_obj["privilege_level"]),
                            rd.get("status_code"),
                            rd.get("effective_status"),
                            rd.get("effective_meaning"),
                            rd.get("content_type"),
                            rd.get("body_size", 0),
                            rd.get("body_hash"),
                            rd.get("body_preview"),
                            rd.get("json_schema_summary"),
                            rd.get("redirect_location"),
                            rd.get("headers_json") or "{}",
                            rd.get("request_method"),
                            rd.get("request_url"),
                            rd.get("request_headers_json") or "{}",
                            rd.get("request_body"),
                            rd.get("elapsed_ms", 0),
                            rd.get("error"),
                            rd.get("curl_command"),
                        ),
                    )

                existing_as = best_assess.get(ep_key)
                recomputed_as: Optional[Dict[str, Any]] = None
                # Если после слияния одиночных сканов у маршрута появилось больше ролей, чем было в любом отдельном скане — пересчитаем матрицу доступа!
                if evaluator is not None and merged_role_resps_for_ep and (
                    existing_as is None or len(merged_role_resps_for_ep) > existing_as[2]
                ):
                    recomputed_as = evaluator(
                        {
                            "method": ep_info["method"],
                            "normalized_path": ep_info["normalized_path"],
                            "discovered_by_roles": sorted(ep_info["roles"]),
                        },
                        ordered_roles,
                        merged_role_resps_for_ep,
                    )

                if recomputed_as is not None:
                    v_str = recomputed_as["verdict"]
                    conn.execute(
                        """
                        INSERT INTO assessments (
                            scan_id, endpoint_id, verdict, severity, confidence, expected_min_role,
                            affected_roles_json, deterministic_flags_json, role_evaluations_json, user_hint,
                            llm_explanation, llm_evidence, validator_status, validator_notes, analyzed_by, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            new_scan_id,
                            new_ep_id,
                            v_str,
                            recomputed_as["severity"],
                            float(recomputed_as.get("confidence", 0.0)),
                            recomputed_as.get("expected_min_role"),
                            json.dumps(recomputed_as.get("affected_roles", []), ensure_ascii=False),
                            json.dumps(recomputed_as.get("deterministic_flags", []), ensure_ascii=False),
                            json.dumps(recomputed_as.get("role_evaluations") or {}, ensure_ascii=False),
                            report_text(recomputed_as.get("user_hint") or ""),
                            report_text(recomputed_as.get("llm_explanation") or ""),
                            report_text(recomputed_as.get("llm_evidence") or ""),
                            recomputed_as.get("validator_status"),
                            report_text(recomputed_as.get("validator_notes")),
                            recomputed_as.get("analyzed_by", "heuristic"),
                            now,
                        ),
                    )
                elif existing_as is not None:
                    ad = existing_as[1]
                    v_str = str(ad["verdict"])
                    conn.execute(
                        """
                        INSERT INTO assessments (
                            scan_id, endpoint_id, verdict, severity, confidence, expected_min_role,
                            affected_roles_json, deterministic_flags_json, role_evaluations_json, user_hint,
                            llm_explanation, llm_evidence, validator_status, validator_notes, analyzed_by, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            new_scan_id,
                            new_ep_id,
                            v_str,
                            ad["severity"],
                            float(ad.get("confidence", 0.0)),
                            ad.get("expected_min_role"),
                            ad.get("affected_roles_json") or "[]",
                            ad.get("deterministic_flags_json") or "[]",
                            ad.get("role_evaluations_json") or "{}",
                            ad.get("user_hint") or "",
                            ad.get("llm_explanation") or "",
                            ad.get("llm_evidence") or "",
                            ad.get("validator_status"),
                            ad.get("validator_notes"),
                            ad.get("analyzed_by") or "heuristic",
                            now,
                        ),
                    )
                else:
                    v_str = ""

                if v_str in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR"):
                    anomalies += 1
                elif v_str in ("SUSPICIOUS_REVIEW", "SESSION_EXPIRED"):
                    review += 1
                elif v_str:
                    ok_cnt += 1

            log_msg = (
                f"Собрана сводная карта API из {len(src_ids)} сканов домена {dom_label}: "
                f"{len(merged_eps)} уникальных маршрутов (дубликаты исключены)."
            )
            conn.execute(
                "INSERT INTO scan_logs (scan_id, level, message, created_at) VALUES (?, 'INFO', ?, ?)",
                (new_scan_id, report_log(log_msg, "INFO"), now),
            )

            stats = {
                "total_endpoints": len(merged_eps),
                "anomalies_found": anomalies,
                "needs_review": review,
                "ok_endpoints": ok_cnt,
                "merged_scans_count": len(src_ids),
            }
            conn.execute(
                "UPDATE scans SET status='completed', phase='merged', progress=100, stats_json=?, updated_at=? WHERE id=?",
                (json.dumps(stats, ensure_ascii=False), _utc_now(), new_scan_id),
            )
            snapshot = self._matrix(conn, new_scan_id, summary_only=True)
            if snapshot["scan"] and snapshot["scan"]["status"] == "partial":
                conn.execute(
                    "UPDATE scans SET status='partial', error=? WHERE id=?",
                    (MESSAGES["RESULT_INCOMPLETE"], new_scan_id),
                )

            return {
                "scan_id": new_scan_id,
                "merged_scans_count": len(src_ids),
                "source_scan_ids": src_ids,
                "unique_endpoints": len(merged_eps),
            }

    def list_scans(self) -> List[Dict[str, Any]]:
        return self.history()["scans"]

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            return self._scan(conn, scan_id)

    def _scan(self, conn, scan_id):
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        logs = conn.execute(
            "SELECT level, message, created_at FROM scan_logs WHERE scan_id = ? ORDER BY id DESC LIMIT 120",
            (scan_id,),
        ).fetchall()
        data = scan_record(dict(row))
        data["group_name"] = data.get("group_name") or ""
        data["logs"] = [dict(log, message=report_log(log["message"], log["level"])) for log in reversed(logs)]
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
                roles = set(read_field(dict(existing), "discovered_by_roles"))
                roles.add(discovered_by_role)
                merged_tags = sorted(set(read_field(dict(existing), "tags")) | set(tags))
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
            item["discovered_by_roles"] = read_field(item, "discovered_by_roles")
            item["tags"] = read_field(item, "tags")
            out.append(item)
        return out

    def save_role_response(self, scan_id: str, endpoint_id: int, resp: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO role_responses (
                    scan_id, endpoint_id, role_name, privilege_level, status_code,
                    effective_status, effective_meaning,
                    content_type, body_size, body_hash, body_preview, json_schema_summary,
                    redirect_location, headers_json,
                    request_method, request_url, request_headers_json, request_body,
                    elapsed_ms, error, curl_command
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id, role_name) DO UPDATE SET
                    status_code=excluded.status_code,
                    effective_status=COALESCE(excluded.effective_status, role_responses.effective_status),
                    effective_meaning=COALESCE(excluded.effective_meaning, role_responses.effective_meaning),
                    content_type=excluded.content_type,
                    body_size=excluded.body_size,
                    body_hash=excluded.body_hash,
                    body_preview=excluded.body_preview,
                    json_schema_summary=excluded.json_schema_summary,
                    redirect_location=excluded.redirect_location,
                    headers_json=excluded.headers_json,
                    request_method=excluded.request_method,
                    request_url=excluded.request_url,
                    request_headers_json=excluded.request_headers_json,
                    request_body=excluded.request_body,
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
                    resp.get("effective_status"),
                    report_text(resp.get("effective_meaning")),
                    resp.get("content_type"),
                    resp.get("body_size", 0),
                    resp.get("body_hash"),
                    report_text(resp.get("body_preview")),
                    resp.get("json_schema_summary"),
                    report_url(resp.get("redirect_location")),
                    json.dumps(report_headers(resp.get("headers") or {}), ensure_ascii=False),
                    resp.get("request_method"),
                    report_url(resp.get("request_url")),
                    json.dumps(report_request_headers(resp.get("request_headers") or {}), ensure_ascii=False),
                    report_text(resp.get("request_body")),
                    resp.get("elapsed_ms", 0),
                    report_error(resp.get("error")),
                    report_command(resp.get("curl_command")),
                ),
            )

    def update_role_effective_status(
        self, endpoint_id: int, role_name: str, effective_status: Optional[int], effective_meaning: Optional[str]
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE role_responses SET effective_status = ?, effective_meaning = ? WHERE endpoint_id = ? AND role_name = ?",
                (effective_status, report_text(effective_meaning), endpoint_id, role_name),
            )

    def save_assessment(self, scan_id: str, endpoint_id: int, assessment: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessments (
                    scan_id, endpoint_id, verdict, severity, confidence, expected_min_role,
                    affected_roles_json, deterministic_flags_json, role_evaluations_json, user_hint,
                    llm_explanation, llm_evidence, validator_status, validator_notes, analyzed_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    verdict=excluded.verdict,
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    expected_min_role=excluded.expected_min_role,
                    affected_roles_json=excluded.affected_roles_json,
                    deterministic_flags_json=excluded.deterministic_flags_json,
                    role_evaluations_json=excluded.role_evaluations_json,
                    user_hint=excluded.user_hint,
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
                    json.dumps(assessment.get("role_evaluations") or {}, ensure_ascii=False),
                    report_text(assessment.get("user_hint") or ""),
                    report_text(assessment.get("llm_explanation") or ""),
                    report_text(assessment.get("llm_evidence") or ""),
                    assessment.get("validator_status"),
                    report_text(assessment.get("validator_notes")),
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
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN")
            return self._matrix(conn, scan_id)

    def _matrix(self, conn, scan_id, *, summary_only=False):
        scan = self._scan(conn, scan_id)
        if not scan:
            return {"scan": None, "roles": [], "rows": []}

        base_url = scan["base_url"].rstrip("/")
        # Do not materialize body previews or credentials when finalizing a status.
        ep_cols = "id, method, normalized_path, discovered_by_roles_json, tags_json" if summary_only else "*"
        rr_cols = "endpoint_id, role_name, privilege_level, headers_json, status_code, error" if summary_only else "*"
        assessment_cols = "endpoint_id, affected_roles_json, deterministic_flags_json" if summary_only else "*"
        endpoints = conn.execute(
            f"SELECT {ep_cols} FROM endpoints WHERE scan_id = ? ORDER BY normalized_path ASC, method ASC",
            (scan_id,),
        ).fetchall()
        responses = conn.execute(
            f"SELECT {rr_cols} FROM role_responses WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        assessments = conn.execute(
            f"SELECT {assessment_cols} FROM assessments WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        decisions = [] if summary_only else conn.execute(
            "SELECT * FROM human_decisions WHERE base_url = ?", (base_url,)
        ).fetchall()
        resp_by_ep: Dict[int, Dict[str, Any]] = {}
        role_meta: Dict[str, int] = {}
        for r in responses:
            item = dict(r)
            # Apply the same policy to rows saved by older versions.
            item["headers"] = report_headers(read_field(item, "headers"))
            if not summary_only:
                item["request_headers"] = report_request_headers(read_field(item, "request_headers"))
                item["request_url"] = report_url(item.get("request_url"))
                item["request_body"] = report_text(item.get("request_body"))
                item["curl_command"] = report_command(item["curl_command"])
                item["redirect_location"] = report_url(item["redirect_location"])
                item["body_preview"] = report_text(item["body_preview"])
            item["error"] = report_error(item["error"])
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
            item["affected_roles"] = read_field(item, "affected_roles")
            item["deterministic_flags"] = read_field(item, "deterministic_flags")
            if not summary_only:
                item["role_evaluations"] = read_field(item, "role_evaluations")
            assess_by_ep[item["endpoint_id"]] = item

        dec_by_key = {
            (d["method"], d["normalized_path"]): dict(d) for d in decisions
        }

        config_damaged = bool(scan.get("config_damaged"))
        rows = []
        for ep in endpoints:
            ep_dict = dict(ep)
            # Sample fields are shared by the route, not a per-role HTTP transcript.
            if not summary_only:
                ep_dict["sample_url"] = report_url(ep_dict["sample_url"])
                ep_dict["sample_body"] = report_text(ep_dict["sample_body"])
            ep_dict["discovered_by_roles"] = read_field(ep_dict, "discovered_by_roles")
            ep_dict["tags"] = read_field(ep_dict, "tags")
            ep_dict["responses"] = resp_by_ep.get(ep_dict["id"], {})
            ep_dict["assessment"] = assess_by_ep.get(ep_dict["id"])
            ep_dict["human_decision"] = dec_by_key.get((ep_dict["method"], ep_dict["normalized_path"]))
            ep_dict["result_code"] = report_row_state(ep_dict, ordered_roles, config_damaged)
            if ep_dict.get("warnings"):
                warning(scan, "DATA_CORRUPTED")
            if ep_dict["result_code"]:
                warning(scan, "RESULT_INCOMPLETE")
            if not summary_only:
                rows.append(ep_dict)

        if scan["status"] == "completed" and conn.execute(
            "SELECT 1 FROM scan_logs WHERE scan_id=? AND level='ERROR' LIMIT 1", (scan_id,)
        ).fetchone():
            warning(scan, "RESULT_INCOMPLETE")
        if scan["status"] == "completed" and scan.get("warnings"):
            scan.update(status="partial", error_code="RESULT_INCOMPLETE", error=MESSAGES["RESULT_INCOMPLETE"])
            for key in ("anomalies_found", "needs_review"):
                scan["stats"].pop(key, None)

        return {
            "scan": {
                "id": scan["id"],
                "target_name": scan["target_name"],
                "group_name": scan.get("group_name") or "",
                "base_url": scan["base_url"],
                "status": scan["status"],
                "phase": scan["phase"],
                "progress": scan["progress"],
                "stats": scan["stats"],
                "error": scan["error"],
                "error_code": scan["error_code"],
                "warnings": scan.get("warnings", []),
                "created_at": scan["created_at"],
                "updated_at": scan["updated_at"],
                "logs": scan["logs"],
            },
            "roles": ordered_roles,
            "rows": rows,
        }
