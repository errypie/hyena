import asyncio
import json
import secrets
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set
from urllib.parse import urljoin

from .config import AppConfig, RoleConfig
from .http_client import RoleHttpClientPool
from .normalizer import infer_path_tags, normalize_path

# Expanded high-signal web & API discovery paths (zero external dependencies)
DEFAULT_WEB_API_WORDLIST = [
    # Admin & management UI / APIs
    "/admin", "/admin/users", "/admin/settings", "/admin/audit", "/admin/logs",
    "/admin/config", "/admin/roles", "/admin/permissions", "/admin/export", "/admin/dashboard",
    "/admin/system", "/admin/health", "/admin/metrics", "/admin/jobs", "/admin/queues",
    "/administration", "/management", "/manage", "/portal", "/console", "/backoffice",
    # Versioned API roots & core resources
    "/api", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/rest", "/bff",
    "/api/health", "/api/status", "/api/version", "/api/info", "/api/config",
    "/api/me", "/api/profile", "/api/user", "/api/users", "/api/roles", "/api/permissions",
    "/api/settings", "/api/audit", "/api/logs", "/api/reports", "/api/export",
    "/api/admin", "/api/admin/users", "/api/admin/settings", "/api/admin/config",
    "/api/admin/audit", "/api/admin/logs", "/api/admin/roles", "/api/admin/stats",
    "/api/internal", "/api/internal/config", "/api/internal/health", "/api/internal/metrics",
    # /api/v1 resources
    "/api/v1/users", "/api/v1/user", "/api/v1/me", "/api/v1/profile", "/api/v1/account",
    "/api/v1/accounts", "/api/v1/orgs", "/api/v1/organizations", "/api/v1/tenants",
    "/api/v1/teams", "/api/v1/groups", "/api/v1/members", "/api/v1/invites",
    "/api/v1/admin", "/api/v1/admin/users", "/api/v1/admin/settings", "/api/v1/admin/config",
    "/api/v1/admin/logs", "/api/v1/admin/audit", "/api/v1/admin/export", "/api/v1/admin/export-audit",
    "/api/v1/admin/roles", "/api/v1/admin/permissions", "/api/v1/admin/stats", "/api/v1/admin/jobs",
    "/api/v1/internal", "/api/v1/internal/config", "/api/v1/internal/debug",
    "/api/v1/internal/debug-config", "/api/v1/internal/metrics", "/api/v1/internal/health",
    "/api/v1/internal/users", "/api/v1/internal/flags", "/api/v1/internal/feature-flags",
    "/api/v1/reports", "/api/v1/reports/all", "/api/v1/reports/export",
    "/api/v1/orders", "/api/v1/orders/1", "/api/v1/payments", "/api/v1/transactions",
    "/api/v1/billing", "/api/v1/invoices", "/api/v1/subscriptions",
    "/api/v1/settings", "/api/v1/config", "/api/v1/feature-flags", "/api/v1/flags",
    "/api/v1/roles", "/api/v1/permissions", "/api/v1/keys", "/api/v1/api-keys",
    "/api/v1/tokens", "/api/v1/sessions", "/api/v1/webhooks", "/api/v1/integrations",
    "/api/v1/files", "/api/v1/documents", "/api/v1/uploads", "/api/v1/downloads",
    "/api/v1/notifications", "/api/v1/messages", "/api/v1/tasks", "/api/v1/projects",
    "/api/v1/tickets", "/api/v1/search", "/api/v1/analytics", "/api/v1/stats",
    "/api/v1/public/info", "/api/v1/public/currencies", "/api/v1/public/config",
    # /api/v2 mirrors
    "/api/v2/users", "/api/v2/me", "/api/v2/admin", "/api/v2/admin/users",
    "/api/v2/settings", "/api/v2/reports", "/api/v2/orders", "/api/v2/config",
    # Docs / GraphQL / Spring Actuator / Ops / Debug
    "/graphql", "/api/graphql", "/v1/graphql", "/graphiql",
    "/docs", "/redoc", "/swagger", "/swagger-ui", "/swagger-ui.html", "/api-docs",
    "/actuator", "/actuator/health", "/actuator/info", "/actuator/env",
    "/actuator/mappings", "/actuator/beans", "/actuator/metrics", "/actuator/prometheus",
    "/metrics", "/prometheus", "/health", "/healthz", "/readyz", "/livez", "/status",
    "/debug", "/debug/vars", "/debug/pprof", "/internal", "/phpinfo.php",
    "/dashboard", "/settings", "/profile", "/users", "/reports", "/billing", "/audit", "/logs",
]

RECURSIVE_SUBPATHS = [
    "admin", "all", "list", "export", "import", "config", "settings", "debug",
    "audit", "logs", "users", "roles", "permissions", "stats", "internal",
    "health", "metrics", "search", "summary", "details", "1", "me", "keys", "tokens",
]

INTERESTING_STATUS_CODES = {200, 201, 202, 204, 301, 302, 307, 308, 400, 401, 403, 405, 422}


class Soft404Baseline:
    """Calibrates how the target responds to guaranteed non-existent paths (handles SPA 200 fallbacks)."""

    def __init__(self, samples: List[Dict[str, Any]]) -> None:
        self.hashes: Set[str] = {str(s["body_hash"]) for s in samples if s.get("body_hash")}
        self.sizes: List[int] = [int(s.get("body_size") or 0) for s in samples]
        self.statuses: Set[int] = {int(s["status_code"]) for s in samples if s.get("status_code")}
        self.redirects: Set[str] = {str(s["redirect_location"]) for s in samples if s.get("redirect_location")}

    def is_soft_404(self, resp: Dict[str, Any]) -> bool:
        status = resp.get("status_code")
        if status == 404 or status is None:
            return True
        body_hash = resp.get("body_hash")
        if body_hash and str(body_hash) in self.hashes:
            return True
        loc = resp.get("redirect_location")
        if status in (301, 302, 307, 308) and loc and str(loc) in self.redirects:
            return True
        size = int(resp.get("body_size") or 0)
        if status in self.statuses and status in (200, 404):
            for base_size in self.sizes:
                if base_size > 0 and abs(size - base_size) <= 24:
                    return True
        return False


async def calibrate_soft_404(
    base_url: str, role_name: str, pool: RoleHttpClientPool
) -> Soft404Baseline:
    probe_paths = [
        f"/__hyena_nonexistent_{secrets.token_hex(6)}",
        f"/api/v1/__nonexistent_{secrets.token_hex(6)}",
        f"/admin/__nonexistent_{secrets.token_hex(6)}",
    ]
    samples = []
    for p in probe_paths:
        url = urljoin(base_url + "/", p.lstrip("/"))
        samples.append(await pool.request(role_name, "GET", url, max_preview_chars=500))
    return Soft404Baseline(samples)


def load_custom_wordlist(path: Optional[str]) -> List[str]:
    if not path:
        return []
    p = Path(path)
    if not p.exists():
        return []
    words = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        w = line.strip()
        if not w or w.startswith("#"):
            continue
        if not w.startswith("/"):
            w = "/" + w
        words.append(w)
    return words


def derive_prefix_expansions(paths: List[str], max_prefixes: int = 25) -> List[str]:
    """Generate smart sibling/child paths from discovered API prefixes."""
    prefixes: Set[str] = set()
    for path in paths:
        parts = [p for p in path.split("/") if p and not p.startswith("{")]
        if len(parts) >= 1:
            prefixes.add("/" + parts[0])
        if len(parts) >= 2:
            prefixes.add("/" + "/".join(parts[:2]))
        if len(parts) >= 3:
            prefixes.add("/" + "/".join(parts[:3]))

    # Prioritize API/admin prefixes
    ordered = sorted(
        prefixes,
        key=lambda p: (0 if any(k in p.lower() for k in ("api", "v1", "v2", "admin", "internal", "rest")) else 1, p),
    )[:max_prefixes]

    expanded: List[str] = []
    for pref in ordered:
        for suf in RECURSIVE_SUBPATHS:
            expanded.append(f"{pref}/{suf}")
    return expanded


async def _run_ffuf_batch(
    config: AppConfig,
    role: RoleConfig,
    candidates: List[str],
    log: Callable[[str], None],
) -> Optional[List[Dict[str, Any]]]:
    """
    Optional ffuf accelerator (when ffuf binary is installed AND no mTLS client cert is needed,
    since ffuf handles cookies/headers/auto-calibration cleanly at high speed).
    Returns list of found endpoints or None if ffuf cannot/should not be used.
    """
    ffuf_bin = shutil.which("ffuf")
    if not ffuf_bin or not config.fuzzing.use_ffuf_if_available:
        return None
    # Fall back to Python httpx fuzzer when mTLS client cert or custom CA is required
    if role.client_cert_path or config.tls.client_cert_path or config.tls.ca_cert_path:
        return None
    if len(candidates) < 250:
        # For smaller batches our async httpx fuzzer is equally fast and handles TLS/soft-404 natively
        return None

    log(f"[Fuzzer/ffuf] Обнаружен ffuf, ускоряем фаззинг {len(candidates)} кандидатов...")
    with tempfile.TemporaryDirectory(prefix="hyena_ffuf_") as tmpdir:
        wl_path = Path(tmpdir) / "wordlist.txt"
        out_path = Path(tmpdir) / "out.json"
        wl_path.write_text("\n".join(c.lstrip("/") for c in candidates), encoding="utf-8")

        cmd = [
            ffuf_bin,
            "-u", f"{config.target.base_url}/FUZZ",
            "-w", str(wl_path),
            "-ac",
            "-mc", "200,201,202,204,301,302,307,308,400,401,403,405,422",
            "-rate", str(max(1, int(config.replay.requests_per_second))),
            "-t", str(max(1, config.replay.concurrency)),
            "-timeout", str(max(3, int(config.replay.timeout_seconds))),
            "-o", str(out_path),
            "-of", "json",
            "-s",
        ]
        cookies = role.normalized_cookies()
        if cookies:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in cookies.items())
            cmd.extend(["-H", f"Cookie: {cookie_hdr}"])
        for k, v in role.headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE
            )
            await asyncio.wait_for(proc.communicate(), timeout=300.0)
            if not out_path.exists():
                return None
            raw = json.loads(out_path.read_text(encoding="utf-8", errors="replace"))
            results = []
            for item in raw.get("results", []):
                url = item.get("url")
                status = item.get("status")
                if not url:
                    continue
                norm = normalize_path(url)
                tags = infer_path_tags(norm) + ["fuzzed", "ffuf"]
                if status == 405:
                    tags.append("method-405")
                results.append(
                    {
                        "method": "POST" if status == 405 else "GET",
                        "normalized_path": norm,
                        "sample_url": url,
                        "discovery_source": "fuzz-ffuf",
                        "discovered_by_role": role.name,
                        "tags": tags,
                    }
                )
            log(f"[Fuzzer/ffuf] Найдено {len(results)} активных путей")
            return results
        except Exception as exc:
            log(f"[Fuzzer/ffuf] Ошибка ffuf ({exc}), переключаемся на встроенный Python-фаззер")
            return None


async def run_directory_fuzzer(
    config: AppConfig,
    pool: RoleHttpClientPool,
    existing_paths: List[str],
    llm_generated_paths: List[str],
    log: Callable[[str], None],
) -> List[Dict[str, Any]]:
    """
    Multi-level recursive directory & API route fuzzer with soft-404 calibration,
    405 method probing, and optional ffuf acceleration for large custom wordlists.
    """
    base_url = config.target.base_url
    roles = config.sorted_roles_desc()
    probe_role = roles[0] if roles else RoleConfig(name="admin")

    log(f"[Fuzzer] Калибровка soft-404 / SPA-fallback под ролью '{probe_role.name}'...")
    baseline = await calibrate_soft_404(base_url, probe_role.name, pool)

    visited_norm: Set[str] = {normalize_path(p) for p in existing_paths}
    all_found: List[Dict[str, Any]] = []

    async def _probe_batch(candidates: List[str], round_label: str) -> List[Dict[str, Any]]:
        if not candidates:
            return []

        # Use ffuf if installed and batch is large
        ffuf_res = await _run_ffuf_batch(config, probe_role, candidates, log)
        if ffuf_res is not None:
            return ffuf_res

        log(f"[Fuzzer {round_label}] Проверка {len(candidates)} путей...")
        round_found: List[Dict[str, Any]] = []

        async def _probe(path: str) -> None:
            url = urljoin(base_url + "/", path.lstrip("/"))
            resp = await pool.request(probe_role.name, "GET", url, max_preview_chars=1500)
            status = resp.get("status_code")
            if status not in INTERESTING_STATUS_CODES:
                return
            if baseline.is_soft_404(resp):
                return

            tags = infer_path_tags(path) + ["fuzzed"]
            if status == 405:
                tags.append("method-405")
                allow_hdr = (resp.get("headers") or {}).get("allow", "")
                methods = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
                if not methods and config.fuzzing.probe_405_methods:
                    opt_resp = await pool.request(probe_role.name, "OPTIONS", url, max_preview_chars=300)
                    opt_allow = (opt_resp.get("headers") or {}).get("allow", "")
                    methods = [m.strip().upper() for m in opt_allow.split(",") if m.strip()]
                recorded_method = "POST" if "POST" in methods else "GET"
                round_found.append(
                    {
                        "method": recorded_method,
                        "normalized_path": normalize_path(url),
                        "sample_url": url,
                        "discovery_source": "fuzz",
                        "discovered_by_role": probe_role.name,
                        "tags": tags + ([f"allow:{','.join(methods)}"] if methods else []),
                    }
                )
                return

            round_found.append(
                {
                    "method": "GET",
                    "normalized_path": normalize_path(url),
                    "sample_url": url,
                    "discovery_source": "fuzz",
                    "discovered_by_role": probe_role.name,
                    "tags": tags,
                }
            )

        await asyncio.gather(*[_probe(p) for p in candidates])
        return round_found

    def _dedup_candidates(raw_paths: List[str]) -> List[str]:
        out: List[str] = []
        for path in raw_paths:
            clean = "/" + path.strip().lstrip("/")
            norm = normalize_path(clean)
            if norm in visited_norm:
                continue
            visited_norm.add(norm)
            out.append(clean)
        return out

    # Round 1: built-in + prefix expansions from crawl/HAR + LLM contextual wordlist + custom wordlist
    round1_candidates = _dedup_candidates(
        DEFAULT_WEB_API_WORDLIST
        + derive_prefix_expansions(existing_paths)
        + llm_generated_paths
        + load_custom_wordlist(config.fuzzing.custom_wordlist_path)
    )
    found_r1 = await _probe_batch(round1_candidates, "Раунд 1")
    all_found.extend(found_r1)
    log(f"[Fuzzer Раунд 1] Найдено {len(found_r1)} новых путей")

    # Round 2+ (Recursive expansion on newly discovered directories/API prefixes!)
    prev_found = found_r1
    for depth in range(2, max(1, config.fuzzing.recursive_depth) + 1):
        if not prev_found:
            break
        new_paths = [str(item["normalized_path"]) for item in prev_found]
        next_candidates = _dedup_candidates(derive_prefix_expansions(new_paths, max_prefixes=15))
        if not next_candidates:
            break
        found_next = await _probe_batch(next_candidates, f"Раунд {depth} (рекурсия)")
        all_found.extend(found_next)
        log(f"[Fuzzer Раунд {depth}] Найдено ещё {len(found_next)} вложенных путей")
        prev_found = found_next

    log(f"[Fuzzer] Всего обнаружено {len(all_found)} новых активных путей/эндпоинтов")
    return all_found
