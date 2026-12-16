import asyncio
import secrets
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin

from .config import AppConfig
from .http_client import RoleHttpClientPool
from .normalizer import infer_path_tags, normalize_path

# Built-in high-signal web & API discovery paths (zero external dependencies)
DEFAULT_WEB_API_WORDLIST = [
    # Admin & management panels / APIs
    "/admin",
    "/admin/users",
    "/admin/settings",
    "/admin/audit",
    "/admin/logs",
    "/admin/config",
    "/admin/roles",
    "/admin/export",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/health",
    "/api/status",
    "/api/version",
    "/api/me",
    "/api/profile",
    "/api/users",
    "/api/v1/users",
    "/api/v1/user",
    "/api/v1/me",
    "/api/v1/profile",
    "/api/v1/admin",
    "/api/v1/admin/users",
    "/api/v1/admin/settings",
    "/api/v1/admin/config",
    "/api/v1/admin/logs",
    "/api/v1/admin/audit",
    "/api/v1/admin/export",
    "/api/v1/admin/export-audit",
    "/api/v1/admin/roles",
    "/api/v1/admin/stats",
    "/api/v1/internal",
    "/api/v1/internal/config",
    "/api/v1/internal/debug",
    "/api/v1/internal/debug-config",
    "/api/v1/internal/metrics",
    "/api/v1/internal/health",
    "/api/v1/reports",
    "/api/v1/reports/all",
    "/api/v1/reports/export",
    "/api/v1/orders",
    "/api/v1/orders/1",
    "/api/v1/billing",
    "/api/v1/invoices",
    "/api/v1/settings",
    "/api/v1/config",
    "/api/v1/roles",
    "/api/v1/permissions",
    "/api/v1/keys",
    "/api/v1/tokens",
    "/api/v1/webhooks",
    "/api/v1/public/info",
    "/api/v1/public/currencies",
    # Docs / GraphQL / Actuator / Debug
    "/graphql",
    "/api/graphql",
    "/docs",
    "/redoc",
    "/swagger",
    "/swagger-ui",
    "/swagger-ui.html",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/actuator/mappings",
    "/metrics",
    "/health",
    "/healthz",
    "/readyz",
    "/debug",
    "/debug/vars",
    "/internal",
    "/management",
    "/dashboard",
    "/settings",
    "/profile",
    "/users",
    "/reports",
    "/billing",
    "/audit",
]

INTERESTING_STATUS_CODES = {200, 201, 202, 204, 301, 302, 307, 308, 400, 401, 403, 405, 422}


class Soft404Baseline:
    """Calibrates how the target responds to guaranteed non-existent paths (handles SPA 200 fallbacks)."""

    def __init__(self, samples: List[Dict[str, object]]) -> None:
        self.hashes: Set[str] = {str(s["body_hash"]) for s in samples if s.get("body_hash")}
        self.sizes: List[int] = [int(s.get("body_size") or 0) for s in samples]
        self.statuses: Set[int] = {int(s["status_code"]) for s in samples if s.get("status_code")}
        self.redirects: Set[str] = {str(s["redirect_location"]) for s in samples if s.get("redirect_location")}

    def is_soft_404(self, resp: Dict[str, object]) -> bool:
        status = resp.get("status_code")
        if status == 404 or status is None:
            return True
        body_hash = resp.get("body_hash")
        if body_hash and str(body_hash) in self.hashes:
            return True
        loc = resp.get("redirect_location")
        if status in (301, 302, 307, 308) and loc and str(loc) in self.redirects:
            return True
        # SPA fallback heuristic: same status as random 404 probe & body size within +-24 bytes (e.g. dynamic nonce)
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
        f"/__rbac_atlas_nonexistent_{secrets.token_hex(6)}",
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


def derive_prefix_expansions(existing_paths: List[str]) -> List[str]:
    """Generate smart sibling paths from already discovered API prefixes (e.g. /api/v2/billing -> /api/v2/billing/export)."""
    prefixes: Set[str] = set()
    for path in existing_paths:
        parts = [p for p in path.split("/") if p and not p.startswith("{")]
        if len(parts) >= 2:
            prefixes.add("/" + "/".join(parts[:2]))
        if len(parts) >= 3:
            prefixes.add("/" + "/".join(parts[:3]))

    common_suffixes = [
        "admin", "all", "list", "export", "config", "settings", "debug",
        "audit", "logs", "users", "roles", "stats", "internal", "health", "metrics",
    ]
    expanded: List[str] = []
    for pref in sorted(prefixes)[:15]:
        for suf in common_suffixes:
            expanded.append(f"{pref}/{suf}")
    return expanded


async def run_directory_fuzzer(
    config: AppConfig,
    pool: RoleHttpClientPool,
    existing_paths: List[str],
    llm_generated_paths: List[str],
    log: Callable[[str], None],
) -> List[Dict[str, object]]:
    """
    Async directory & API route fuzzer with soft-404 calibration and 405 method probing.
    Runs under the highest-privileged role so admin-only routes are discovered for RBAC testing.
    """
    base_url = config.target.base_url
    roles = config.sorted_roles_desc()
    probe_role = roles[0].name if roles else "admin"

    log(f"[Fuzzer] Калибровка soft-404 / SPA-fallback под ролью '{probe_role}'...")
    baseline = await calibrate_soft_404(base_url, probe_role, pool)

    existing_norm = {normalize_path(p) for p in existing_paths}
    candidates: List[str] = []
    seen: Set[str] = set()

    combined = (
        DEFAULT_WEB_API_WORDLIST
        + derive_prefix_expansions(existing_paths)
        + llm_generated_paths
        + load_custom_wordlist(config.fuzzing.custom_wordlist_path)
    )
    for path in combined:
        clean = "/" + path.strip().lstrip("/")
        if clean in seen or normalize_path(clean) in existing_norm:
            continue
        seen.add(clean)
        candidates.append(clean)

    log(
        f"[Fuzzer] Запуск фаззинга {len(candidates)} кандидатов "
        f"(включая {len(llm_generated_paths)} от LLM)..."
    )

    found: List[Dict[str, object]] = []

    async def _probe(path: str) -> None:
        url = urljoin(base_url + "/", path.lstrip("/"))
        resp = await pool.request(probe_role, "GET", url, max_preview_chars=1500)
        status = resp.get("status_code")
        if status not in INTERESTING_STATUS_CODES:
            return
        if baseline.is_soft_404(resp):
            return

        tags = infer_path_tags(path) + ["fuzzed"]
        if status == 405:
            tags.append("method-405")
            # Discover allowed methods from Allow header or OPTIONS
            allow_hdr = (resp.get("headers") or {}).get("allow", "")
            methods = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
            if not methods and config.fuzzing.probe_405_methods:
                opt_resp = await pool.request(probe_role, "OPTIONS", url, max_preview_chars=300)
                opt_allow = (opt_resp.get("headers") or {}).get("allow", "")
                methods = [m.strip().upper() for m in opt_allow.split(",") if m.strip()]
            recorded_method = "POST" if "POST" in methods else "GET"
            found.append(
                {
                    "method": recorded_method,
                    "normalized_path": normalize_path(url),
                    "sample_url": url,
                    "discovery_source": "fuzz",
                    "discovered_by_role": probe_role,
                    "tags": tags + ([f"allow:{','.join(methods)}"] if methods else []),
                }
            )
            return

        found.append(
            {
                "method": "GET",
                "normalized_path": normalize_path(url),
                "sample_url": url,
                "discovery_source": "fuzz",
                "discovered_by_role": probe_role,
                "tags": tags,
            }
        )

    await asyncio.gather(*[_probe(p) for p in candidates])
    log(f"[Fuzzer] Завершён: обнаружено {len(found)} новых активных путей/эндпоинтов")
    return found
