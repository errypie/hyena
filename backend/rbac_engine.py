import asyncio
import difflib
import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from .config import AppConfig, RoleConfig
from .crawler import discover_from_crawl
from .fuzzer import calibrate_soft_404, run_directory_fuzzer
from .har_importer import parse_har_data, parse_har_file
from .http_client import RoleHttpClientPool
from .idor_engine import run_horizontal_idor_phase
from .llm_agents import LLMAgentSuite
from .storage import Storage

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

SOFT_DENY_PATTERNS = re.compile(
    r"(access\s*denied|forbidden|unauthorized|not\s*authorized|permission\s*denied|"
    r"insufficient\s*privileges|requires?\s*admin|admin\s*only|"
    r"недостаточно\s*прав|доступ\s*запрещ|нет\s*прав)",
    re.IGNORECASE,
)

SOFT_LOGIN_PATTERNS = re.compile(
    r"(please\s*log\s*in|sign\s*in\s*to|session\s*expired|login\s*required|"
    r"требуется\s*авторизац|войдите\s*в\s*систему|вход\s*в\s*систему|сессия\s*истекл|"
    r"<form[^>]+(?:login|signin|auth))",
    re.IGNORECASE,
)

SOFT_404_PATTERNS = re.compile(
    r"(page\s*not\s*found|404\s*not\s*found|resource\s*not\s*found|cannot\s*get\s*/|"
    r"страница\s*не\s*найден|ничего\s*не\s*найдено|ошибка\s*404|<title>\s*404)",
    re.IGNORECASE,
)

LOGIN_REDIRECT_HINTS = ("login", "signin", "auth", "sso", "oauth")
PUBLIC_PATH_HINTS = ("/public/", "/health", "/healthz", "/readyz", "/status", "/version", "/robots.txt", "/favicon")
SENSITIVE_PATH_HINTS = (
    "/admin", "/internal", "/debug", "/config", "/audit", "/export",
    "/users", "/roles", "/permissions", "/metrics", "/actuator", "/billing",
)


def _classify_single_response(
    resp: Dict[str, Any],
    soft404_hashes: Optional[set] = None,
    endpoint_path: str = "",
) -> Tuple[int, str, bool]:
    """
    Deterministic effective status classification for a single role response.
    Returns (effective_status, meaning, is_auth_failure).
    """
    status = resp.get("status_code")
    if status is None:
        return 0, "Нет ответа", False
    if status == 401:
        return 401, "HTTP 401 · Не авторизован", True
    if status == 403:
        return 403, "HTTP 403 · Доступ запрещён", False
    if status == 404:
        return 404, "HTTP 404 · Не найдено", False
    if status == 405:
        return 405, "HTTP 405 · Требуется другой метод", False
    if status >= 500:
        return status, f"HTTP {status} · Ошибка сервера", False

    loc = (resp.get("redirect_location") or "").lower()
    if status in (301, 302, 303, 307, 308) and any(h in loc for h in LOGIN_REDIRECT_HINTS):
        return 401, f"Редирект на вход ({resp.get('redirect_location')})", True

    body = (resp.get("body_preview") or "").strip()
    bhash = resp.get("body_hash")

    # Structural match against calibrated non-existent URL -> guaranteed SPA fallback / soft-404!
    if (
        status == 200
        and soft404_hashes
        and bhash in soft404_hashes
        and endpoint_path not in ("/", "/index.html")
    ):
        return 404, "SPA-заглушка / Мягкий 404 (совпадает с несуществующим URL)", False

    if status == 200 and body:
        # Check soft-404 HTML/JSON ("200 OK" + "Страница не найдена")
        if SOFT_404_PATTERNS.search(body[:3000]):
            return 404, "Мягкий 404 (в теле 'Страница не найдена')", False

        # Empty SPA HTML shell returned on an /api/... endpoint -> gateway fallback 404!
        if body.startswith("[SPA HTML-оболочка") and any(
            p in endpoint_path.lower() for p in ("/api/", "/v1/", "/v2/", "/rest/", "/graphql")
        ):
            return 404, "API вернул пустую SPA HTML-оболочку вместо JSON (404 fallback)", False

        # Check JSON error envelope like {"ok": false, "error": "Access denied"}
        if body.startswith("{"):
            try:
                obj = json.loads(body)
                if isinstance(obj, dict):
                    if obj.get("ok") is False or obj.get("success") is False:
                        if SOFT_DENY_PATTERNS.search(body):
                            return 403, "Мягкий 403 JSON (ok=false + запрет)", False
                        if SOFT_LOGIN_PATTERNS.search(body):
                            return 401, "Мягкий 401 JSON (требуется вход)", True
                    if set(obj.keys()) <= {"error", "message", "detail", "code", "status"}:
                        if SOFT_DENY_PATTERNS.search(body):
                            return 403, "Мягкий 403 JSON (отказ в доступе)", False
                        if SOFT_LOGIN_PATTERNS.search(body):
                            return 401, "Мягкий 401 JSON (не авторизован)", True
            except Exception:
                pass

        if len(body) < 3500 and SOFT_LOGIN_PATTERNS.search(body):
            return 401, "Мягкий 401 (форма входа / истекла сессия)", True
        if len(body) < 1500 and SOFT_DENY_PATTERNS.search(body):
            return 403, "Мягкий 403 (отказ в теле ответа)", False

    return status, f"HTTP {status} · Получен ответ ({resp.get('body_size', 0)} Б)", False


def _is_empty_collection_or_body(resp: Dict[str, Any]) -> bool:
    body = (resp.get("body_preview") or "").strip()
    if not body or body in ("[]", "{}", "null"):
        return True
    if body.startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                non_empty_list = any(isinstance(v, list) and len(v) > 0 for v in obj.values())
                has_empty_list = any(isinstance(v, list) and len(v) == 0 for v in obj.values())
                if has_empty_list and not non_empty_list and len(obj) <= 4:
                    return True
        except Exception:
            pass
    return False


def _body_similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return round(difflib.SequenceMatcher(None, a[:2000], b[:2000]).ratio(), 3)


def evaluate_deterministic(
    endpoint: Dict[str, Any],
    roles_desc: List[RoleConfig],
    responses_by_role: Dict[str, Dict[str, Any]],
    soft404_hashes: Optional[set] = None,
) -> Tuple[Dict[str, Any], bool]:
    """
    Fast deterministic RBAC evaluator (also populates per-role effective status & user hints).
    Returns (heuristic_assessment, should_send_to_llm).
    """
    path = endpoint["normalized_path"].lower()
    discovered_roles = set(endpoint.get("discovered_by_roles") or [])
    highest_role = roles_desc[0]

    role_evals: Dict[str, Dict[str, Any]] = {}
    for r in roles_desc:
        resp = responses_by_role.get(r.name, {})
        eff, meaning, is_auth_fail = _classify_single_response(
            resp, soft404_hashes=soft404_hashes, endpoint_path=path
        )
        role_evals[r.name] = {
            "effective_status": eff,
            "meaning": meaning,
            "is_auth_failure": is_auth_fail,
        }

    high_resp = responses_by_role.get(highest_role.name, {})
    high_eval = role_evals[highest_role.name]
    high_eff = high_eval["effective_status"]

    flags: List[str] = []
    affected_roles: List[str] = []

    # Check if every role got 404 / soft-404
    if all(role_evals[r.name]["effective_status"] == 404 for r in roles_desc):
        return (
            {
                "verdict": "OK_NOT_FOUND",
                "severity": "info",
                "confidence": 0.92,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": ["soft_or_hard_404_all_roles"],
                "role_evaluations": role_evals,
                "user_hint": "Страница или API не существует (реальный код 404, даже если сервер вернул HTTP 200).",
                "llm_explanation": "Все роли получили 404 или мягкую страницу «Не найдено».",
                "llm_evidence": "; ".join(f"{r.name}:{role_evals[r.name]['meaning']}" for r in roles_desc),
                "analyzed_by": "heuristic",
            },
            True,
        )

    # Check if any authenticated role failed auth (expired/invalid cookie!)
    failed_auth_roles = [
        r.name for r in roles_desc if r.privilege_level > 0 and role_evals[r.name]["is_auth_failure"]
    ]
    if failed_auth_roles and high_eff == 401:
        return (
            {
                "verdict": "SESSION_EXPIRED",
                "severity": "info",
                "confidence": 0.90,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": [f"auth_failed:{','.join(failed_auth_roles)}"],
                "role_evaluations": role_evals,
                "user_hint": (
                    f"Сервер отклонил сессию роли {', '.join(failed_auth_roles)} (401 / форма входа). "
                    f"Проверьте актуальность Cookie и перезапустите скан."
                ),
                "llm_explanation": f"Для авторизованной роли ({', '.join(failed_auth_roles)}) сервер вернул отказ аутентификации.",
                "llm_evidence": "; ".join(f"{r}:{role_evals[r]['meaning']}" for r in failed_auth_roles),
                "analyzed_by": "heuristic",
            },
            True,
        )

    if high_eff == 0 or high_eff >= 500 or high_eff == 404:
        return (
            {
                "verdict": "OK_NOT_FOUND" if high_eff == 404 else "OK_PROTECTED",
                "severity": "info",
                "confidence": 0.85,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": [f"highest_role_effective={high_eff}"],
                "role_evaluations": role_evals,
                "user_hint": f"Под старшей ролью ({highest_role.name}) эндпоинт вернул {high_eff}.",
                "llm_explanation": f"Эндпоинт недоступен или вернул {high_eff} даже под старшей ролью ({highest_role.name}).",
                "llm_evidence": f"{highest_role.name}: {high_eval['meaning']}",
                "analyzed_by": "heuristic",
            },
            True,
        )

    if high_eff == 405:
        return (
            {
                "verdict": "SUSPICIOUS_REVIEW",
                "severity": "info",
                "confidence": 0.5,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": ["method_not_allowed_405"],
                "role_evaluations": role_evals,
                "user_hint": "Эндпоинт требует другой HTTP-метод (вероятно POST/PUT) — проверьте через HAR или вручную.",
                "llm_explanation": "Эндпоинт существует, но требует другой HTTP-метод (405 Method Not Allowed).",
                "llm_evidence": f"Allow: {(high_resp.get('headers') or {}).get('allow', 'unknown')}",
                "analyzed_by": "heuristic",
            },
            False,
        )

    if high_eff == 403:
        return (
            {
                "verdict": "OK_PROTECTED",
                "severity": "info",
                "confidence": 0.85,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": ["highest_role_forbidden"],
                "role_evaluations": role_evals,
                "user_hint": f"Даже старшая роль ({highest_role.name}) получила 403 — возможно, нужна более высокая роль.",
                "llm_explanation": f"Старшая роль ({highest_role.name}) получила отказ доступа ({high_eval['meaning']}).",
                "llm_evidence": f"{highest_role.name}: {high_eval['meaning']}",
                "analyzed_by": "heuristic",
            },
            True,
        )

    # Compare every lower role against the highest role
    has_unauth_access = False
    has_lower_auth_access = False
    max_similarity = 0.0
    blocked_notes: List[str] = []

    for role in roles_desc[1:]:
        low_resp = responses_by_role.get(role.name, {})
        low_eval = role_evals[role.name]
        low_eff = low_eval["effective_status"]

        if low_eff in (401, 403, 404):
            blocked_notes.append(f"{role.name}:{low_eval['meaning']}")
            continue
        if 200 <= low_eff < 300:
            if _is_empty_collection_or_body(low_resp) and not _is_empty_collection_or_body(high_resp):
                flags.append(f"{role.name}:empty_filtered_200")
                blocked_notes.append(f"{role.name}:пустой ответ (отфильтровано)")
                continue
            sim = _body_similarity(high_resp.get("body_preview") or "", low_resp.get("body_preview") or "")
            max_similarity = max(max_similarity, sim)
            affected_roles.append(role.name)
            flags.append(f"{role.name}:200_sim={sim}")
            if role.privilege_level <= 0:
                has_unauth_access = True
            else:
                has_lower_auth_access = True

    if not affected_roles:
        hint = "Доступ ограничен корректно."
        if failed_auth_roles:
            hint = (
                f"Внимание: роль {', '.join(failed_auth_roles)} получила 401/вход — убедитесь, что её Cookie не протухла, "
                f"иначе отказ вызван не правами, а отсутствием сессии."
            )
        return (
            {
                "verdict": "OK_PROTECTED",
                "severity": "info",
                "confidence": 0.95 if not failed_auth_roles else 0.60,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": blocked_notes or ["all_lower_roles_blocked"],
                "role_evaluations": role_evals,
                "user_hint": hint,
                "llm_explanation": f"Доступ ограничен: младшие роли не получили данные ({'; '.join(blocked_notes)}).",
                "llm_evidence": "; ".join(blocked_notes) if blocked_notes else "Lower roles blocked",
                "analyzed_by": "heuristic",
            },
            True,
        )

    is_sensitive_path = any(h in path for h in SENSITIVE_PATH_HINTS)
    is_public_path = any(h in path for h in PUBLIC_PATH_HINTS) or path in ("/", "/index.html")
    only_discovered_by_high = discovered_roles == {highest_role.name}

    if is_sensitive_path:
        flags.append("sensitive_path_hint")
    if only_discovered_by_high:
        flags.append("discovered_only_by_high_role")
    if is_public_path:
        flags.append("public_path_hint")

    if is_public_path and not is_sensitive_path:
        return (
            {
                "verdict": "OK_PUBLIC",
                "severity": "info",
                "confidence": 0.80,
                "expected_min_role": "unauth" if has_unauth_access else affected_roles[-1],
                "affected_roles": affected_roles,
                "deterministic_flags": flags,
                "role_evaluations": role_evals,
                "user_hint": "Похоже на публичный справочник/страницу. Подтвердите «Ожидаемый доступ», если так и должно быть.",
                "llm_explanation": "Эндпоинт выглядит как публичный ресурс (доступен младшим ролям).",
                "llm_evidence": f"Схожесть с {highest_role.name}: {int(max_similarity * 100)}%",
                "analyzed_by": "heuristic",
            },
            True,
        )

    if has_unauth_access and (is_sensitive_path or only_discovered_by_high or "/api" in path):
        return (
            {
                "verdict": "VULNERABLE_UNAUTH",
                "severity": "critical" if is_sensitive_path else "high",
                "confidence": 0.88 if (is_sensitive_path and max_similarity >= 0.7) else 0.72,
                "expected_min_role": highest_role.name,
                "affected_roles": affected_roles,
                "deterministic_flags": flags,
                "role_evaluations": role_evals,
                "user_hint": f"Проверьте: гость (unauth) получил HTTP 200 на {endpoint['normalized_path']} без авторизации!",
                "llm_explanation": (
                    f"Неавторизованный доступ к эндпоинту {endpoint['normalized_path']}. "
                    f"Ответ совпадает со старшей ролью ({highest_role.name}) на {int(max_similarity * 100)}%."
                ),
                "llm_evidence": f"HTTP 200 без авторизации, sim={max_similarity}",
                "analyzed_by": "heuristic",
            },
            True,
        )

    if has_lower_auth_access and (is_sensitive_path or only_discovered_by_high):
        return (
            {
                "verdict": "VULNERABLE_BFLA",
                "severity": "high" if is_sensitive_path else "medium",
                "confidence": 0.86 if (is_sensitive_path and max_similarity >= 0.7) else 0.70,
                "expected_min_role": highest_role.name,
                "affected_roles": affected_roles,
                "deterministic_flags": flags,
                "role_evaluations": role_evals,
                "user_hint": f"Проверьте права: роль {', '.join(affected_roles)} получила доступ к админскому маршруту.",
                "llm_explanation": (
                    f"Вероятный обход прав (BFLA): роль {', '.join(affected_roles)} получила HTTP 200 "
                    f"на {endpoint['normalized_path']} (схожесть с {highest_role.name}: {int(max_similarity * 100)}%)."
                ),
                "llm_evidence": f"Роли {affected_roles} получили HTTP 200; флаги: {', '.join(flags)}",
                "analyzed_by": "heuristic",
            },
            True,
        )

    return (
        {
            "verdict": "SUSPICIOUS_REVIEW",
            "severity": "low",
            "confidence": 0.55,
            "expected_min_role": affected_roles[-1],
            "affected_roles": affected_roles,
            "deterministic_flags": flags,
            "role_evaluations": role_evals,
            "user_hint": "Эндпоинт доступен разным ролям — сравните ответы и отметьте, ожидаемо ли это.",
            "llm_explanation": (
                f"Эндпоинт доступен нескольким ролям ({', '.join([highest_role.name] + affected_roles)}). "
                f"Схожесть ответов: {int(max_similarity * 100)}%."
            ),
            "llm_evidence": f"HTTP 200 для {', '.join(affected_roles)}, sim={max_similarity}",
            "analyzed_by": "heuristic",
        },
        True,
    )


async def _check_role_sessions(
    config: AppConfig,
    roles_desc: List[RoleConfig],
    pool: RoleHttpClientPool,
    log: Callable[[str, str], None],
    stage_label: str,
) -> Dict[str, bool]:
    """Verify every authenticated role's cookie works on the target before/after crawl."""
    probe_path = config.target.seed_paths[0] if config.target.seed_paths else "/"
    probe_url = urljoin(config.target.base_url + "/", probe_path.lstrip("/"))
    health: Dict[str, bool] = {}

    for role in roles_desc:
        if role.privilege_level <= 0:
            health[role.name] = True
            continue
        resp = await pool.request(role.name, "GET", probe_url, max_preview_chars=2000)
        eff, meaning, is_auth_fail = _classify_single_response(resp)
        ok = not is_auth_fail and resp.get("status_code") is not None
        health[role.name] = ok
        cookie_cnt = len(role.normalized_cookies())
        if ok:
            log(f"[Session {stage_label}] Роль '{role.name}' OK (кук: {cookie_cnt}, {probe_path} -> HTTP {resp.get('status_code')})", "INFO")
        else:
            log(
                f"[Session {stage_label}] ВНИМАНИЕ: роль '{role.name}' не авторизована на {probe_path} "
                f"({meaning}, кук: {cookie_cnt}). Проверьте актуальность Cookie!",
                "WARNING",
            )
    return health


async def run_scan_pipeline(
    scan_id: str,
    config: AppConfig,
    storage: Storage,
    har_uploads: Optional[Dict[str, Dict[str, Any]]] = None,
    collector_snapshot: Optional[Dict[str, Any]] = None,
    reuse_domain_endpoints: bool = False,
) -> None:
    """
    Full background scan workflow:
    0. Live Collector / HAR import + auto-auth extraction + per-role concrete URL tracking
    1. Pre-flight session check + Crawl + JS Lazy-Chunk Mining + API Chaining + Playwright SPA
    2. Multi-level recursive contextual directory & API fuzzing
    3. Cross-Role Replay Matrix (immutable pinned Cookie headers, per-role request transcript)
    4. Parallel Always-Analyze LLM Semantic Diff (Qwen Serve :4170 priority -> GigaCode :8765)
    5. Adversarial Validator + Horizontal IDOR / BOLA Cross-Ownership Engine (User A <-> User B)
    """

    def log(msg: str, level: str = "INFO") -> None:
        storage.add_log(scan_id, msg, level)

    har_uploads = har_uploads or {}
    allowed_hosts = set(config.target.resolved_allowed_hosts())
    roles_desc = config.sorted_roles_desc()
    js_hints = set()
    # Track concrete URLs observed per role for Horizontal IDOR: (method, norm_path) -> {role_name: concrete_url}
    role_concrete_urls: Dict[Tuple[str, str], Dict[str, str]] = {}

    def _record_role_url(method: str, norm_path: str, role_name: str, concrete_url: str) -> None:
        role_concrete_urls.setdefault((method.upper(), norm_path), {}).setdefault(role_name, concrete_url)

    # ---------------- Phase 0A: Live Collector Snapshot (mitmproxy / Browser Recorder) ----------------
    collector_imported = 0
    if collector_snapshot:
        c_auth = collector_snapshot.get("roles_auth") or {}
        for role in roles_desc:
            ra = c_auth.get(role.name)
            if ra:
                if not role.normalized_cookies() and ra.get("cookie_header"):
                    role.cookies = ra["cookie_header"]
                    log(f"[Collector] Подтянуты живые куки для роли '{role.name}'")
                for hk, hv in (ra.get("headers") or {}).items():
                    if not any(k.lower() == hk.lower() for k in role.headers):
                        role.headers[hk] = hv

        for hint in collector_snapshot.get("js_hints") or []:
            js_hints.add(hint)

        for ep in collector_snapshot.get("endpoints") or []:
            for rname, rsample in (ep.get("role_samples") or {}).items():
                if rsample.get("url"):
                    _record_role_url(ep["method"], ep["normalized_path"], rname, rsample["url"])
            first_role = (ep.get("discovered_by_roles") or [roles_desc[0].name])[0]
            ep_id = storage.upsert_endpoint(
                scan_id,
                str(ep["method"]),
                str(ep["normalized_path"]),
                str(ep["sample_url"]),
                str(ep.get("discovery_source") or "live-proxy"),
                str(first_role),
                list(ep.get("tags") or []),
                sample_body=ep.get("sample_body"),
                sample_content_type=ep.get("sample_content_type"),
            )
            for extra_r in (ep.get("discovered_by_roles") or [])[1:]:
                storage.upsert_endpoint(
                    scan_id, str(ep["method"]), str(ep["normalized_path"]),
                    str(ep["sample_url"]), str(ep.get("discovery_source") or "live-proxy"), str(extra_r)
                )
            collector_imported += 1
        if collector_imported:
            log(f"[Collector] Импортировано {collector_imported} живых маршрутов из буфера трафика")

    # ---------------- Phase 0A-History: Накопительная база маршрутов этого домена ----------------
    history_imported = 0
    if reuse_domain_endpoints:
        known_eps = storage.export_known_domain_endpoints(
            config.target.base_url,
            exclude_scan_id=scan_id,
        )
        for kep in known_eps:
            first_role = (kep.get("discovered_by_roles") or [roles_desc[0].name])[0]
            storage.upsert_endpoint(
                scan_id,
                str(kep["method"]),
                str(kep["normalized_path"]),
                str(kep["sample_url"]),
                str(kep.get("discovery_source") or "domain-history"),
                str(first_role),
                list(kep.get("tags") or []),
                sample_body=kep.get("sample_body"),
                sample_content_type=kep.get("sample_content_type"),
            )
            for extra_r in (kep.get("discovered_by_roles") or [])[1:]:
                storage.upsert_endpoint(
                    scan_id,
                    str(kep["method"]),
                    str(kep["normalized_path"]),
                    str(kep["sample_url"]),
                    str(kep.get("discovery_source") or "domain-history"),
                    str(extra_r),
                )
            history_imported += 1
        if history_imported:
            log(
                f"[Накопительная карта домена] Подтянуто {history_imported} уникальных API из прошлых сканов этого домена (без дублей)"
            )

    # ---------------- Phase 0B: HAR Import ----------------
    har_imported_count = 0
    for role in roles_desc:
        parsed_har: Optional[Dict[str, Any]] = None
        if role.name in har_uploads:
            parsed_har = parse_har_data(
                har_uploads[role.name], role_name=role.name, allowed_hosts=allowed_hosts
            )
            log(f"[HAR] Обработан загруженный HAR для роли '{role.name}': {len(parsed_har['endpoints'])} эндпоинтов")
        elif role.har_path:
            try:
                parsed_har = parse_har_file(
                    role.har_path, role_name=role.name, allowed_hosts=allowed_hosts
                )
                log(f"[HAR] Загружен файл {role.har_path} для роли '{role.name}': {len(parsed_har['endpoints'])} эндпоинтов")
            except Exception as exc:
                log(f"[HAR] Не удалось прочитать {role.har_path}: {exc}", level="ERROR")

        if not parsed_har:
            continue

        if role.extract_auth_from_har:
            if not role.normalized_cookies() and parsed_har["extracted_cookies"]:
                role.cookies = parsed_har["extracted_cookies"]
                log(f"[HAR] Автоматически извлечены куки ({len(parsed_har['extracted_cookies'])} шт.) для роли '{role.name}'")
            for hk, hv in parsed_har["extracted_headers"].items():
                if not any(k.lower() == hk.lower() for k in role.headers):
                    role.headers[hk] = hv

        for hint in parsed_har["js_hints"]:
            js_hints.add(hint)

        for ep in parsed_har["endpoints"]:
            _record_role_url(str(ep["method"]), str(ep["normalized_path"]), role.name, str(ep["sample_url"]))
            storage.upsert_endpoint(
                scan_id,
                str(ep["method"]),
                str(ep["normalized_path"]),
                str(ep["sample_url"]),
                str(ep["discovery_source"]),
                str(ep["discovered_by_role"]),
                list(ep.get("tags") or []),
                sample_body=ep.get("sample_body"),
                sample_content_type=ep.get("sample_content_type"),
            )
            har_imported_count += 1

    pool = RoleHttpClientPool(config)
    llm = LLMAgentSuite(config.llm)

    try:
        storage.update_scan(scan_id, status="running", phase="initializing_llm", progress=3)
        await llm.initialize(log=log)

        # Pre-flight session check for all authenticated roles
        await _check_role_sessions(config, roles_desc, pool, log, "до обхода")

        storage.update_scan(scan_id, status="running", phase="crawling", progress=8)
        log(
            f"Старт сканирования '{config.target.name}' ({config.target.base_url}). "
            f"Роли: {', '.join(f'{r.name}({r.privilege_level})' for r in roles_desc)}"
            + (f" | Импортировано из HAR: {har_imported_count}" if har_imported_count else "")
        )

        # ---------------- Phase 1: Crawl + JS Chunks + API Chaining + Playwright ----------------
        if config.crawl.enabled:
            discovered, crawl_js_hints = await discover_from_crawl(config, pool, log)
            js_hints.update(crawl_js_hints)
            for ep in discovered:
                _record_role_url(
                    str(ep["method"]),
                    str(ep["normalized_path"]),
                    str(ep["discovered_by_role"]),
                    str(ep["sample_url"]),
                )
                storage.upsert_endpoint(
                    scan_id,
                    str(ep["method"]),
                    str(ep["normalized_path"]),
                    str(ep["sample_url"]),
                    str(ep["discovery_source"]),
                    str(ep["discovered_by_role"]),
                    list(ep.get("tags") or []),
                    sample_body=ep.get("sample_body"),
                    sample_content_type=ep.get("sample_content_type"),
                )
            log(f"[Phase 1] После краулинга и HAR в карте API: {len(storage.get_endpoints(scan_id))} уникальных эндпоинтов")
        elif har_imported_count == 0 and collector_imported == 0 and history_imported == 0:
            for sp in config.target.seed_paths:
                url = config.target.base_url + "/" + sp.lstrip("/")
                storage.upsert_endpoint(scan_id, "GET", sp if sp.startswith("/") else "/" + sp, url, "seed", roles_desc[0].name)

        storage.update_scan(scan_id, phase="fuzzing", progress=25)

        # ---------------- Phase 2: Contextual Directory & Endpoint Fuzzing ----------------
        if config.fuzzing.enabled:
            current_eps = storage.get_endpoints(scan_id)
            current_paths = [e["normalized_path"] for e in current_eps]

            llm_paths: List[str] = []
            if config.fuzzing.use_llm_wordlist and llm.is_ready:
                llm_paths = await llm.generate_contextual_wordlist(
                    current_paths,
                    sorted(js_hints),
                    limit=config.fuzzing.llm_wordlist_size,
                    log=log,
                )

            fuzzed = await run_directory_fuzzer(config, pool, current_paths, llm_paths, log)
            for ep in fuzzed:
                storage.upsert_endpoint(
                    scan_id,
                    str(ep["method"]),
                    str(ep["normalized_path"]),
                    str(ep["sample_url"]),
                    str(ep["discovery_source"]),
                    str(ep["discovered_by_role"]),
                    list(ep.get("tags") or []),
                )

        all_endpoints = storage.get_endpoints(scan_id)
        log(f"[Phase 2] Итоговая карта API к проверке прав: {len(all_endpoints)} эндпоинтов")
        storage.update_scan(
            scan_id,
            phase="replaying",
            progress=45,
            stats={"total_endpoints": len(all_endpoints)},
        )

        # Re-verify sessions & calibrate structural Soft-404 / SPA-shell fingerprint before replay
        await _check_role_sessions(config, roles_desc, pool, log, "перед реплеем")
        replay_soft404 = await calibrate_soft_404(config.target.base_url, roles_desc[0].name, pool)
        soft404_hashes = replay_soft404.hashes

        # ---------------- Phase 3: Multi-Role Cross-Replay Matrix ----------------
        replayed_map: Dict[int, Dict[str, Dict[str, Any]]] = {}

        async def _replay_endpoint(ep: Dict[str, Any]) -> None:
            method = ep["method"].upper()
            url = ep["sample_url"]

            if pool.is_blocked_path(url):
                log(f"[Replay] Пропущен защищённый от разлогина путь: {method} {ep['normalized_path']}")
                return
            if method not in SAFE_METHODS and not config.replay.allow_mutating_methods:
                for r in roles_desc:
                    storage.save_role_response(
                        scan_id,
                        ep["id"],
                        {
                            "role_name": r.name,
                            "privilege_level": r.privilege_level,
                            "status_code": None,
                            "request_method": method,
                            "request_url": url,
                            "request_headers": pool._build_outbound_headers(r, content_type=ep.get("sample_content_type")),
                            "request_body": ep.get("sample_body"),
                            "error": f"Skipped mutating method {method} (safe mode)",
                            "curl_command": pool.build_curl(
                                method, url, r.name,
                                body=ep.get("sample_body"),
                                content_type=ep.get("sample_content_type"),
                            ),
                        },
                    )
                return

            ep_resps: Dict[str, Dict[str, Any]] = {}
            for r in roles_desc:
                resp = await pool.request(
                    r.name,
                    method,
                    url,
                    body=ep.get("sample_body") if method not in SAFE_METHODS else None,
                    content_type=ep.get("sample_content_type") if method not in SAFE_METHODS else None,
                    max_preview_chars=max(4000, config.llm.max_body_chars_for_llm),
                )
                eff, meaning, _ = _classify_single_response(
                    resp, soft404_hashes=soft404_hashes, endpoint_path=ep["normalized_path"]
                )
                resp["effective_status"] = eff
                resp["effective_meaning"] = meaning
                storage.save_role_response(scan_id, ep["id"], resp)
                ep_resps[r.name] = resp
            replayed_map[ep["id"]] = ep_resps
            # Save preliminary heuristic assessment IMMEDIATELY so the UI shows live codes, bodies & verdicts
            # during replay (45%->70%) instead of blank/RESULT_INCOMPLETE until Phase 4!
            prelim_assessment, _ = evaluate_deterministic(
                ep, roles_desc, ep_resps, soft404_hashes=soft404_hashes
            )
            storage.save_assessment(scan_id, ep["id"], prelim_assessment)

        batch_size = max(4, config.replay.concurrency)
        for i in range(0, len(all_endpoints), batch_size):
            batch = all_endpoints[i : i + batch_size]
            await asyncio.gather(*[_replay_endpoint(ep) for ep in batch])
            pct = 45 + int(25 * min(1.0, (i + len(batch)) / max(1, len(all_endpoints))))
            storage.update_scan(scan_id, progress=pct)

        log(f"[Phase 3] Кросс-реплей завершён для {len(replayed_map)} эндпоинтов по {len(roles_desc)} ролям")

        # ---------------- Phase 4 & 5: Parallel Always-Analyze LLM + Adversarial Validation ----------------
        storage.update_scan(scan_id, phase="analyzing", progress=72)
        llm_sem = asyncio.Semaphore(max(1, config.llm.llm_concurrency))
        counters = {
            "done": 0,
            "llm_calls": 0,
            "validator_calls": 0,
            "anomalies": 0,
            "review": 0,
            "not_found": 0,
        }
        role_auth_failures: Dict[str, int] = {r.name: 0 for r in roles_desc if r.privilege_level > 0}

        async def _analyze_one(ep: Dict[str, Any]) -> None:
            ep_resps = replayed_map.get(ep["id"])
            if not ep_resps:
                storage.save_assessment(
                    scan_id,
                    ep["id"],
                    {
                        "verdict": "SUSPICIOUS_REVIEW",
                        "severity": "info",
                        "confidence": 0.4,
                        "expected_min_role": roles_desc[0].name,
                        "affected_roles": [],
                        "deterministic_flags": ["mutating_or_blocked_skipped"],
                        "user_hint": "Мутирующий метод не отправлялся автоматически. Проверьте вручную или включите реплей POST/PUT на стенде.",
                        "llm_explanation": "Запрос не переигрывался автоматически (безопасный режим).",
                        "llm_evidence": f"{ep['method']} {ep['normalized_path']}",
                        "analyzed_by": "heuristic",
                    },
                )
                counters["review"] += 1
                counters["done"] += 1
                return

            assessment, heuristic_wants_llm = evaluate_deterministic(
                ep, roles_desc, ep_resps, soft404_hashes=soft404_hashes
            )
            ordered_snaps = [ep_resps[r.name] for r in roles_desc if r.name in ep_resps]

            # Skip wasting LLM calls on deterministically calibrated identical SPA-404 fallback shells!
            is_calibrated_spa_404 = (
                assessment["verdict"] == "OK_NOT_FOUND"
                and "soft_or_hard_404_all_roles" in (assessment.get("deterministic_flags") or [])
            )
            should_call_llm = (
                llm.is_ready
                and not is_calibrated_spa_404
                and (config.llm.always_analyze or heuristic_wants_llm)
            )
            if should_call_llm:
                async with llm_sem:
                    counters["llm_calls"] += 1
                    llm_res = await llm.analyze_rbac_diff(
                        ep, ordered_snaps, assessment.get("deterministic_flags", [])
                    )
                    if llm_res:
                        assessment.update(
                            {
                                "verdict": str(llm_res.get("verdict") or assessment["verdict"]),
                                "severity": str(llm_res.get("severity") or assessment["severity"]).lower(),
                                "confidence": float(llm_res.get("confidence", assessment["confidence"])),
                                "expected_min_role": llm_res.get("expected_min_role") or assessment.get("expected_min_role"),
                                "affected_roles": llm_res.get("affected_roles")
                                if isinstance(llm_res.get("affected_roles"), list)
                                else assessment.get("affected_roles", []),
                                "user_hint": str(llm_res.get("user_hint") or assessment.get("user_hint") or ""),
                                "llm_explanation": str(llm_res.get("explanation") or assessment["llm_explanation"]),
                                "llm_evidence": str(llm_res.get("evidence") or assessment["llm_evidence"]),
                                "analyzed_by": f"llm:{llm.resolved_reasoning_model}",
                            }
                        )
                        if isinstance(llm_res.get("role_evaluations"), dict):
                            assessment["role_evaluations"] = llm_res["role_evaluations"]

                    # Stage 2: Adversarial Skeptic Validator on flagged vulnerabilities
                    if (
                        config.llm.enable_adversarial_validator
                        and assessment["verdict"] in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR")
                    ):
                        counters["validator_calls"] += 1
                        val_res = await llm.validate_finding_adversarially(ep, ordered_snaps, assessment)
                        if val_res:
                            assessment["validator_status"] = str(val_res.get("validator_status", "CONFIRMED"))
                            assessment["validator_notes"] = str(val_res.get("validator_notes", ""))
                            if val_res.get("final_verdict"):
                                assessment["verdict"] = str(val_res["final_verdict"])
                            if val_res.get("final_severity"):
                                assessment["severity"] = str(val_res["final_severity"]).lower()
                            if val_res.get("final_confidence") is not None:
                                assessment["confidence"] = float(val_res["final_confidence"])
                            assessment["analyzed_by"] = f"llm+validator:{llm.resolved_reasoning_model}"

            # Persist per-role LLM effective status codes onto role_responses!
            for rname, reval in (assessment.get("role_evaluations") or {}).items():
                if not isinstance(reval, dict):
                    continue
                eff_st = reval.get("effective_status")
                meaning = reval.get("meaning")
                if isinstance(eff_st, int) or isinstance(meaning, str):
                    storage.update_role_effective_status(
                        ep["id"],
                        rname,
                        int(eff_st) if isinstance(eff_st, (int, float)) else None,
                        str(meaning) if meaning else None,
                    )
                if rname in role_auth_failures and (reval.get("is_auth_failure") or eff_st == 401):
                    role_auth_failures[rname] += 1

            storage.save_assessment(scan_id, ep["id"], assessment)

            v = assessment["verdict"]
            if v in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR"):
                counters["anomalies"] += 1
            elif v in ("SUSPICIOUS_REVIEW", "SESSION_EXPIRED"):
                counters["review"] += 1
            elif v == "OK_NOT_FOUND":
                counters["not_found"] += 1

            counters["done"] += 1
            if counters["done"] % 5 == 0 or counters["done"] == len(all_endpoints):
                pct = 72 + int(27 * (counters["done"] / max(1, len(all_endpoints))))
                storage.update_scan(scan_id, progress=pct)

        await asyncio.gather(*[_analyze_one(ep) for ep in all_endpoints])

        # ---------------- Phase 6: Horizontal IDOR / BOLA Cross-Ownership Engine ----------------
        idor_found = 0
        if config.replay.check_idor:
            storage.update_scan(scan_id, phase="idor_testing", progress=95)
            idor_found = await run_horizontal_idor_phase(
                scan_id=scan_id,
                config=config,
                roles_desc=roles_desc,
                replayed_map=replayed_map,
                role_concrete_urls=role_concrete_urls,
                pool=pool,
                llm=llm,
                storage=storage,
                classify_fn=_classify_single_response,
                soft404_hashes=soft404_hashes,
                log=log,
            )
            counters["anomalies"] += idor_found

        # Warn clearly if one of the roles had widespread auth failures across the scan
        total_replayed = max(1, len(replayed_map))
        for rname, fails in role_auth_failures.items():
            if fails >= 3 and (fails / total_replayed) >= 0.4:
                log(
                    f"[Session] ВНИМАНИЕ: у роли '{rname}' зафиксирован отказ входа (401/форма входа) "
                    f"на {fails} из {total_replayed} маршрутов! Вероятно, протухла Cookie или сессия сброшена сервером — обновите куки этой роли.",
                    level="WARNING",
                )

        stats = {
            "total_endpoints": len(storage.get_endpoints(scan_id)),
            "replayed_endpoints": len(replayed_map),
            "anomalies_found": counters["anomalies"],
            "idor_found": idor_found,
            "needs_review": counters["review"],
            "not_found_filtered": counters["not_found"],
            "llm_analyses": counters["llm_calls"],
            "adversarial_validations": counters["validator_calls"],
        }
        storage.update_scan(scan_id, status="completed", phase="done", progress=100, stats=stats)
        log(
            f"[Done] Сканирование завершено! Эндпоинтов: {len(all_endpoints)}, "
            f"аномалий: {counters['anomalies']}, на проверке: {counters['review']}, "
            f"отсеяно 404/soft-404: {counters['not_found']} "
            f"(LLM-оценок: {counters['llm_calls']}, валидаций: {counters['validator_calls']})"
        )

    except Exception as exc:
        log(f"[Error] Критическая ошибка сканирования: {exc}", level="ERROR")
        storage.update_scan(scan_id, status="failed", phase="error", error=str(exc))
    finally:
        await pool.close()
        await llm.close()
