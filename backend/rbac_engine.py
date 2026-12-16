import asyncio
import difflib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .config import AppConfig, RoleConfig
from .crawler import discover_from_crawl
from .fuzzer import run_directory_fuzzer
from .har_importer import parse_har_data, parse_har_file
from .http_client import RoleHttpClientPool
from .llm_agents import LLMAgentSuite
from .storage import Storage

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

SOFT_DENY_PATTERNS = re.compile(
    r"(access\s*denied|forbidden|unauthorized|not\s*authorized|permission\s*denied|"
    r"insufficient\s*privileges|requires?\s*admin|admin\s*only|please\s*log\s*in|"
    r"недостаточно\s*прав|доступ\s*запрещ|требуется\s*авторизац)",
    re.IGNORECASE,
)

LOGIN_REDIRECT_HINTS = ("login", "signin", "auth", "sso", "oauth")
PUBLIC_PATH_HINTS = ("/public/", "/health", "/healthz", "/readyz", "/status", "/version", "/robots.txt", "/favicon")
SENSITIVE_PATH_HINTS = (
    "/admin", "/internal", "/debug", "/config", "/audit", "/export",
    "/users", "/roles", "/permissions", "/metrics", "/actuator", "/billing",
)


def _is_soft_denied(resp: Dict[str, Any]) -> Tuple[bool, str]:
    status = resp.get("status_code")
    if status in (401, 403):
        return True, f"HTTP {status}"
    loc = (resp.get("redirect_location") or "").lower()
    if status in (301, 302, 303, 307, 308) and any(h in loc for h in LOGIN_REDIRECT_HINTS):
        return True, f"Redirect to login ({resp.get('redirect_location')})"

    body = (resp.get("body_preview") or "").strip()
    if status == 200 and body:
        # Check JSON error envelope like {"ok": false, "error": "Access denied"}
        if body.startswith("{"):
            try:
                obj = json.loads(body)
                if isinstance(obj, dict):
                    if obj.get("ok") is False or obj.get("success") is False:
                        if SOFT_DENY_PATTERNS.search(body):
                            return True, "Soft-403 JSON envelope (ok=false + deny message)"
                    if set(obj.keys()) <= {"error", "message", "detail", "code", "status"} and SOFT_DENY_PATTERNS.search(body):
                        return True, "Soft-403 JSON error payload"
            except Exception:
                pass
        # Small HTML login page or plain deny message
        if len(body) < 1200 and SOFT_DENY_PATTERNS.search(body):
            return True, "Soft-deny text in 200 OK body"
    return False, ""


def _is_empty_collection_or_body(resp: Dict[str, Any]) -> bool:
    body = (resp.get("body_preview") or "").strip()
    if not body or body in ("[]", "{}", "null"):
        return True
    if body.startswith("{"):
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                # e.g. {"items": [], "total": 0}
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
) -> Tuple[Dict[str, Any], bool]:
    """
    Fast deterministic RBAC evaluator.
    Returns (heuristic_assessment, should_send_to_llm).
    """
    path = endpoint["normalized_path"].lower()
    discovered_roles = set(endpoint.get("discovered_by_roles") or [])
    highest_role = roles_desc[0]
    high_resp = responses_by_role.get(highest_role.name, {})
    high_status = high_resp.get("status_code")

    flags: List[str] = []
    affected_roles: List[str] = []

    if high_status is None or high_status >= 500 or high_status == 404:
        return (
            {
                "verdict": "OK_PROTECTED",
                "severity": "info",
                "confidence": 0.9,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": [f"highest_role_status={high_status}"],
                "llm_explanation": f"Эндпоинт недоступен или вернул {high_status} даже под старшей ролью ({highest_role.name}).",
                "llm_evidence": f"{highest_role.name}: HTTP {high_status}",
                "analyzed_by": "heuristic",
            },
            False,
        )

    if high_status == 405:
        return (
            {
                "verdict": "SUSPICIOUS_REVIEW",
                "severity": "info",
                "confidence": 0.5,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": ["method_not_allowed_405"],
                "llm_explanation": "Эндпоинт существует, но требует другой HTTP-метод (405 Method Not Allowed). Проверьте POST/PUT/PATCH отдельно.",
                "llm_evidence": f"Allow: {(high_resp.get('headers') or {}).get('allow', 'unknown')}",
                "analyzed_by": "heuristic",
            },
            False,
        )

    high_denied, _ = _is_soft_denied(high_resp)
    if high_denied:
        return (
            {
                "verdict": "OK_PROTECTED",
                "severity": "info",
                "confidence": 0.85,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": ["highest_role_denied"],
                "llm_explanation": f"Даже старшая роль ({highest_role.name}) получила отказ ({high_status}).",
                "llm_evidence": f"{highest_role.name}: HTTP {high_status}",
                "analyzed_by": "heuristic",
            },
            False,
        )

    # Compare every lower role against the highest role
    has_unauth_access = False
    has_lower_auth_access = False
    max_similarity = 0.0
    soft_denied_roles: List[str] = []

    for role in roles_desc[1:]:
        low_resp = responses_by_role.get(role.name, {})
        low_status = low_resp.get("status_code")
        denied, deny_reason = _is_soft_denied(low_resp)
        if denied:
            soft_denied_roles.append(f"{role.name}:{deny_reason}")
            continue
        if low_status and 200 <= low_status < 300:
            if _is_empty_collection_or_body(low_resp) and not _is_empty_collection_or_body(high_resp):
                flags.append(f"{role.name}:empty_filtered_200")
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
        extra = f" Отсеяны soft-deny: {', '.join(soft_denied_roles)}." if soft_denied_roles else ""
        return (
            {
                "verdict": "OK_PROTECTED",
                "severity": "info",
                "confidence": 0.95,
                "expected_min_role": highest_role.name,
                "affected_roles": [],
                "deterministic_flags": soft_denied_roles or ["all_lower_roles_blocked"],
                "llm_explanation": f"Доступ корректно ограничен: младшие роли получили отказ.{extra}",
                "llm_evidence": "; ".join(soft_denied_roles) if soft_denied_roles else "Lower roles blocked",
                "analyzed_by": "heuristic",
            },
            False,
        )

    # Lower role(s) got 200 OK with non-empty, non-soft-denied body!
    is_sensitive_path = any(h in path for h in SENSITIVE_PATH_HINTS)
    is_public_path = any(h in path for h in PUBLIC_PATH_HINTS) or path in ("/", "/index.html")
    only_discovered_by_high = discovered_roles == {highest_role.name}

    if is_sensitive_path:
        flags.append("sensitive_path_hint")
    if only_discovered_by_high:
        flags.append("discovered_only_by_high_role")
    if is_public_path:
        flags.append("public_path_hint")

    # Decide heuristic verdict (and always mark for LLM semantic analysis if LLM is enabled!)
    if is_public_path and not is_sensitive_path:
        assessment = {
            "verdict": "OK_PUBLIC",
            "severity": "info",
            "confidence": 0.80,
            "expected_min_role": "unauth" if has_unauth_access else affected_roles[-1],
            "affected_roles": affected_roles,
            "deterministic_flags": flags,
            "llm_explanation": "Эндпоинт выглядит как публичный ресурс/справочник (доступен младшим ролям).",
            "llm_evidence": f"Путь похож на публичный; схожесть ответа с {highest_role.name}: {max_similarity}",
            "analyzed_by": "heuristic",
        }
        return assessment, True

    if has_unauth_access and (is_sensitive_path or only_discovered_by_high or "/api" in path):
        assessment = {
            "verdict": "VULNERABLE_UNAUTH",
            "severity": "critical" if is_sensitive_path else "high",
            "confidence": 0.88 if (is_sensitive_path and max_similarity >= 0.7) else 0.72,
            "expected_min_role": highest_role.name,
            "affected_roles": affected_roles,
            "deterministic_flags": flags,
            "llm_explanation": (
                f"Неавторизованный доступ (unauth) к чувствительному эндпоинту {endpoint['normalized_path']}! "
                f"Ответ совпадает со старшей ролью ({highest_role.name}) на {int(max_similarity * 100)}%."
            ),
            "llm_evidence": f"HTTP 200 без авторизации, body_size={responses_by_role[affected_roles[-1]].get('body_size')}, sim={max_similarity}",
            "analyzed_by": "heuristic",
        }
        return assessment, True

    if has_lower_auth_access and (is_sensitive_path or only_discovered_by_high):
        assessment = {
            "verdict": "VULNERABLE_BFLA",
            "severity": "high" if is_sensitive_path else "medium",
            "confidence": 0.86 if (is_sensitive_path and max_similarity >= 0.7) else 0.70,
            "expected_min_role": highest_role.name,
            "affected_roles": affected_roles,
            "deterministic_flags": flags,
            "llm_explanation": (
                f"Вероятный обход разграничения прав (BFLA): роль {', '.join(affected_roles)} получила "
                f"HTTP 200 на эндпоинт {endpoint['normalized_path']} (схожесть с {highest_role.name}: {int(max_similarity * 100)}%)."
            ),
            "llm_evidence": f"Роли {affected_roles} получили HTTP 200; флаги: {', '.join(flags)}",
            "analyzed_by": "heuristic",
        }
        return assessment, True

    assessment = {
        "verdict": "SUSPICIOUS_REVIEW",
        "severity": "low",
        "confidence": 0.55,
        "expected_min_role": affected_roles[-1],
        "affected_roles": affected_roles,
        "deterministic_flags": flags,
        "llm_explanation": (
            f"Эндпоинт доступен сразу нескольким ролям ({', '.join([highest_role.name] + affected_roles)}). "
            f"Уточните, должен ли он быть общим (схожесть ответов: {int(max_similarity * 100)}%)."
        ),
        "llm_evidence": f"HTTP 200 для {', '.join(affected_roles)}, sim={max_similarity}",
        "analyzed_by": "heuristic",
    }
    return assessment, True


async def run_scan_pipeline(
    scan_id: str,
    config: AppConfig,
    storage: Storage,
    har_uploads: Optional[Dict[str, Dict[str, Any]]] = None,
) -> None:
    """
    Full background scan workflow:
    0. Optional HAR import (from UI uploads or role.har_path) + auto-auth extraction
    1. Crawl + JS Lazy-Chunk Mining + OpenAPI + Optional Interactive Playwright SPA Crawler
    2. Multi-level Recursive Contextual Directory & Endpoint Fuzzing (+ optional ffuf)
    3. Cross-Role Replay Matrix (Admin vs User vs Unauth)
    4. Heuristic + LLM Semantic Diff Analysis (DeepSeek / Qwen via gigacode)
    5. Adversarial Validator Skeptic (DeepSeek) to cut false positives
    """

    def log(msg: str, level: str = "INFO") -> None:
        storage.add_log(scan_id, msg, level)

    har_uploads = har_uploads or {}
    allowed_hosts = set(config.target.resolved_allowed_hosts())
    roles_desc = config.sorted_roles_desc()
    js_hints = set()

    # ---------------- Phase 0: HAR Import (before HTTP pool so extracted cookies apply!) ----------------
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

        storage.update_scan(scan_id, status="running", phase="crawling", progress=8)
        log(
            f"Старт сканирования '{config.target.name}' ({config.target.base_url}). "
            f"Роли: {', '.join(f'{r.name}({r.privilege_level})' for r in roles_desc)}"
            + (f" | Импортировано из HAR: {har_imported_count}" if har_imported_count else "")
        )

        # ---------------- Phase 1: Crawl + JS Chunks + OpenAPI (+ optional Playwright) ----------------
        if config.crawl.enabled:
            discovered, crawl_js_hints = await discover_from_crawl(config, pool, log)
            js_hints.update(crawl_js_hints)
            for ep in discovered:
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
        elif har_imported_count == 0:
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

        # ---------------- Phase 3: Multi-Role Cross-Replay Matrix ----------------
        blocked_kw = [k.lower() for k in config.replay.blocked_path_keywords]
        replayed_map: Dict[int, Dict[str, Dict[str, Any]]] = {}

        async def _replay_endpoint(ep: Dict[str, Any]) -> None:
            method = ep["method"].upper()
            path_lower = ep["normalized_path"].lower()

            if any(k in path_lower for k in blocked_kw):
                log(f"[Replay] Пропущен защищённый путь: {method} {ep['normalized_path']}")
                return
            if method not in SAFE_METHODS and not config.replay.allow_mutating_methods:
                # Record as skipped mutating method so analyst still sees it on the API map!
                for r in roles_desc:
                    storage.save_role_response(
                        scan_id,
                        ep["id"],
                        {
                            "role_name": r.name,
                            "privilege_level": r.privilege_level,
                            "status_code": None,
                            "error": f"Skipped mutating method {method} (safe mode)",
                            "curl_command": pool.build_curl(
                                method,
                                ep["sample_url"],
                                r.name,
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
                    ep["sample_url"],
                    body=ep.get("sample_body") if method not in SAFE_METHODS else None,
                    content_type=ep.get("sample_content_type") if method not in SAFE_METHODS else None,
                    max_preview_chars=max(4000, config.llm.max_body_chars_for_llm),
                )
                storage.save_role_response(scan_id, ep["id"], resp)
                ep_resps[r.name] = resp
            replayed_map[ep["id"]] = ep_resps

        # Process in batches so progress updates smoothly in the UI
        batch_size = max(4, config.replay.concurrency)
        for i in range(0, len(all_endpoints), batch_size):
            batch = all_endpoints[i : i + batch_size]
            await asyncio.gather(*[_replay_endpoint(ep) for ep in batch])
            pct = 45 + int(25 * min(1.0, (i + len(batch)) / max(1, len(all_endpoints))))
            storage.update_scan(scan_id, progress=pct)

        log(f"[Phase 3] Кросс-реплей завершён для {len(replayed_map)} эндпоинтов по {len(roles_desc)} ролям")

        # ---------------- Phase 4 & 5: Semantic Diff + Adversarial Validation ----------------
        storage.update_scan(scan_id, phase="analyzing", progress=72)
        llm_calls = 0
        validator_calls = 0
        anomalies_count = 0
        review_count = 0

        for idx, ep in enumerate(all_endpoints):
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
                        "llm_explanation": "Запрос не переигрывался автоматически (мутирующий метод или в списке исключений). Проверьте вручную.",
                        "llm_evidence": f"{ep['method']} {ep['normalized_path']}",
                        "analyzed_by": "heuristic",
                    },
                )
                review_count += 1
                continue

            assessment, needs_llm = evaluate_deterministic(ep, roles_desc, ep_resps)
            ordered_snaps = [ep_resps[r.name] for r in roles_desc if r.name in ep_resps]

            # Stage 1 LLM: Semantic Diff Analyst
            if needs_llm and llm.is_ready:
                llm_calls += 1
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
                            "affected_roles": llm_res.get("affected_roles") if isinstance(llm_res.get("affected_roles"), list) else assessment.get("affected_roles", []),
                            "llm_explanation": str(llm_res.get("explanation") or assessment["llm_explanation"]),
                            "llm_evidence": str(llm_res.get("evidence") or assessment["llm_evidence"]),
                            "analyzed_by": f"llm:{llm.resolved_reasoning_model}",
                        }
                    )

            # Stage 2 LLM: Adversarial Skeptic Validator (only on flagged findings!)
            if (
                llm.is_ready
                and config.llm.enable_adversarial_validator
                and assessment["verdict"] in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR")
            ):
                validator_calls += 1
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

            storage.save_assessment(scan_id, ep["id"], assessment)

            if assessment["verdict"] in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR"):
                anomalies_count += 1
            elif assessment["verdict"] == "SUSPICIOUS_REVIEW":
                review_count += 1

            pct = 72 + int(27 * ((idx + 1) / max(1, len(all_endpoints))))
            storage.update_scan(scan_id, progress=pct)

        stats = {
            "total_endpoints": len(all_endpoints),
            "replayed_endpoints": len(replayed_map),
            "anomalies_found": anomalies_count,
            "needs_review": review_count,
            "llm_analyses": llm_calls,
            "adversarial_validations": validator_calls,
        }
        storage.update_scan(scan_id, status="completed", phase="done", progress=100, stats=stats)
        log(
            f"[Done] Сканирование завершено! Эндпоинтов: {len(all_endpoints)}, "
            f"аномалий доступа: {anomalies_count}, на ревью: {review_count} "
            f"(LLM-вызовов: {llm_calls}, валидаций: {validator_calls})"
        )

    except Exception as exc:
        log(f"[Error] Критическая ошибка сканирования: {exc}", level="ERROR")
        storage.update_scan(scan_id, status="failed", phase="error", error=str(exc))
    finally:
        await pool.close()
        await llm.close()
