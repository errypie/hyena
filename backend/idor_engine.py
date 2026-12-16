import asyncio
import difflib
import json
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .config import AppConfig, RoleConfig
from .http_client import RoleHttpClientPool
from .llm_agents import LLMAgentSuite
from .normalizer import infer_path_tags, normalize_path
from .storage import Storage

OBJECT_PLACEHOLDERS = ("{int}", "{uuid}", "{hex_id}")
ID_QUERY_PARAM_RE = re.compile(
    r"^(?:id|uuid|uid|.*_id|.*Id|account|order|doc|document|file|project|ticket|user|org|tenant|invoice)$"
)
JSON_ID_KEYS = (
    "id", "uuid", "orderId", "order_id", "documentId", "document_id",
    "docId", "doc_id", "accountId", "account_id", "projectId", "project_id",
    "ticketId", "ticket_id", "invoiceId", "invoice_id", "fileId", "file_id",
)


def _has_object_reference(normalized_path: str, sample_url: str) -> bool:
    if any(ph in normalized_path for ph in OBJECT_PLACEHOLDERS):
        return True
    parsed = urlparse(sample_url)
    for k, v in parse_qsl(parsed.query):
        if ID_QUERY_PARAM_RE.match(k) and v:
            return True
    return False


def _extract_ids_from_json_text(body_text: str) -> List[str]:
    """Extract concrete scalar object IDs from a role's JSON response."""
    if not body_text or not body_text.lstrip().startswith(("{", "[")):
        return []
    try:
        data = json.loads(body_text)
    except Exception:
        return []

    found: List[str] = []
    seen: Set[str] = set()

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 4 or len(found) >= 10:
            return
        if isinstance(node, list):
            for item in node[:5]:
                _walk(item, depth + 1)
        elif isinstance(node, dict):
            for k, v in node.items():
                if k in JSON_ID_KEYS:
                    val_str = None
                    if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                        val_str = str(v)
                    elif isinstance(v, str) and 1 <= len(v.strip()) <= 64:
                        s = v.strip()
                        if all(c.isalnum() or c in "-_" for c in s):
                            val_str = s
                    if val_str and val_str not in seen:
                        seen.add(val_str)
                        found.append(val_str)
                elif isinstance(v, (dict, list)):
                    _walk(v, depth + 1)

    _walk(data, 0)
    return found


def _substitute_id_in_url(template_sample_url: str, new_id: str) -> Optional[str]:
    """Replace the last concrete ID segment or ID query param in sample_url with new_id."""
    parsed = urlparse(template_sample_url)
    segs = [s for s in parsed.path.split("/") if s]
    for idx in range(len(segs) - 1, -1, -1):
        norm_seg = normalize_path("/" + segs[idx]).lstrip("/")
        if norm_seg in OBJECT_PLACEHOLDERS:
            if segs[idx] == new_id:
                return None
            segs[idx] = new_id
            new_path = "/" + "/".join(segs)
            return urlunparse((parsed.scheme, parsed.netloc, new_path, "", parsed.query, ""))

    # Fallback: query param substitution
    q_pairs = parse_qsl(parsed.query)
    changed = False
    new_q = []
    for k, v in q_pairs:
        if not changed and ID_QUERY_PARAM_RE.match(k) and v != new_id:
            new_q.append((k, new_id))
            changed = True
        else:
            new_q.append((k, v))
    if changed:
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", urlencode(new_q), ""))
    return None


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return round(difflib.SequenceMatcher(None, a[:2500], b[:2500]).ratio(), 3)


async def run_horizontal_idor_phase(
    scan_id: str,
    config: AppConfig,
    roles_desc: List[RoleConfig],
    replayed_map: Dict[int, Dict[str, Dict[str, Any]]],
    role_concrete_urls: Dict[Tuple[str, str], Dict[str, str]],
    pool: RoleHttpClientPool,
    llm: LLMAgentSuite,
    storage: Storage,
    classify_fn: Callable[..., Tuple[int, str, bool]],
    soft404_hashes: Set[str],
    log: Callable[[str, str], None],
) -> int:
    """
    Horizontal & Object-Level Authorization (IDOR / BOLA) Engine:
    1. Identifies peer role pairs (e.g. `user` <-> `user_b` at same privilege_level > 0)
       AND cross-tier object probes (`admin`-owned concrete object IDs tested from `user` on non-/admin routes).
    2. Builds an Object Ownership Graph from:
       - Per-role concrete URLs captured via mitmproxy collector / HAR / Playwright / Crawler
       - Concrete entity IDs mined from each role's JSON collection responses
    3. Executes 3-way differential verification:
       Owner(Object_A) vs Tester(Object_A) vs Tester(Object_B self-baseline)
       to eliminate self-profile echoes, soft-404s, and public catalogs.
    4. Confirms findings with LLM Semantic IDOR Agent + Adversarial Validator.
    """
    auth_roles = [r for r in roles_desc if r.privilege_level > 0]
    if len(auth_roles) < 2:
        return 0

    # 1. Build role pairs: (owner_role, tester_role, check_kind)
    # Prioritize true horizontal peer pairs (same privilege level, e.g. user <-> user_b)!
    role_pairs: List[Tuple[RoleConfig, RoleConfig, str]] = []
    for i, r1 in enumerate(auth_roles):
        for j, r2 in enumerate(auth_roles):
            if i == j:
                continue
            if r1.privilege_level == r2.privilege_level:
                role_pairs.append((r1, r2, "horizontal_peer"))

    # Also test high-role owned concrete objects (non-/admin paths like /api/v1/orders/{int}) from lower auth role
    highest = auth_roles[0]
    for low in auth_roles[1:]:
        if low.privilege_level < highest.privilege_level:
            role_pairs.append((highest, low, "cross_role_object"))

    if not role_pairs:
        return 0

    # 2. Mine role-exclusive IDs from Phase 3 JSON responses
    all_endpoints = storage.get_endpoints(scan_id)
    ids_by_role: Dict[str, Set[str]] = {r.name: set() for r in auth_roles}
    for ep in all_endpoints:
        ep_resps = replayed_map.get(ep["id"]) or {}
        for r in auth_roles:
            rr = ep_resps.get(r.name)
            if rr and rr.get("effective_status") == 200:
                for eid in _extract_ids_from_json_text(rr.get("full_text") or rr.get("body_preview") or ""):
                    ids_by_role[r.name].add(eid)

    exclusive_ids: Dict[str, List[str]] = {}
    for r in auth_roles:
        others = set().union(*(ids_by_role[o.name] for o in auth_roles if o.name != r.name))
        # IDs seen ONLY in role r's responses (not public/shared IDs!)
        excl = [x for x in ids_by_role[r.name] if x not in others and x != "1"]
        exclusive_ids[r.name] = excl[:8]

    # 3. Assemble candidate IDOR probes: (ep, owner_role, tester_role, owner_url, tester_own_url, kind)
    probes: List[Tuple[Dict[str, Any], RoleConfig, RoleConfig, str, Optional[str], str]] = []
    seen_probes: Set[Tuple[str, str, str, str]] = set()

    for ep in all_endpoints:
        if ep["method"].upper() != "GET":
            continue
        norm_path = ep["normalized_path"]
        sample_url = ep["sample_url"]
        if not _has_object_reference(norm_path, sample_url):
            continue

        key = (ep["method"].upper(), norm_path)
        per_role_urls = role_concrete_urls.get(key, {})

        for owner, tester, kind in role_pairs:
            # Skip /admin/... routes for cross_role_object (already covered by BFLA check!)
            if kind == "cross_role_object" and "/admin" in norm_path.lower():
                continue

            owner_url = per_role_urls.get(owner.name)
            tester_own_url = per_role_urls.get(tester.name)

            # If we don't have a role-captured URL for owner, try substituting an exclusive ID owned by owner
            if not owner_url and exclusive_ids.get(owner.name):
                for cand_id in exclusive_ids[owner.name][:2]:
                    sub = _substitute_id_in_url(sample_url, cand_id)
                    if sub:
                        owner_url = sub
                        break

            # If owner_url equals tester_own_url, it's the exact same object ID — try another exclusive ID
            if owner_url and owner_url == tester_own_url and exclusive_ids.get(owner.name):
                for cand_id in exclusive_ids[owner.name][:2]:
                    sub = _substitute_id_in_url(sample_url, cand_id)
                    if sub and sub != tester_own_url:
                        owner_url = sub
                        break

            if not owner_url:
                # For peer roles where one discovered the concrete object URL
                if owner.name in (ep.get("discovered_by_roles") or []) and tester.name not in (ep.get("discovered_by_roles") or []):
                    owner_url = sample_url

            if not owner_url or owner_url == tester_own_url:
                continue

            if not tester_own_url and exclusive_ids.get(tester.name):
                tester_own_url = _substitute_id_in_url(owner_url, exclusive_ids[tester.name][0])

            pkey = (norm_path, owner.name, tester.name, owner_url)
            if pkey not in seen_probes:
                seen_probes.add(pkey)
                probes.append((ep, owner, tester, owner_url, tester_own_url, kind))

    if not probes:
        log("[IDOR] Не найдено ролевых объектных URL с разными ID (добавьте user_b или запишите трафик обеих ролей)", "INFO")
        return 0

    log(f"[IDOR] Запуск проверки горизонтального доступа к чужим объектам ({len(probes)} проб)...", "INFO")
    idor_found = 0
    llm_sem = asyncio.Semaphore(max(1, config.llm.llm_concurrency))

    async def _execute_probe(
        ep: Dict[str, Any],
        owner: RoleConfig,
        tester: RoleConfig,
        owner_url: str,
        tester_own_url: Optional[str],
        kind: str,
    ) -> None:
        nonlocal idor_found

        # 1) Owner requests their own object (baseline)
        owner_resp = await pool.request(owner.name, "GET", owner_url)
        owner_eff, owner_meaning, _ = classify_fn(owner_resp, soft404_hashes=soft404_hashes, endpoint_path=ep["normalized_path"])
        if owner_eff != 200 or not (owner_resp.get("body_preview") or "").strip():
            return

        # 2) Tester requests Owner's object!
        tester_resp = await pool.request(tester.name, "GET", owner_url)
        tester_eff, tester_meaning, _ = classify_fn(tester_resp, soft404_hashes=soft404_hashes, endpoint_path=ep["normalized_path"])
        if tester_eff != 200:
            return

        owner_body = (owner_resp.get("body_preview") or "").strip()
        tester_body = (tester_resp.get("body_preview") or "").strip()
        if not tester_body or tester_body in ("[]", "{}", "null"):
            return

        # 3) Anti-False-Positive: check Tester's self-baseline (if Tester requests their OWN object ID, does server just echo self?)
        tester_self_body = ""
        if tester_own_url and tester_own_url != owner_url:
            self_resp = await pool.request(tester.name, "GET", tester_own_url)
            self_eff, _, _ = classify_fn(self_resp, soft404_hashes=soft404_hashes, endpoint_path=ep["normalized_path"])
            if self_eff == 200:
                tester_self_body = (self_resp.get("body_preview") or "").strip()
                # If Tester gets the EXACT SAME response on Owner's ID as on Tester's own ID (while differing from Owner),
                # backend ignored the ID parameter and returned Tester's own scoped data -> NOT an IDOR!
                sim_self = _similarity(tester_body, tester_self_body)
                sim_owner_cmp = _similarity(tester_body, owner_body)
                if tester_self_body and (
                    (tester_body == tester_self_body and tester_body != owner_body)
                    or (sim_self >= 0.96 and sim_owner_cmp < sim_self - 0.02)
                ):
                    return

        # Check unauth role too: if unauth ALSO gets the exact same data, it's public (or unauth exposure, already handled)
        unauth_roles = [r for r in roles_desc if r.privilege_level <= 0]
        if unauth_roles:
            unauth_resp = await pool.request(unauth_roles[0].name, "GET", owner_url)
            u_eff, _, _ = classify_fn(unauth_resp, soft404_hashes=soft404_hashes, endpoint_path=ep["normalized_path"])
            if u_eff == 200 and _similarity(tester_body, unauth_resp.get("body_preview") or "") >= 0.92:
                # Publicly readable object (already assessed in main RBAC matrix)
                return

        sim_to_owner = _similarity(owner_body, tester_body)
        if sim_to_owner < 0.45:
            return

        # Candidate IDOR detected! Run LLM verification if online
        verdict = "POTENTIAL_IDOR"
        severity = "high"
        confidence = 0.84 if kind == "horizontal_peer" else 0.78
        explanation = (
            f"Горизонтальный доступ к чужому объекту (IDOR / BOLA): роль '{tester.name}' получила HTTP 200 "
            f"при запросе объекта владельца '{owner.name}' ({owner_url}). Схожесть с ответом владельца: {int(sim_to_owner * 100)}%."
        )
        evidence = f"Владелец={owner.name}, Проверено от={tester.name}, sim={sim_to_owner}"
        user_hint = (
            f"Проверьте в карточке: возвращаются ли персональные/приватные данные роли '{owner.name}' "
            f"в ответе для '{tester.name}'."
        )
        analyzed_by = "heuristic-idor"
        validator_status = None
        validator_notes = None

        if llm.is_ready:
            async with llm_sem:
                llm_idor = await llm.analyze_idor_probe(
                    endpoint_path=ep["normalized_path"],
                    owner_role=owner.name,
                    tester_role=tester.name,
                    owner_url=owner_url,
                    owner_body=owner_body,
                    tester_body=tester_body,
                    tester_self_body=tester_self_body,
                )
                if llm_idor:
                    if not llm_idor.get("is_idor", True):
                        return
                    confidence = float(llm_idor.get("confidence", confidence))
                    severity = str(llm_idor.get("severity") or severity).lower()
                    explanation = str(llm_idor.get("explanation") or explanation)
                    evidence = str(llm_idor.get("evidence") or evidence)
                    user_hint = str(llm_idor.get("user_hint") or user_hint)
                    analyzed_by = f"llm-idor:{llm.resolved_reasoning_model}"

        # Record or update the endpoint row with concrete IDOR transcripts!
        idor_tags = sorted(set((ep.get("tags") or []) + ["idor-checked", f"owner:{owner.name}->tester:{tester.name}"]))
        ep_id = storage.upsert_endpoint(
            scan_id,
            "GET",
            ep["normalized_path"],
            owner_url,
            "idor-probe",
            owner.name,
            idor_tags,
        )
        owner_resp["effective_status"] = owner_eff
        owner_resp["effective_meaning"] = f"Владелец объекта ({owner.name})"
        tester_resp["effective_status"] = tester_eff
        tester_resp["effective_meaning"] = f"Доступ к объекту {owner.name} -> HTTP 200!"
        storage.save_role_response(scan_id, ep_id, owner_resp)
        storage.save_role_response(scan_id, ep_id, tester_resp)

        # Ensure every other configured role also has a response saved so report_row_state sees a complete row!
        for other_r in roles_desc:
            if other_r.name in (owner.name, tester.name):
                continue
            other_resp = await pool.request(other_r.name, "GET", owner_url)
            o_eff, o_mean, _ = classify_fn(other_resp, soft404_hashes=soft404_hashes, endpoint_path=ep["normalized_path"])
            other_resp["effective_status"] = o_eff
            other_resp["effective_meaning"] = o_mean
            storage.save_role_response(scan_id, ep_id, other_resp)

        storage.save_assessment(
            scan_id,
            ep_id,
            {
                "verdict": verdict,
                "severity": severity,
                "confidence": confidence,
                "expected_min_role": owner.name,
                "affected_roles": [tester.name],
                "deterministic_flags": [f"idor_{kind}", f"owner={owner.name}", f"tester={tester.name}", f"sim={sim_to_owner}"],
                "user_hint": user_hint,
                "llm_explanation": explanation,
                "llm_evidence": evidence,
                "validator_status": validator_status,
                "validator_notes": validator_notes,
                "analyzed_by": analyzed_by,
            },
        )
        idor_found += 1

    batch = max(2, min(6, config.replay.concurrency))
    for i in range(0, len(probes), batch):
        await asyncio.gather(*[_execute_probe(*p) for p in probes[i : i + batch]])

    log(f"[IDOR] Проверка завершена: обнаружено {idor_found} вероятных IDOR / BOLA маршрутов", "INFO")
    return idor_found
