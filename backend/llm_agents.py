import asyncio
import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
from openai import AsyncOpenAI

from .config import LLMConfig

THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", re.DOTALL)


def _strip_reasoning_and_extract_json(raw_text: str) -> Any:
    """Clean DeepSeek-R1 <think>...</think> blocks and extract valid JSON object/array."""
    cleaned = THINK_TAG_RE.sub("", raw_text or "").strip()
    m = JSON_BLOCK_RE.search(cleaned)
    if m:
        cleaned = m.group(1).strip()
    else:
        start_obj = cleaned.find("{")
        start_arr = cleaned.find("[")
        starts = [idx for idx in (start_obj, start_arr) if idx != -1]
        if starts:
            start = min(starts)
            end = max(cleaned.rfind("}"), cleaned.rfind("]"))
            if end > start:
                cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


def _pick_models(available: List[str], fast_cfg: str, reasoning_cfg: str) -> Tuple[str, str]:
    """Select optimal fast (Qwen) and reasoning (DeepSeek / strongest) models from /models."""
    if not available:
        return (
            fast_cfg if fast_cfg and fast_cfg != "auto" else "gigacode",
            reasoning_cfg if reasoning_cfg and reasoning_cfg != "auto" else "gigacode",
        )

    def _find_match(keywords: Tuple[str, ...]) -> Optional[str]:
        for kw in keywords:
            for m in available:
                if kw in m.lower():
                    return m
        return None

    if fast_cfg and fast_cfg != "auto":
        fast = fast_cfg
    else:
        fast = _find_match(("qwen", "coder", "flash", "mini", "fast")) or available[0]

    if reasoning_cfg and reasoning_cfg != "auto":
        reasoning = reasoning_cfg
    else:
        reasoning = _find_match(("deepseek-r1", "deepseek", "r1", "reason", "qwen")) or available[0]

    return fast, reasoning


class QwenServeClient:
    """
    Async client for local `qwen serve` HTTP daemon (default http://127.0.0.1:4170).
    Protocol:
      - Read-only probe: GET /health + GET /capabilities
      - Sessions: POST /session -> POST /session/{id}/prompt -> SSE GET /session/{id}/events
      - Cleanup: DELETE /session/{id}
    Uses a small pool of recycled sessions so analysis stays fast and context never bloats.
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:4170",
        token: Optional[str] = None,
        timeout: float = 120.0,
        pool_size: int = 3,
        max_turns_per_session: int = 18,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.pool_size = max(1, pool_size)
        self.max_turns_per_session = max_turns_per_session
        self._http = httpx.AsyncClient(
            trust_env=False,
            timeout=httpx.Timeout(timeout, connect=5.0),
            follow_redirects=False,
        )
        self._lock = asyncio.Lock()
        self._sessions: List[Dict[str, Any]] = []
        self._slot_sem = asyncio.Semaphore(self.pool_size)

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        if extra:
            h.update(extra)
        return h

    async def probe(self) -> Dict[str, Any]:
        """Read-only availability check. Never opens agent sessions."""
        try:
            h_resp = await self._http.get(f"{self.base_url}/health", headers=self._headers(), timeout=3.0)
            if h_resp.status_code != 200:
                return {"ready": False, "error": f"/health HTTP {h_resp.status_code}"}
            h_data = h_resp.json()
            if not isinstance(h_data, dict) or h_data.get("status") != "ok":
                return {"ready": False, "error": "unexpected /health payload"}

            c_resp = await self._http.get(f"{self.base_url}/capabilities", headers=self._headers(), timeout=3.0)
            caps = c_resp.json() if c_resp.status_code == 200 else {}
            features = caps.get("features") or []
            if caps.get("mode") == "http-bridge" and "session_create" in features:
                return {
                    "ready": True,
                    "provider": "qwen_serve",
                    "base_url": self.base_url,
                    "mode": caps.get("mode"),
                    "models": ["qwen-serve"],
                    "fast_model": "qwen-serve",
                    "reasoning_model": "qwen-serve",
                }
            return {"ready": False, "error": "session_create capability missing"}
        except Exception as exc:
            return {"ready": False, "error": f"{type(exc).__name__}: {exc}"}

    async def _create_session(self) -> Dict[str, Any]:
        resp = await self._http.post(
            f"{self.base_url}/session",
            headers=self._headers(),
            json={"sessionScope": "thread", "permissionPolicy": "reject"},
        )
        resp.raise_for_status()
        data = resp.json()
        sid = data.get("sessionId") or data.get("id")
        if not sid:
            raise RuntimeError("qwen serve did not return sessionId")
        return {"id": sid, "turns": 0, "busy": False}

    async def _delete_session(self, sid: str) -> None:
        try:
            await self._http.delete(f"{self.base_url}/session/{sid}", headers=self._headers(), timeout=5.0)
        except Exception:
            pass

    async def _acquire_session(self) -> Dict[str, Any]:
        async with self._lock:
            for slot in self._sessions:
                if not slot["busy"]:
                    if slot["turns"] >= self.max_turns_per_session:
                        old_id = slot["id"]
                        self._sessions.remove(slot)
                        asyncio.create_task(self._delete_session(old_id))
                        break
                    slot["busy"] = True
                    return slot
            slot = await self._create_session()
            slot["busy"] = True
            self._sessions.append(slot)
            return slot

    async def _release_session(self, slot: Dict[str, Any], *, broken: bool = False) -> None:
        async with self._lock:
            slot["busy"] = False
            if broken or slot["turns"] >= self.max_turns_per_session:
                if slot in self._sessions:
                    self._sessions.remove(slot)
                asyncio.create_task(self._delete_session(slot["id"]))

    async def ask(self, system_prompt: str, user_prompt: str) -> str:
        """Send a single structured prompt to qwen serve and collect the agent's message chunks via SSE."""
        combined = (
            f"INSTRUCTIONS:\n{system_prompt}\n\n"
            f"INPUT DATA (respond ONLY with valid JSON, do not call any tools):\n{user_prompt}"
        )
        async with self._slot_sem:
            slot = await self._acquire_session()
            broken = False
            try:
                sid = slot["id"]
                p_resp = await self._http.post(
                    f"{self.base_url}/session/{sid}/prompt",
                    headers=self._headers(),
                    json={"prompt": [{"type": "text", "text": combined}]},
                )
                p_resp.raise_for_status()
                pdata = p_resp.json()
                prompt_id = pdata.get("promptId")
                last_ev = pdata.get("lastEventId")

                sse_headers = self._headers({"Accept": "text/event-stream"})
                if last_ev is not None:
                    sse_headers["Last-Event-ID"] = str(last_ev)

                chunks: List[str] = []
                async with self._http.stream(
                    "GET",
                    f"{self.base_url}/session/{sid}/events",
                    headers=sse_headers,
                    timeout=httpx.Timeout(self.timeout, connect=5.0),
                ) as stream:
                    stream.raise_for_status()
                    event_name = ""
                    data_lines: List[str] = []

                    async for raw_line in stream.aiter_lines():
                        line = raw_line.rstrip("\r\n")
                        if line.startswith("event:"):
                            event_name = line[6:].strip()
                        elif line.startswith("data:"):
                            data_lines.append(line[5:].lstrip())
                        elif not line and data_lines:
                            raw_data = "\n".join(data_lines)
                            data_lines = []
                            try:
                                ev = json.loads(raw_data)
                            except Exception:
                                continue

                            ev_type = ev.get("type") or event_name
                            if ev_type == "session_update":
                                upd = (ev.get("data") or ev).get("update") or {}
                                if upd.get("sessionUpdate") == "agent_message_chunk":
                                    content = upd.get("content")
                                    if isinstance(content, dict) and isinstance(content.get("text"), str):
                                        chunks.append(content["text"])
                                    elif isinstance(content, str):
                                        chunks.append(content)
                                    elif isinstance(upd.get("text"), str):
                                        chunks.append(upd["text"])
                            elif ev_type == "turn_complete":
                                ev_pid = ev.get("promptId") or (ev.get("data") or {}).get("promptId")
                                if not prompt_id or not ev_pid or ev_pid == prompt_id:
                                    break
                            elif ev_type in ("turn_error", "session_died", "session_closed"):
                                broken = True
                                raise RuntimeError(f"qwen serve {ev_type}: {raw_data[:200]}")

                slot["turns"] += 1
                return "".join(chunks).strip()
            except Exception:
                broken = True
                raise
            finally:
                await self._release_session(slot, broken=broken)

    async def close(self) -> None:
        async with self._lock:
            sids = [s["id"] for s in self._sessions]
            self._sessions.clear()
        for sid in sids:
            await self._delete_session(sid)
        await self._http.aclose()


class LLMAgentSuite:
    """
    Multi-provider LLM interface supporting:
    1. Priority: local `qwen serve` HTTP daemon (http://127.0.0.1:4170)
    2. GigaCode Proxy (http://127.0.0.1:8765/proxy/v1) & GigaCode ACP (/v1)
    Runs always-on semantic RBAC evaluation (effective status codes, 200-as-404 detection,
    session-expiry hints) + Adversarial Validator.
    """

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self.active_provider: str = ""
        self.active_base_url: str = config.base_url.rstrip("/")
        self.resolved_fast_model: str = config.fast_model
        self.resolved_reasoning_model: str = config.reasoning_model
        self.available_models: List[str] = []
        self.is_ready: bool = False
        self._http_client: Optional[httpx.AsyncClient] = None
        self._client: Optional[AsyncOpenAI] = None
        self._qwen_client: Optional[QwenServeClient] = None

    async def _try_qwen_serve(self, log: Optional[Callable[[str], None]] = None) -> Optional[Dict[str, Any]]:
        qc = QwenServeClient(
            base_url=self.config.qwen_serve_url,
            token=self.config.qwen_serve_token,
            timeout=self.config.timeout_seconds,
            pool_size=max(1, min(4, self.config.llm_concurrency)),
        )
        info = await qc.probe()
        if info.get("ready"):
            self._qwen_client = qc
            self.active_provider = "qwen_serve"
            self.active_base_url = qc.base_url
            self.available_models = ["qwen-serve"]
            self.resolved_fast_model = "qwen-serve"
            self.resolved_reasoning_model = "qwen-serve"
            self.is_ready = True
            if log:
                log(f"[LLM/QwenServe] Подключено к {qc.base_url} (приоритетный локальный агентский мост)")
            return info
        await qc.close()
        return None

    async def _try_gigacode(self, log: Optional[Callable[[str], None]] = None) -> Optional[Dict[str, Any]]:
        self._http_client = httpx.AsyncClient(
            verify=self.config.verify_ssl,
            trust_env=False,
            timeout=httpx.Timeout(self.config.timeout_seconds, connect=5.0),
        )
        candidates = [self.config.base_url.rstrip("/")]
        if self.config.fallback_to_gigacode_v1 and candidates[0].endswith("/proxy/v1"):
            candidates.append(candidates[0][: -len("/proxy/v1")] + "/v1")

        headers = {}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        for idx, base in enumerate(candidates):
            try:
                resp = await self._http_client.get(f"{base}/models", headers=headers, timeout=4.0)
                if resp.status_code == 200:
                    payload = resp.json()
                    raw_models = payload.get("data", []) if isinstance(payload, dict) else []
                    models = [str(m.get("id")) for m in raw_models if isinstance(m, dict) and m.get("id")]
                    if not models:
                        continue
                    self.active_provider = "gigacode"
                    self.active_base_url = base
                    self.available_models = models
                    self.resolved_fast_model, self.resolved_reasoning_model = _pick_models(
                        models, self.config.fast_model, self.config.reasoning_model
                    )
                    self._client = AsyncOpenAI(
                        base_url=self.active_base_url,
                        api_key=self.config.api_key or "local",
                        http_client=self._http_client,
                    )
                    self.is_ready = True
                    if log:
                        note = " (fallback /v1)" if idx > 0 else ""
                        log(
                            f"[LLM/GigaCode] Подключено к {self.active_base_url}{note} | "
                            f"fast={self.resolved_fast_model}, reasoning={self.resolved_reasoning_model} "
                            f"(моделей: {len(models)})"
                        )
                    return {
                        "ready": True,
                        "provider": "gigacode",
                        "base_url": self.active_base_url,
                        "fast_model": self.resolved_fast_model,
                        "reasoning_model": self.resolved_reasoning_model,
                        "models": models,
                    }
            except Exception:
                continue

        await self._http_client.aclose()
        self._http_client = None
        return None

    async def initialize(self, log: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
        """Connect to preferred local LLM service (default priority: Qwen Serve :4170 -> GigaCode :8765)."""
        if not self.config.enabled:
            self.is_ready = False
            return {"ready": False, "reason": "disabled_in_config"}

        pref = (self.config.provider or "auto").lower()

        if pref in ("auto", "qwen_serve", "qwen"):
            res = await self._try_qwen_serve(log)
            if res:
                return res
            if pref in ("qwen_serve", "qwen"):
                self.is_ready = False
                if log:
                    log(f"[LLM/QwenServe] Сервер {self.config.qwen_serve_url} недоступен. Продолжаем по правилам.")
                return {"ready": False, "error": "qwen_serve unavailable"}

        if pref in ("auto", "gigacode"):
            res = await self._try_gigacode(log)
            if res:
                return res

        self.is_ready = False
        if log:
            log("[LLM] Ни Qwen Serve (:4170), ни GigaCode (:8765) недоступны. Продолжаем в эвристическом режиме.")
        return {"ready": False, "error": "no local LLM service available"}

    async def close(self) -> None:
        if self._qwen_client:
            await self._qwen_client.close()
            self._qwen_client = None
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None
            self._client = None
        self.is_ready = False

    async def _chat_json(self, model: str, system_prompt: str, user_prompt: str) -> Any:
        if not self.is_ready:
            raise RuntimeError("LLM client is not ready")
        if self._qwen_client:
            content = await self._qwen_client.ask(system_prompt, user_prompt)
            return _strip_reasoning_and_extract_json(content)
        if not self._client:
            raise RuntimeError("OpenAI client not initialized")
        resp = await self._client.chat.completions.create(
            model=model,
            temperature=0.1,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        )
        content = resp.choices[0].message.content or ""
        return _strip_reasoning_and_extract_json(content)

    # ---------------- Agent 1: Contextual Fuzzing Wordlist ----------------

    async def generate_contextual_wordlist(
        self,
        discovered_paths: List[str],
        js_hints: List[str],
        limit: int = 80,
        log: Optional[Callable[[str], None]] = None,
    ) -> List[str]:
        if not self.is_ready:
            return []

        system_prompt = (
            "You are a senior Application Security engineer performing authorized internal API discovery "
            "on a staging environment. Based on observed routes and JS hints, predict likely hidden or "
            "sibling web/API paths (especially admin, management, internal, export, audit, debug, config, "
            "and versioned API endpoints) that follow the target's exact naming convention. "
            "Return ONLY a JSON object: {\"paths\": [\"/api/...\", ...]} with no extra commentary."
        )
        user_payload = {
            "observed_paths": sorted(set(discovered_paths))[:120],
            "js_route_hints": sorted(set(js_hints))[:80],
            "max_paths": limit,
        }
        try:
            data = await self._chat_json(
                self.resolved_fast_model,
                system_prompt,
                json.dumps(user_payload, ensure_ascii=False),
            )
            raw_paths = data.get("paths", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
            clean: List[str] = []
            for p in raw_paths:
                if isinstance(p, str) and p.strip():
                    s = p.strip().split("?", 1)[0]
                    if not s.startswith("/"):
                        s = "/" + s
                    if 2 <= len(s) <= 140 and " " not in s:
                        clean.append(s)
            if log:
                log(f"[LLM-Wordlist ({self.resolved_fast_model})] Сгенерировано {len(clean)} контекстных путей")
            return clean[:limit]
        except Exception as exc:
            if log:
                log(f"[LLM-Wordlist] Ошибка генерации словаря (продолжаем со встроенным): {exc}")
            return []

    # ---------------- Agent 2: Deep Semantic RBAC & Real-Status Analyst ----------------

    async def analyze_rbac_diff(
        self,
        endpoint_info: Dict[str, Any],
        role_snapshots: List[Dict[str, Any]],
        deterministic_flags: List[str],
    ) -> Optional[Dict[str, Any]]:
        if not self.is_ready:
            return None

        system_prompt = """You are an elite Application Security RBAC & Authorization Auditor.
You analyze HTTP responses to the SAME endpoint replayed under multiple user roles (sorted from highest privilege like 'admin' to lowest like 'user' and 'unauth').

CRITICAL RULES (Zero False Positives):
1. NEVER trust HTTP status code blindly! Inspect the ACTUAL response body, content-type, and Location header for EACH role and assign a REAL semantic `effective_status`:
   - If HTTP 200 body says "404", "Not Found", "Страница не найдена", or is a generic empty SPA shell / fallback HTML page -> `effective_status: 404`! If ALL roles get soft-404 -> verdict MUST be `OK_NOT_FOUND`.
   - If HTTP 200 or 302 body/redirect is a Login / SSO / Auth form ("Войти", "Sign in", "Авторизация", "Session expired", redirect to /login or /sso) -> `effective_status: 401` and `is_auth_failure: true`! If an authenticated role (admin or user) gets this -> verdict is `SESSION_EXPIRED` and give a clear `user_hint` explaining which role's cookie/session failed!
   - If HTTP 200 body is a soft permission error ({"ok": false, "error": "Forbidden"}, "Недостаточно прав", "Access denied") -> `effective_status: 403`!
   - If HTTP 200 returns real business data -> `effective_status: 200`.
2. Distinguish clearly between:
   - `VULNERABLE_BFLA`: lower authenticated role (e.g. user) received real privileged/admin data or admin actions meant only for higher role.
   - `VULNERABLE_UNAUTH`: unauthenticated guest received sensitive/internal data.
   - `POTENTIAL_IDOR`: role accessed another user's specific object.
   - `OK_NOT_FOUND`: endpoint does not exist (hard 404 or soft-404 HTML/SPA page).
   - `SESSION_EXPIRED`: one of the authenticated roles (admin or user) failed authentication (401 / login page / stale cookie), so access comparison is unreliable.
   - `OK_PROTECTED`: higher role gets real data (200), lower roles are properly blocked (401/403/soft-403/empty filtered).
   - `OK_PUBLIC`: legitimate public/reference endpoint (health, currencies, static UI landing, own scoped profile).
   - `SUSPICIOUS_REVIEW`: genuinely ambiguous business endpoint that needs human confirmation.
3. ALWAYS fill `user_hint` in Russian — a direct, practical 1-sentence tip for the security analyst.

Respond STRICTLY as valid JSON matching this schema:
{
  "verdict": "VULNERABLE_BFLA | VULNERABLE_UNAUTH | POTENTIAL_IDOR | SUSPICIOUS_REVIEW | OK_PROTECTED | OK_PUBLIC | OK_NOT_FOUND | SESSION_EXPIRED",
  "severity": "critical | high | medium | low | info",
  "confidence": 0.0,
  "expected_min_role": "admin | user | unauth",
  "affected_roles": ["lower roles that improperly accessed data"],
  "role_evaluations": {
    "<role_name>": {
      "effective_status": 200,
      "meaning": "Короткий вердикт по ответу роли на русском (до 8 слов)",
      "is_auth_failure": false
    }
  },
  "user_hint": "Конкретная практическая подсказка пользователю на русском.",
  "explanation": "Краткий разбор на русском (2-3 предложения), почему выставлен такой вердикт и реальные коды.",
  "evidence": "Конкретные поля, фразы из тела, статус-коды или различия ответов."
}"""

        max_chars = max(600, self.config.max_body_chars_for_llm // max(1, len(role_snapshots)))
        compact_roles = []
        for snap in role_snapshots:
            compact_roles.append(
                {
                    "role": snap["role_name"],
                    "privilege_level": snap["privilege_level"],
                    "http_status": snap.get("status_code"),
                    "content_type": snap.get("content_type"),
                    "body_size": snap.get("body_size"),
                    "body_hash": snap.get("body_hash"),
                    "redirect_location": snap.get("redirect_location"),
                    "json_schema": snap.get("json_schema_summary"),
                    "body_snippet": (snap.get("body_preview") or "")[:max_chars],
                }
            )

        user_payload = {
            "endpoint": {
                "method": endpoint_info["method"],
                "normalized_path": endpoint_info["normalized_path"],
                "sample_url": endpoint_info["sample_url"],
                "discovery_source": endpoint_info["discovery_source"],
                "discovered_by_roles": endpoint_info["discovered_by_roles"],
                "tags": endpoint_info["tags"],
            },
            "deterministic_signals": deterministic_flags,
            "role_responses": compact_roles,
        }

        try:
            parsed = await self._chat_json(
                self.resolved_reasoning_model,
                system_prompt,
                json.dumps(user_payload, ensure_ascii=False),
            )
            if isinstance(parsed, dict) and "verdict" in parsed:
                return parsed
        except Exception:
            return None
        return None

    # ---------------- Agent 3: Adversarial Validator Skeptic ----------------

    async def validate_finding_adversarially(
        self,
        endpoint_info: Dict[str, Any],
        role_snapshots: List[Dict[str, Any]],
        candidate_assessment: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Independent skeptic agent whose sole objective is to disprove false positives."""
        if not self.is_ready or not self.config.enable_adversarial_validator:
            return None

        system_prompt = """You are an Adversarial Security Triage Skeptic.
Another agent flagged an HTTP endpoint as a potential Broken Access Control / RBAC vulnerability.
Your SOLE job is to try to DISPROVE it and catch false positives:
1. Check if HTTP 200 is actually a soft-404 ("Страница не найдена", SPA index.html shell), login form / SSO redirect (401), soft-403 error JSON, empty array, or generic public data.
2. Check if there is concrete, undeniable evidence in the payload that privileged/admin data actually leaked to a lower role.
3. If it's a soft-404 -> set final_verdict to OK_NOT_FOUND. If it's a login page / stale cookie -> set final_verdict to SESSION_EXPIRED. If evidence is weak -> downgrade to SUSPICIOUS_REVIEW or OK_PUBLIC/OK_PROTECTED.

Respond STRICTLY as valid JSON:
{
  "validator_status": "CONFIRMED | DOWNGRADED | REJECTED_FP",
  "final_verdict": "VULNERABLE_BFLA | VULNERABLE_UNAUTH | POTENTIAL_IDOR | SUSPICIOUS_REVIEW | OK_PROTECTED | OK_PUBLIC | OK_NOT_FOUND | SESSION_EXPIRED",
  "final_severity": "critical | high | medium | low | info",
  "final_confidence": 0.0,
  "validator_notes": "Короткое скептическое обоснование на русском (1-3 предложения)."
}"""

        max_chars = max(500, self.config.max_body_chars_for_llm // max(1, len(role_snapshots)))
        compact_roles = [
            {
                "role": s["role_name"],
                "privilege_level": s["privilege_level"],
                "http_status": s.get("status_code"),
                "body_size": s.get("body_size"),
                "body_hash": s.get("body_hash"),
                "redirect_location": s.get("redirect_location"),
                "json_schema": s.get("json_schema_summary"),
                "body_snippet": (s.get("body_preview") or "")[:max_chars],
            }
            for s in role_snapshots
        ]

        user_payload = {
            "endpoint": f"{endpoint_info['method']} {endpoint_info['normalized_path']}",
            "discovered_by_roles": endpoint_info["discovered_by_roles"],
            "candidate_claim": {
                "verdict": candidate_assessment.get("verdict"),
                "severity": candidate_assessment.get("severity"),
                "confidence": candidate_assessment.get("confidence"),
                "affected_roles": candidate_assessment.get("affected_roles"),
                "explanation": candidate_assessment.get("llm_explanation"),
                "evidence": candidate_assessment.get("llm_evidence"),
            },
            "raw_role_responses": compact_roles,
        }

        try:
            parsed = await self._chat_json(
                self.resolved_reasoning_model,
                system_prompt,
                json.dumps(user_payload, ensure_ascii=False),
            )
            if isinstance(parsed, dict) and "validator_status" in parsed:
                return parsed
        except Exception:
            return None
        return None

    # ---------------- Agent 4: Horizontal IDOR / BOLA Ownership Verifier ----------------

    async def analyze_idor_probe(
        self,
        *,
        endpoint_path: str,
        owner_role: str,
        tester_role: str,
        owner_url: str,
        owner_body: str,
        tester_body: str,
        tester_self_body: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Verify whether `tester_role` genuinely read `owner_role`'s private object (IDOR/BOLA)."""
        if not self.is_ready:
            return None

        system_prompt = """You are an Application Security BOLA / IDOR Verification Specialist.
We tested object-level authorization by requesting a concrete resource owned by `owner_role` using the session of `tester_role`.

Determine if this is a REAL Horizontal IDOR / BOLA issue (`is_idor: true`) or a False Positive (`is_idor: false`):
- `is_idor: false` if the response is a soft-404 ("Страница не найдена", SPA HTML shell), soft-403/error JSON, login page, public/shared reference data (catalogs, public news, currencies, common dictionary), OR if `tester_body` simply returned `tester_role`'s OWN data (ignoring the ID in the URL).
- `is_idor: true` ONLY if `tester_body` contains private/user-specific business data belonging to `owner_role` (orders, documents, profile details, tickets, invoices, settings, PII).

Respond STRICTLY as valid JSON:
{
  "is_idor": true,
  "severity": "critical | high | medium",
  "confidence": 0.0,
  "user_hint": "Конкретная подсказка аналитику на русском (1 предложение).",
  "explanation": "Краткое объяснение на русском (2-3 предложения), какие именно данные владельца утекли.",
  "evidence": "Конкретные поля/значения из ответа, подтверждающие утечку чужого объекта."
}"""

        max_c = max(700, self.config.max_body_chars_for_llm // 3)
        user_payload = {
            "endpoint_template": endpoint_path,
            "tested_object_url": owner_url,
            "owner_role": owner_role,
            "tester_role": tester_role,
            "owner_response_snippet": owner_body[:max_c],
            "tester_response_on_owner_object": tester_body[:max_c],
            "tester_response_on_own_object_baseline": tester_self_body[:max_c] if tester_self_body else None,
        }
        try:
            parsed = await self._chat_json(
                self.resolved_reasoning_model,
                system_prompt,
                json.dumps(user_payload, ensure_ascii=False),
            )
            if isinstance(parsed, dict) and "is_idor" in parsed:
                return parsed
        except Exception:
            return None
        return None


async def probe_all_llm_services(
    qwen_url: str = "http://127.0.0.1:4170",
    gigacode_url: str = "http://127.0.0.1:8765/proxy/v1",
    api_key: str = "local",
) -> Dict[str, Any]:
    """Read-only probe of both Qwen Serve (:4170) and GigaCode (:8765) for UI status panel."""
    qwen_suite = LLMAgentSuite(LLMConfig(enabled=True, provider="qwen_serve", qwen_serve_url=qwen_url))
    giga_suite = LLMAgentSuite(LLMConfig(enabled=True, provider="gigacode", base_url=gigacode_url, api_key=api_key))
    try:
        qwen_res, giga_res = await asyncio.gather(
            qwen_suite.initialize(),
            giga_suite.initialize(),
        )
    finally:
        await qwen_suite.close()
        await giga_suite.close()

    primary = qwen_res if qwen_res.get("ready") else (giga_res if giga_res.get("ready") else None)
    return {
        "ready": bool(primary),
        "active_provider": primary.get("provider") if primary else None,
        "fast_model": primary.get("fast_model") if primary else None,
        "reasoning_model": primary.get("reasoning_model") if primary else None,
        "models": primary.get("models") if primary else [],
        "services": {
            "qwen_serve": {
                "ready": bool(qwen_res.get("ready")),
                "url": qwen_url,
                "label": "Qwen Serve (:4170)",
            },
            "gigacode": {
                "ready": bool(giga_res.get("ready")),
                "url": giga_res.get("base_url") or gigacode_url,
                "fast_model": giga_res.get("fast_model"),
                "reasoning_model": giga_res.get("reasoning_model"),
                "models_count": len(giga_res.get("models") or []),
                "label": "GigaCode (:8765)",
            },
        },
    }
