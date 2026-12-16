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


class LLMAgentSuite:
    """
    Multi-agent LLM interface tuned for gigacode-serve (https://github.com/errypie/gigacode):
    - Connects to http://127.0.0.1:8765/proxy/v1 (direct model proxy with auto-refreshed JWT)
    - Automatically falls back to http://127.0.0.1:8765/v1 (model="gigacode") if /proxy/v1 is unavailable
    - Auto-selects Qwen (fast_model) and DeepSeek (reasoning_model) from GET /models when set to "auto"
    - Gracefully disables itself if localhost:8765 is unreachable so scans still complete with heuristics
    """

    def __init__(self, config: LLMConfig) -> None:
        self.config = config
        self.active_base_url: str = config.base_url.rstrip("/")
        self.resolved_fast_model: str = config.fast_model
        self.resolved_reasoning_model: str = config.reasoning_model
        self.available_models: List[str] = []
        self.is_ready: bool = False
        self._http_client: Optional[httpx.AsyncClient] = None
        self._client: Optional[AsyncOpenAI] = None

    async def initialize(self, log: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
        """Probe gigacode-serve /proxy/v1 (and fallback /v1), resolve models, and build AsyncOpenAI client."""
        if not self.config.enabled:
            self.is_ready = False
            return {"ready": False, "reason": "disabled_in_config"}

        self._http_client = httpx.AsyncClient(
            verify=self.config.verify_ssl,
            timeout=httpx.Timeout(self.config.timeout_seconds, connect=5.0),
        )

        candidates = [self.config.base_url.rstrip("/")]
        if self.config.fallback_to_gigacode_v1 and candidates[0].endswith("/proxy/v1"):
            candidates.append(candidates[0][: -len("/proxy/v1")] + "/v1")

        headers = {}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        last_err = ""
        for idx, base in enumerate(candidates):
            try:
                resp = await self._http_client.get(f"{base}/models", headers=headers, timeout=5.0)
                if resp.status_code == 200:
                    payload = resp.json()
                    raw_models = payload.get("data", []) if isinstance(payload, dict) else []
                    models = [str(m.get("id")) for m in raw_models if isinstance(m, dict) and m.get("id")]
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
                            f"[LLM/gigacode] Подключено к {self.active_base_url}{note} | "
                            f"fast={self.resolved_fast_model}, reasoning={self.resolved_reasoning_model} "
                            f"(доступно моделей: {len(models)})"
                        )
                    return {
                        "ready": True,
                        "base_url": self.active_base_url,
                        "fast_model": self.resolved_fast_model,
                        "reasoning_model": self.resolved_reasoning_model,
                        "models": models,
                    }
                last_err = f"{base}/models -> HTTP {resp.status_code}"
            except Exception as exc:
                last_err = f"{base}/models -> {type(exc).__name__}: {exc}"

        self.is_ready = False
        if log:
            log(
                f"[LLM/gigacode] Сервер недоступен ({last_err}). "
                f"Продолжаем в эвристическом режиме (проверьте, что gigacode-serve запущен на порту 8765)."
            )
        return {"ready": False, "error": last_err}

    async def close(self) -> None:
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None
            self._client = None
        self.is_ready = False

    async def _chat_json(self, model: str, system_prompt: str, user_prompt: str) -> Any:
        if not self.is_ready or not self._client:
            raise RuntimeError("LLM client is not ready")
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

    # ---------------- Agent 1: Contextual Fuzzing Wordlist (Qwen) ----------------

    async def generate_contextual_wordlist(
        self,
        discovered_paths: List[str],
        js_hints: List[str],
        limit: int = 80,
        log: Optional[Callable[[str], None]] = None,
    ) -> List[str]:
        if not self.is_ready or not self._client:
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

    # ---------------- Agent 2: RBAC Semantic Diff Analyst (DeepSeek/Qwen) ----------------

    async def analyze_rbac_diff(
        self,
        endpoint_info: Dict[str, Any],
        role_snapshots: List[Dict[str, Any]],
        deterministic_flags: List[str],
    ) -> Optional[Dict[str, Any]]:
        if not self.is_ready or not self._client:
            return None

        system_prompt = """You are an expert Application Security RBAC & Authorization Auditor.
You analyze HTTP responses to the SAME endpoint replayed under multiple user roles (sorted from highest privilege like 'admin' to lowest like 'user' and 'unauth').

Your job is to determine if there is a Broken Access Control (BFLA / Privilege Escalation / Unauthenticated Exposure / IDOR) issue, while STRICTLY avoiding false positives:
- A 200 OK for a lower-privileged role is NOT a bug if the body is a soft error (e.g. {"error": "forbidden"}, {"ok": false}), an empty list [], a login page HTML, or clearly public/reference data (currencies, countries, healthcheck, static landing page, own user profile filtered to self).
- A 200 OK IS a high-confidence bug if a lower-privileged role (e.g. 'user' or 'unauth') receives admin-only data, lists of other users, internal config/secrets, audit logs, or admin UI/operations that belong to a higher privilege tier.

Respond STRICTLY as a JSON object with this exact schema:
{
  "verdict": "VULNERABLE_BFLA | VULNERABLE_UNAUTH | POTENTIAL_IDOR | SUSPICIOUS_REVIEW | OK_PROTECTED | OK_PUBLIC",
  "severity": "critical | high | medium | low | info",
  "confidence": 0.0,
  "expected_min_role": "role name e.g. admin / user / unauth",
  "affected_roles": ["lower role names that improperly gained access"],
  "explanation": "Concise explanation in Russian (2-4 sentences) why this is an issue or safe.",
  "evidence": "Specific fields, keys, status codes, or response differences proving the verdict."
}"""

        max_chars = max(500, self.config.max_body_chars_for_llm // max(1, len(role_snapshots)))
        compact_roles = []
        for snap in role_snapshots:
            compact_roles.append(
                {
                    "role": snap["role_name"],
                    "privilege_level": snap["privilege_level"],
                    "status_code": snap.get("status_code"),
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

    # ---------------- Agent 3: Adversarial Validator (DeepSeek Skeptic) ----------------

    async def validate_finding_adversarially(
        self,
        endpoint_info: Dict[str, Any],
        role_snapshots: List[Dict[str, Any]],
        candidate_assessment: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """
        Independent skeptic agent whose sole objective is to disprove false positives before alerting humans.
        """
        if not self.is_ready or not self._client or not self.config.enable_adversarial_validator:
            return None

        system_prompt = """You are an Adversarial Security Triage Skeptic.
Another agent flagged an HTTP endpoint as a potential Broken Access Control / RBAC vulnerability.
Your SOLE job is to try to DISPROVE it and catch false positives:
1. Check if the lower-privileged response is actually a login redirect, soft-403/error JSON, empty result, or generic public data (like UI shell, healthcheck, reference catalog, user's own scoped data).
2. Check if there is concrete, undeniable evidence in the response payload/schema that privileged or unauthorized data actually leaked to the lower role.
3. Be conservative: if evidence is weak or ambiguous, downgrade verdict to SUSPICIOUS_REVIEW or OK_PUBLIC/OK_PROTECTED and lower confidence.

Respond STRICTLY as a JSON object:
{
  "validator_status": "CONFIRMED | DOWNGRADED | REJECTED_FP",
  "final_verdict": "VULNERABLE_BFLA | VULNERABLE_UNAUTH | POTENTIAL_IDOR | SUSPICIOUS_REVIEW | OK_PROTECTED | OK_PUBLIC",
  "final_severity": "critical | high | medium | low | info",
  "final_confidence": 0.0,
  "validator_notes": "Short skeptical justification in Russian (1-3 sentences)."
}"""

        max_chars = max(500, self.config.max_body_chars_for_llm // max(1, len(role_snapshots)))
        compact_roles = [
            {
                "role": s["role_name"],
                "privilege_level": s["privilege_level"],
                "status_code": s.get("status_code"),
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
