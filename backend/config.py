from pathlib import Path
from typing import Dict, List, Optional, Union
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field, field_validator


class TargetConfig(BaseModel):
    name: str = "Staging Target"
    base_url: str
    allowed_hosts: List[str] = Field(default_factory=list)
    seed_paths: List[str] = Field(default_factory=lambda: ["/"])
    openapi_urls: List[str] = Field(default_factory=list)

    @field_validator("base_url")
    @classmethod
    def normalize_base_url(cls, v: str) -> str:
        return v.strip().rstrip("/")

    def resolved_allowed_hosts(self) -> List[str]:
        hosts = {h.lower() for h in self.allowed_hosts if h}
        parsed = urlparse(self.base_url)
        if parsed.hostname:
            hosts.add(parsed.hostname.lower())
        return sorted(hosts)


class TLSConfig(BaseModel):
    verify_ssl: bool = True
    ca_cert_path: Optional[str] = None
    client_cert_path: Optional[str] = None
    client_key_path: Optional[str] = None


class RoleConfig(BaseModel):
    name: str
    privilege_level: int = 10
    description: str = ""
    cookies: Optional[Union[Dict[str, str], str]] = Field(default_factory=dict)
    headers: Dict[str, str] = Field(default_factory=dict)
    client_cert_path: Optional[str] = None
    client_key_path: Optional[str] = None
    har_path: Optional[str] = None
    extract_auth_from_har: bool = True

    def normalized_cookies(self) -> Dict[str, str]:
        if not self.cookies:
            return {}
        if isinstance(self.cookies, dict):
            return {str(k).strip(): str(v).strip() for k, v in self.cookies.items() if str(k).strip()}
        raw = " ".join(self.cookies.strip().splitlines()).strip()
        if raw.lower().startswith("cookie:"):
            raw = raw.split(":", 1)[1].strip()
        parsed: Dict[str, str] = {}
        for part in raw.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip():
                    parsed[k.strip()] = v.strip()
        return parsed

    def raw_cookie_header(self) -> str:
        """
        Return the exact Cookie header value verbatim (without leading 'Cookie:') sanitized
        for HTTP header transport (no CR/LF/TAB/NBSP) so httpx never throws LocalProtocolError.
        """
        if not self.cookies:
            return ""
        if isinstance(self.cookies, dict):
            raw = "; ".join(f"{str(k).strip()}={str(v).strip()}" for k, v in self.cookies.items() if str(k).strip())
        else:
            raw = " ".join(self.cookies.replace("\u00a0", " ").replace("\t", " ").strip().splitlines()).strip()
            if raw.lower().startswith("cookie:"):
                raw = raw.split(":", 1)[1].strip()
        # Strip control chars (< 0x20) and ensure latin-1 encodable for HTTP headers
        cleaned = "".join(ch for ch in raw if ord(ch) >= 0x20 and ord(ch) != 0x7F)
        return cleaned.encode("latin-1", errors="ignore").decode("latin-1").strip()


class CrawlConfig(BaseModel):
    enabled: bool = True
    max_pages_per_role: int = 50
    max_depth: int = 3
    parse_js_bundles: bool = True
    parse_js_chunks: bool = True
    max_js_files: int = 40
    discover_openapi: bool = True
    # Извлекать реальные ID и вложенные ссылки из JSON-ответов API (цепочечный обход как в браузере)
    chain_api_responses: bool = True
    use_playwright_spa: bool = False
    playwright_max_pages: int = 20
    playwright_click_navigation: bool = True
    playwright_max_clicks_per_page: int = 12
    browser_executable_path: Optional[str] = None


class FuzzingConfig(BaseModel):
    enabled: bool = True
    use_llm_wordlist: bool = True
    llm_wordlist_size: int = 80
    custom_wordlist_path: Optional[str] = None
    recursive_depth: int = 2
    use_ffuf_if_available: bool = True
    probe_405_methods: bool = True


class ReplayConfig(BaseModel):
    allow_mutating_methods: bool = False
    # Проверка горизонтального доступа к чужим объектам (IDOR / BOLA: User A <-> User B)
    check_idor: bool = True
    blocked_path_keywords: List[str] = Field(
        default_factory=lambda: [
            "logout",
            "signout",
            "logoff",
            "log-out",
            "sign-out",
            "kill-session",
            "revoke-session",
            "delete-account",
            "reset-db",
        ]
    )
    requests_per_second: float = 30.0
    concurrency: int = 12
    timeout_seconds: float = 12.0


class LLMConfig(BaseModel):
    enabled: bool = True
    # "auto" (приоритет: Qwen Serve :4170 -> GigaCode Proxy :8765/proxy/v1 -> GigaCode :8765/v1)
    # или явно: "qwen_serve" | "gigacode"
    provider: str = "auto"
    qwen_serve_url: str = "http://127.0.0.1:4170"
    qwen_serve_token: Optional[str] = None
    base_url: str = "http://127.0.0.1:8765/proxy/v1"
    api_key: str = "local"
    fast_model: str = "auto"
    reasoning_model: str = "auto"
    fallback_to_gigacode_v1: bool = True
    # Всегда оценивать каждый эндпоинт через LLM (присваивает реальный код ответа, отсекает 200-как-404)
    always_analyze: bool = True
    llm_concurrency: int = 4
    max_body_chars_for_llm: int = 3500
    enable_adversarial_validator: bool = True
    min_alert_confidence: float = 0.75
    timeout_seconds: float = 120.0
    verify_ssl: bool = True


class AppConfig(BaseModel):
    target: TargetConfig
    tls: TLSConfig = Field(default_factory=TLSConfig)
    roles: List[RoleConfig]
    crawl: CrawlConfig = Field(default_factory=CrawlConfig)
    fuzzing: FuzzingConfig = Field(default_factory=FuzzingConfig)
    replay: ReplayConfig = Field(default_factory=ReplayConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)

    def sorted_roles_desc(self) -> List[RoleConfig]:
        """Roles sorted from highest privilege (e.g. admin) to lowest (e.g. unauth)."""
        return sorted(self.roles, key=lambda r: r.privilege_level, reverse=True)


def load_config(path: Union[str, Path]) -> AppConfig:
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return AppConfig.model_validate(raw)


def load_config_from_yaml_str(content: str) -> AppConfig:
    raw = yaml.safe_load(content) or {}
    return AppConfig.model_validate(raw)
