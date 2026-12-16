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


class CrawlConfig(BaseModel):
    enabled: bool = True
    max_pages_per_role: int = 50
    max_depth: int = 3
    parse_js_bundles: bool = True
    discover_openapi: bool = True
    use_playwright_spa: bool = False
    playwright_max_pages: int = 20


class FuzzingConfig(BaseModel):
    enabled: bool = True
    use_llm_wordlist: bool = True
    llm_wordlist_size: int = 80
    custom_wordlist_path: Optional[str] = None
    probe_405_methods: bool = True


class ReplayConfig(BaseModel):
    allow_mutating_methods: bool = False
    blocked_path_keywords: List[str] = Field(
        default_factory=lambda: ["logout", "signout", "delete-account", "reset-db"]
    )
    requests_per_second: float = 15.0
    concurrency: int = 8
    timeout_seconds: float = 15.0


class LLMConfig(BaseModel):
    enabled: bool = True
    # По умолчанию — прямой прокси gigacode-serve (https://github.com/errypie/gigacode)
    # Если /proxy/v1 недоступен, Hyena автоматически переключится на /v1 (model="gigacode")
    base_url: str = "http://127.0.0.1:8765/proxy/v1"
    # Любая строка, если gigacode-serve запущен без --token; либо ваш --token
    api_key: str = "local"
    # "auto" — автовыбор из GET /models (Qwen для fast_model, DeepSeek/сильнейшая для reasoning_model)
    fast_model: str = "auto"
    reasoning_model: str = "auto"
    # Фоллбэк на ACP-агента /v1 (model="gigacode"), если /proxy/v1 не включён
    fallback_to_gigacode_v1: bool = True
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
