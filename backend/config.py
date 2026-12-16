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
    # Опционально: путь к локальному .har файлу из Chrome DevTools для этой роли
    har_path: Optional[str] = None
    # Автоматически подтянуть Cookie/Authorization из har_path, если cookies/headers пустые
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


class CrawlConfig(BaseModel):
    enabled: bool = True
    max_pages_per_role: int = 80
    max_depth: int = 4
    parse_js_bundles: bool = True
    # Рекурсивно находить и парсить Webpack/Vite lazy-чанки (.js)
    parse_js_chunks: bool = True
    max_js_files: int = 60
    discover_openapi: bool = True
    # Node.js Playwright SPA-краулер (кликает меню/вкладки и перехватывает XHR/Fetch + JS-чанки)
    use_playwright_spa: bool = False
    playwright_max_pages: int = 30
    playwright_click_navigation: bool = True
    playwright_max_clicks_per_page: int = 18
    # Путь к системному Chrome/Edge/Yandex (если пусто — автопоиск системного браузера без скачивания Chromium!)
    browser_executable_path: Optional[str] = None


class FuzzingConfig(BaseModel):
    enabled: bool = True
    use_llm_wordlist: bool = True
    llm_wordlist_size: int = 100
    custom_wordlist_path: Optional[str] = None
    # Рекурсивный дофаззинг: найденные в 1-м раунде префиксы фаззятся на 2-м уровне
    recursive_depth: int = 2
    # Если установлен бинарник ffuf в PATH, использовать его для ускорения больших словарей
    use_ffuf_if_available: bool = True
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
    base_url: str = "http://127.0.0.1:8765/proxy/v1"
    api_key: str = "local"
    fast_model: str = "auto"
    reasoning_model: str = "auto"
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
