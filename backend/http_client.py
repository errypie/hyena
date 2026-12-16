import asyncio
import shlex
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from .config import AppConfig, RoleConfig
from .normalizer import compute_body_hash, summarize_json_structure


class AsyncRateLimiter:
    """Simple async token-bucket rate limiter to protect staging environments."""

    def __init__(self, rate_per_second: float) -> None:
        self.interval = 1.0 / max(rate_per_second, 0.5)
        self._lock = asyncio.Lock()
        self._next_time = 0.0

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            wait_for = self._next_time - now
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            self._next_time = max(time.monotonic(), self._next_time) + self.interval


class RoleHttpClientPool:
    """Manages per-role httpx.AsyncClient instances with TLS certs, cookies, headers, and Scope Guard."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.allowed_hosts = set(config.target.resolved_allowed_hosts())
        self.rate_limiter = AsyncRateLimiter(config.replay.requests_per_second)
        self.semaphore = asyncio.Semaphore(max(1, config.replay.concurrency))
        self._clients: Dict[str, httpx.AsyncClient] = {}
        self._roles_by_name: Dict[str, RoleConfig] = {r.name: r for r in config.roles}

    def is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = (parsed.hostname or "").lower()
        return host in self.allowed_hosts

    def _build_ssl_verify(self) -> Any:
        tls = self.config.tls
        if not tls.verify_ssl:
            return False
        if tls.ca_cert_path:
            return ssl.create_default_context(cafile=tls.ca_cert_path)
        return True

    def _build_client_cert(self, role: RoleConfig) -> Optional[Any]:
        cert_path = role.client_cert_path or self.config.tls.client_cert_path
        key_path = role.client_key_path or self.config.tls.client_key_path
        if cert_path and key_path:
            return (cert_path, key_path)
        if cert_path:
            return cert_path
        return None

    def get_client(self, role_name: str) -> httpx.AsyncClient:
        if role_name not in self._clients:
            role = self._roles_by_name[role_name]
            headers = {"User-Agent": "RBAC-Atlas/0.1 (Authorized Internal AppSec Audit)"}
            headers.update(role.headers)
            verify = self._build_ssl_verify()
            cert = self._build_client_cert(role)
            self._clients[role_name] = httpx.AsyncClient(
                verify=verify,
                cert=cert,
                cookies=role.normalized_cookies(),
                headers=headers,
                timeout=httpx.Timeout(self.config.replay.timeout_seconds),
                follow_redirects=False,
                http2=False,
            )
        return self._clients[role_name]

    def build_curl(
        self,
        method: str,
        url: str,
        role_name: str,
        *,
        body: Optional[str] = None,
        content_type: Optional[str] = None,
    ) -> str:
        role = self._roles_by_name[role_name]
        parts = ["curl", "-i", "-X", method.upper()]
        if not self.config.tls.verify_ssl:
            parts.append("-k")
        elif self.config.tls.ca_cert_path:
            parts.extend(["--cacert", self.config.tls.ca_cert_path])
        cert_path = role.client_cert_path or self.config.tls.client_cert_path
        key_path = role.client_key_path or self.config.tls.client_key_path
        if cert_path:
            parts.extend(["--cert", cert_path])
        if key_path:
            parts.extend(["--key", key_path])
        for k, v in role.headers.items():
            parts.extend(["-H", f"{k}: {v}"])
        if content_type and not any(k.lower() == "content-type" for k in role.headers):
            parts.extend(["-H", f"Content-Type: {content_type}"])
        cookies = role.normalized_cookies()
        if cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
            parts.extend(["-H", f"Cookie: {cookie_str}"])
        if body:
            parts.extend(["--data-raw", body[:2000]])
        parts.append(url)
        return " ".join(shlex.quote(p) for p in parts)

    async def request(
        self,
        role_name: str,
        method: str,
        url: str,
        *,
        body: Optional[str] = None,
        content_type: Optional[str] = None,
        max_preview_chars: int = 4000,
    ) -> Dict[str, Any]:
        role = self._roles_by_name[role_name]
        if not self.is_in_scope(url):
            return {
                "role_name": role_name,
                "privilege_level": role.privilege_level,
                "status_code": None,
                "error": f"Blocked by Scope Guard: {url}",
                "curl_command": self.build_curl(method, url, role_name, body=body, content_type=content_type),
            }

        async with self.semaphore:
            await self.rate_limiter.acquire()
            client = self.get_client(role_name)
            t0 = time.monotonic()
            try:
                req_kwargs: Dict[str, Any] = {}
                if body is not None:
                    req_kwargs["content"] = body.encode("utf-8")
                    if content_type:
                        req_kwargs["headers"] = {"Content-Type": content_type}
                resp = await client.request(method.upper(), url, **req_kwargs)
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                raw_bytes = resp.content or b""
                content_type = resp.headers.get("content-type", "")
                text = ""
                if raw_bytes:
                    try:
                        text = resp.text
                    except Exception:
                        text = raw_bytes.decode("utf-8", errors="replace")

                json_summary = None
                if "json" in content_type.lower() or text.lstrip().startswith(("{", "[")):
                    json_summary = summarize_json_structure(text)

                interesting_headers = {
                    k.lower(): v
                    for k, v in resp.headers.items()
                    if k.lower()
                    in (
                        "content-type",
                        "location",
                        "www-authenticate",
                        "x-powered-by",
                        "server",
                        "cache-control",
                        "allow",
                        "access-control-allow-origin",
                    )
                }

                return {
                    "role_name": role_name,
                    "privilege_level": role.privilege_level,
                    "status_code": resp.status_code,
                    "content_type": content_type,
                    "body_size": len(raw_bytes),
                    "body_hash": compute_body_hash(raw_bytes),
                    "body_preview": text[:max_preview_chars],
                    "full_text": text,
                    "json_schema_summary": json_summary,
                    "redirect_location": resp.headers.get("location"),
                    "headers": interesting_headers,
                    "elapsed_ms": elapsed_ms,
                    "error": None,
                    "curl_command": self.build_curl(method, url, role_name, body=body, content_type=content_type),
                }
            except Exception as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                return {
                    "role_name": role_name,
                    "privilege_level": role.privilege_level,
                    "status_code": None,
                    "content_type": None,
                    "body_size": 0,
                    "body_hash": None,
                    "body_preview": "",
                    "full_text": "",
                    "json_schema_summary": None,
                    "redirect_location": None,
                    "headers": {},
                    "elapsed_ms": elapsed_ms,
                    "error": f"{type(exc).__name__}: {exc}",
                    "curl_command": self.build_curl(method, url, role_name, body=body, content_type=content_type),
                }

    async def close(self) -> None:
        for client in self._clients.values():
            await client.aclose()
        self._clients.clear()
