import asyncio
import shlex
import ssl
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from .config import AppConfig, RoleConfig
from .normalizer import compute_body_hash, format_readable_body, summarize_json_structure

DEFAULT_SESSION_KILLER_PATHS = (
    "logout",
    "signout",
    "logoff",
    "log-out",
    "sign-out",
    "kill-session",
    "revoke-session",
)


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
    """
    Manages per-role httpx.AsyncClient instances with:
    - Immutable raw Cookie header pinning (prevents Set-Cookie from corrupting role sessions!)
    - Central logout/session-killer path protection across crawl, fuzz, and replay
    - TLS CA / mTLS client certificates, Scope Guard, Rate Limiter, and full per-role request recording
    """

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.allowed_hosts = set(config.target.resolved_allowed_hosts())
        self.blocked_keywords = tuple(
            sorted(set(DEFAULT_SESSION_KILLER_PATHS) | {k.lower() for k in config.replay.blocked_path_keywords if k})
        )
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

    def is_blocked_path(self, url: str) -> bool:
        path = (urlparse(url).path or "").lower()
        return any(kw in path for kw in self.blocked_keywords)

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

    def _build_outbound_headers(
        self, role: RoleConfig, content_type: Optional[str] = None
    ) -> Dict[str, str]:
        """Build exact immutable request headers for a role (raw Cookie pinned verbatim)."""
        headers: Dict[str, str] = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            # Prefer JSON/plain responses (like browser fetch/axios) so gateways return JSON errors/data
            # instead of 50KB Webpack HTML fallback pages!
            "Accept": "application/json, text/plain, */*",
        }
        has_cookie_hdr = False
        for k, v in role.headers.items():
            clean_k = "".join(ch for ch in str(k).strip() if 32 < ord(ch) < 127)
            clean_v = "".join(ch for ch in str(v).replace("\u00a0", " ").strip() if ord(ch) >= 32 and ord(ch) != 127)
            clean_v = clean_v.encode("latin-1", errors="ignore").decode("latin-1").strip()
            if not clean_k:
                continue
            if clean_k.lower() == "cookie":
                has_cookie_hdr = True
            headers[clean_k] = clean_v

        raw_cookie = role.raw_cookie_header()
        if raw_cookie and not has_cookie_hdr:
            headers["Cookie"] = raw_cookie

        if content_type and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = content_type
        return headers

    def get_client(self, role_name: str) -> httpx.AsyncClient:
        if role_name not in self._clients:
            role = self._roles_by_name[role_name]
            verify = self._build_ssl_verify()
            cert = self._build_client_cert(role)
            # IMPORTANT: Do NOT pass cookies= to AsyncClient!
            # Passing cookies into httpx's mutable jar lets Set-Cookie responses overwrite/clear
            # the user's configured session mid-scan. We send the exact pinned Cookie header per request instead.
            self._clients[role_name] = httpx.AsyncClient(
                verify=verify,
                cert=cert,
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
        raw_cookie = role.raw_cookie_header()
        if raw_cookie and not any(k.lower() == "cookie" for k in role.headers):
            parts.extend(["-H", f"Cookie: {raw_cookie}"])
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
        outbound_headers = self._build_outbound_headers(role, content_type=content_type)
        base_req_meta = {
            "request_method": method.upper(),
            "request_url": url,
            "request_headers": outbound_headers,
            "request_body": body[:4000] if body else None,
        }

        if not self.is_in_scope(url):
            return {
                **base_req_meta,
                "role_name": role_name,
                "privilege_level": role.privilege_level,
                "status_code": None,
                "error": f"Blocked by Scope Guard: {url}",
                "curl_command": self.build_curl(method, url, role_name, body=body, content_type=content_type),
            }

        if self.is_blocked_path(url):
            return {
                **base_req_meta,
                "role_name": role_name,
                "privilege_level": role.privilege_level,
                "status_code": None,
                "error": f"Blocked session-sensitive path: {url}",
                "curl_command": self.build_curl(method, url, role_name, body=body, content_type=content_type),
            }

        async with self.semaphore:
            await self.rate_limiter.acquire()
            client = self.get_client(role_name)
            t0 = time.monotonic()
            try:
                # Ensure httpx cookie jar stays empty so Set-Cookie never mutates role sessions
                client.cookies.clear()
                req_kwargs: Dict[str, Any] = {"headers": outbound_headers}
                if body is not None:
                    req_kwargs["content"] = body.encode("utf-8")
                resp = await client.request(method.upper(), url, **req_kwargs)
                client.cookies.clear()

                elapsed_ms = int((time.monotonic() - t0) * 1000)
                raw_bytes = resp.content or b""
                resp_ct = resp.headers.get("content-type", "")
                text = ""
                if raw_bytes:
                    try:
                        text = resp.text
                    except Exception:
                        text = raw_bytes.decode("utf-8", errors="replace")

                json_summary = None
                if "json" in resp_ct.lower() or text.lstrip().startswith(("{", "[")):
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

                readable_preview, structural_hash = format_readable_body(
                    raw_bytes, text, resp_ct, max_preview_chars=max_preview_chars
                )

                return {
                    **base_req_meta,
                    "role_name": role_name,
                    "privilege_level": role.privilege_level,
                    "status_code": resp.status_code,
                    "content_type": resp_ct,
                    "body_size": len(raw_bytes),
                    "body_hash": structural_hash,
                    "body_preview": readable_preview,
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
                    **base_req_meta,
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
