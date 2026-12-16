"""
Built-in Multi-Role Reverse Proxy for Hyena (pure Python: Starlette/FastAPI + httpx + uvicorn).

Implements the exact corporate localhost-rewrite workflow (`rewrite.txt`) directly inside Hyena
WITHOUT requiring `mitmproxy` installation, browser proxy settings, CA certificates, or Playwright:
  - http://127.0.0.1:8081 -> proxies to https://<target> and records traffic & cookies as `admin`
  - http://127.0.0.1:8082 -> proxies to https://<target> and records traffic & cookies as `user`
  - http://127.0.0.1:8083 -> proxies to https://<target> and records traffic & cookies as `user_b` (IDOR)

Just open http://localhost:8081 in your normal already-running corporate browser!
"""
import asyncio
import re
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from .collector import LiveTrafficCollector

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-encoding",
    "content-length",
    "host",
}

STRIP_RESPONSE_HEADERS = {
    "content-security-policy",
    "content-security-policy-report-only",
    "strict-transport-security",
    "x-frame-options",
}


class BuiltinReverseProxyManager:
    """Manages per-role local HTTP reverse-proxy listeners feeding LiveTrafficCollector."""

    def __init__(self, collector: LiveTrafficCollector) -> None:
        self.collector = collector
        self.running: bool = False
        self.target_origin: str = ""
        self.target_host: str = ""
        self.target_scheme: str = "https"
        self.role_ports: Dict[str, int] = {}
        self._servers: List[uvicorn.Server] = []
        self._tasks: List[asyncio.Task] = []
        self._client: Optional[httpx.AsyncClient] = None
        self._lock = asyncio.Lock()

    def status(self) -> Dict[str, Any]:
        links = {
            role: f"http://localhost:{port}"
            for role, port in self.role_ports.items()
        }
        return {
            "running": self.running,
            "target_origin": self.target_origin,
            "role_ports": dict(self.role_ports),
            "links": links,
        }

    def _to_local(self, text: str, local_port: int) -> str:
        if not self.target_host:
            return text
        local = f"http://localhost:{local_port}"
        text = re.sub(rf"https?://{re.escape(self.target_host)}(:\d+)?", local, text, flags=re.I)
        text = text.replace(f"//{self.target_host}", f"//localhost:{local_port}")
        return text

    def _to_upstream(self, text: str) -> str:
        if not self.target_origin:
            return text
        for port in self.role_ports.values():
            text = text.replace(f"http://localhost:{port}", self.target_origin)
            text = text.replace(f"http://127.0.0.1:{port}", self.target_origin)
            text = text.replace(f"//localhost:{port}", f"//{self.target_host}")
        return text

    def _build_role_app(self, role_name: str, local_port: int) -> Starlette:
        async def proxy_handler(request: Request) -> Response:
            if not self._client:
                return PlainTextResponse("Reverse proxy shutting down", status_code=503)

            path = request.url.path or "/"
            query = request.url.query
            upstream_url = f"{self.target_origin}{path}" + (f"?{query}" if query else "")

            # Build upstream request headers (rewrite Origin/Referer -> upstream, Host -> target)
            out_headers: Dict[str, str] = {}
            for k, v in request.headers.items():
                klow = k.lower()
                if klow in HOP_BY_HOP_HEADERS or klow == "accept-encoding":
                    continue
                if klow in ("origin", "referer"):
                    out_headers[k] = self._to_upstream(v)
                else:
                    out_headers[k] = v
            out_headers["Host"] = self.target_host

            raw_req_body = await request.body()
            req_ct = request.headers.get("content-type", "")
            req_body_text: Optional[str] = None
            if raw_req_body and len(raw_req_body) < 1_000_000:
                if any(t in req_ct.lower() for t in ("json", "text", "xml", "urlencoded")):
                    try:
                        decoded = raw_req_body.decode("utf-8", errors="replace")
                        req_body_text = self._to_upstream(decoded)
                        raw_req_body = req_body_text.encode("utf-8")
                    except Exception:
                        pass

            try:
                upstream_resp = await self._client.request(
                    request.method,
                    upstream_url,
                    headers=out_headers,
                    content=raw_req_body if raw_req_body else None,
                )
            except Exception as exc:
                return PlainTextResponse(f"Hyena Reverse Proxy upstream error: {type(exc).__name__}", status_code=502)

            resp_ct = upstream_resp.headers.get("content-type", "")
            raw_resp_bytes = upstream_resp.content or b""
            resp_text_original = ""
            if raw_resp_bytes and len(raw_resp_bytes) < 5_000_000:
                if any(t in resp_ct.lower() for t in ("html", "javascript", "json", "css", "text", "xml")):
                    try:
                        resp_text_original = upstream_resp.text
                    except Exception:
                        resp_text_original = raw_resp_bytes.decode("utf-8", errors="replace")

            # 1) Feed original upstream URL + request/response into Hyena LiveTrafficCollector!
            self.collector.ingest_events(
                [
                    {
                        "role": role_name,
                        "local_port": local_port,
                        "method": request.method.upper(),
                        "url": upstream_url,
                        "request_headers": out_headers,
                        "request_body": req_body_text[:12000] if req_body_text else None,
                        "request_content_type": req_ct or None,
                        "status_code": upstream_resp.status_code,
                        "response_content_type": resp_ct,
                        "response_preview": resp_text_original[:12000] if resp_text_original else "",
                    }
                ]
            )

            # 2) Rewrite response body & headers for localhost browser session
            out_body = raw_resp_bytes
            if resp_text_original and any(t in resp_ct.lower() for t in ("html", "javascript", "json", "css")):
                rewritten = self._to_local(resp_text_original, local_port)
                out_body = rewritten.encode("utf-8")

            resp_headers: List[tuple] = []
            for k, v in upstream_resp.headers.multi_items():
                klow = k.lower()
                if klow in HOP_BY_HOP_HEADERS or klow in STRIP_RESPONSE_HEADERS:
                    continue
                if klow == "location":
                    resp_headers.append((k, self._to_local(v, local_port)))
                elif klow == "set-cookie":
                    c = re.sub(r";\s*domain=[^;]*", "", v, flags=re.I)
                    c = re.sub(r";\s*secure\b", "", c, flags=re.I)
                    c = re.sub(r";\s*samesite=none\b", "; SameSite=Lax", c, flags=re.I)
                    resp_headers.append((k, c))
                else:
                    resp_headers.append((k, v))

            response = Response(
                content=out_body,
                status_code=upstream_resp.status_code,
            )
            response.raw_headers = [
                (k.encode("latin-1"), v.encode("latin-1", errors="ignore"))
                for k, v in resp_headers
            ]
            return response

        all_methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
        return Starlette(
            routes=[
                Route("/", proxy_handler, methods=all_methods),
                Route("/{path:path}", proxy_handler, methods=all_methods),
            ]
        )

    async def start(
        self,
        target_url: str,
        role_ports: Optional[Dict[str, int]] = None,
        ca_cert_path: Optional[str] = None,
        client_cert_path: Optional[str] = None,
        client_key_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        async with self._lock:
            await self._stop_unlocked()

            parsed = urlparse(target_url.strip())
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError("Invalid target_url")

            self.target_scheme = parsed.scheme
            self.target_host = parsed.netloc
            self.target_origin = f"{parsed.scheme}://{parsed.netloc}"
            self.role_ports = role_ports or {"admin": 8081, "user": 8082, "user_b": 8083}

            verify: Any = False
            if ca_cert_path:
                verify = ssl.create_default_context(cafile=ca_cert_path)
            cert: Any = None
            if client_cert_path and client_key_path:
                cert = (client_cert_path, client_key_path)
            elif client_cert_path:
                cert = client_cert_path

            self._client = httpx.AsyncClient(
                verify=verify,
                cert=cert,
                follow_redirects=False,
                timeout=httpx.Timeout(30.0),
                trust_env=False,
            )

            for role_name, port in self.role_ports.items():
                role_app = self._build_role_app(role_name, int(port))
                uv_cfg = uvicorn.Config(
                    role_app,
                    host="127.0.0.1",
                    port=int(port),
                    log_level="error",
                    access_log=False,
                )
                srv = uvicorn.Server(uv_cfg)
                self._servers.append(srv)
                self._tasks.append(asyncio.create_task(srv.serve()))

            await asyncio.sleep(0.25)
            # Check if any listener failed immediately (e.g. port already in use)
            if any(t.done() and t.exception() is not None for t in self._tasks):
                await self._stop_unlocked()
                raise RuntimeError("Port bind failed")

            self.running = True
            return self.status()

    async def _stop_unlocked(self) -> None:
        for srv in self._servers:
            srv.should_exit = True
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._servers.clear()
        self._tasks.clear()
        if self._client:
            await self._client.aclose()
            self._client = None
        self.running = False

    async def stop(self) -> Dict[str, Any]:
        async with self._lock:
            await self._stop_unlocked()
            return self.status()
