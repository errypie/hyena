"""Built-in reverse proxy for Hyena.

The selected upstream origin is fixed for the lifetime of the listeners.
A response must never redirect another role or send a session to a new host.
"""
import asyncio
import re
import ssl
from collections import deque
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import urlparse

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.routing import Route

from .collector import LiveTrafficCollector
from .proxy_redirects import (
    BlockedRedirect, direct_sign_in_home, http_origin, local_location, local_refresh, meta_refreshes,
)
from .redirect_notice import www_notice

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


REDIRECT_STATUSES = {301, 302, 303, 307, 308}
BLOCK_REASONS = {
    "host": "Сайт отправил браузер на другой хост.",
    "port": "Сайт указал другой порт.",
    "scheme": "Сайт изменил протокол HTTP/HTTPS.",
    "invalid": "Адрес перехода некорректен или неоднозначен.",
}


class BuiltinReverseProxyManager:
    """Manages per-role local HTTP reverse-proxy listeners feeding LiveTrafficCollector."""

    def __init__(self, collector: LiveTrafficCollector) -> None:
        self.collector = collector
        self.running: bool = False
        self.target_origin: str = ""
        self.target_host: str = ""
        self.target_scheme: str = "https"
        self.recent_redirects: Deque[Dict[str, Any]] = deque(maxlen=8)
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
            "recent_redirects": list(self.recent_redirects),
            "role_ports": dict(self.role_ports),
            "links": links,
        }

    def _proxy_origin_for(self, request: Request, local_port: int) -> str:
        host_hdr = request.headers.get("host", "").lower()
        if host_hdr in (f"localhost:{local_port}", f"127.0.0.1:{local_port}"):
            return f"http://{host_hdr}"
        return f"http://localhost:{local_port}"

    def _to_local(self, text: str, local: str) -> str:
        if not self.target_host:
            return text
        text = re.sub(rf"https?://{re.escape(self.target_host)}(:\d+)?", local, text, flags=re.I)
        text = text.replace(f"//{self.target_host}", local.removeprefix("http:"))
        return text

    def _to_upstream(self, text: str) -> str:
        if not self.target_origin:
            return text
        for port in self.role_ports.values():
            text = text.replace(f"http://localhost:{port}", self.target_origin)
            text = text.replace(f"http://127.0.0.1:{port}", self.target_origin)
            text = text.replace(f"//localhost:{port}", f"//{self.target_host}")
        return text

    def _note_navigation(self, role: str, status: int, source: str, reason: str = "") -> None:
        # Never retain paths, query strings, fragments or raw header values in status.
        self.recent_redirects.append({
            "role": role, "status_code": status, "source": source, "blocked_reason": reason,
        })

    def _build_role_app(self, role_name: str, local_port: int) -> Starlette:
        async def proxy_handler(request: Request) -> Response:
            if not self._client:
                return PlainTextResponse("Reverse proxy shutting down", status_code=503)

            proxy_origin = self._proxy_origin_for(request, local_port)
            path = request.url.path or "/"
            query = request.url.query
            if path.startswith("/__hyena_ext/"):
                return PlainTextResponse(
                    "Hyena не отправляет запросы за пределы выбранного стенда.",
                    status_code=403, headers={"Cache-Control": "no-store"},
                )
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

            # Keep sign-in redirects out of the collector and start a fresh
            # browser navigation to the site, without the upstream response.
            code = upstream_resp.status_code
            locations = upstream_resp.headers.get_list("location")
            if (
                code in REDIRECT_STATUSES and len(locations) == 1
                and "refresh" not in upstream_resp.headers
                and request.method == "GET"
                and request.headers.get("sec-fetch-dest") == "document"
                and request.headers.get("sec-fetch-mode", "navigate") == "navigate"
            ):
                home = direct_sign_in_home(self.target_origin, locations[0])
                if home:
                    self._note_navigation(role_name, code, "direct_login")
                    return Response(status_code=303, headers={
                        "Location": home,
                        "Referrer-Policy": "no-referrer",
                        "Cache-Control": "no-store",
                    })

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

            # Only browser redirects can change navigation. For example, a 201
            # Location describes a resource and must not change the proxy target.
            overrides = {}
            source = ""
            try:
                if code in REDIRECT_STATUSES and "location" in upstream_resp.headers:
                    source = "Location"
                    if len(locations) != 1:
                        raise BlockedRedirect("invalid")
                    overrides["location"] = local_location(locations[0], self.target_origin, proxy_origin)
                if "refresh" in upstream_resp.headers:
                    source = "Refresh"
                    refreshes = upstream_resp.headers.get_list("refresh")
                    if len(refreshes) != 1:
                        raise BlockedRedirect("invalid")
                    overrides["refresh"] = local_refresh(refreshes[0], self.target_origin, proxy_origin)
                if "html" in resp_ct.lower() and "location" not in overrides:
                    for directive in meta_refreshes(resp_text_original):
                        source = "meta refresh"
                        local_refresh(directive, self.target_origin, proxy_origin)
            except BlockedRedirect as exc:
                reason = BLOCK_REASONS[str(exc)]
                # Only a top-level page can offer a manual choice. Never turn
                # an API response or a form submission into a clickable link.
                dest = request.headers.get("sec-fetch-dest")
                document = dest == "document" or (dest is None and "text/html" in request.headers.get("accept", ""))
                if str(exc) == "host" and source == "Location" and request.method == "GET" and document:
                    notice = www_notice(self.target_origin, locations[0], code)
                    if notice is not None:
                        self._note_navigation(role_name, code, source, "Изменился префикс www. Переход остановлен.")
                        return notice
                self._note_navigation(role_name, code, source, reason)
                return PlainTextResponse(
                    f"Hyena остановила переход (HTTP {code}, {source}). {reason} "
                    "Проверьте основной адрес стенда. Прокси не меняет его автоматически.",
                    status_code=502, headers={"Cache-Control": "no-store"},
                )
            if source:
                self._note_navigation(role_name, code, source)
            elif request.headers.get("sec-fetch-dest") == "document":
                self._note_navigation(role_name, code, "document")

            # 2) Rewrite response body & headers for localhost browser session
            out_body = raw_resp_bytes
            if resp_text_original and any(t in resp_ct.lower() for t in ("html", "javascript", "json", "css")):
                rewritten = self._to_local(resp_text_original, proxy_origin)
                out_body = rewritten.encode("utf-8")

            resp_headers: List[tuple] = []
            for k, v in upstream_resp.headers.multi_items():
                klow = k.lower()
                if klow in HOP_BY_HOP_HEADERS or klow in STRIP_RESPONSE_HEADERS:
                    continue
                if klow in overrides:
                    resp_headers.append((k, overrides[klow]))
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
            http_origin(target_url.strip())
            self.recent_redirects.clear()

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
