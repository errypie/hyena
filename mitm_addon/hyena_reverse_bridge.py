"""
mitmproxy Reverse-Proxy Addon for Hyena (based on corporate localhost rewrite workflow).

Позволяет работать через браузер БЕЗ настройки системного/браузерного прокси и БЕЗ установки
CA-сертификата mitmproxy в браузер:
  - mitmdump слушает локальные HTTP-порты в режиме reverse proxy (например, 8081 -> admin, 8082 -> user, 8083 -> user_b)
  - переписывает ссылки/редиректы/куки/Origin/Referer между https://target.com и http://localhost:<port>
  - в фоновом потоке отправляет реальные восстановленные запросы (https://target.com/...) и сессионные куки в Hyena!

Пример запуска для 3 ролей сразу (в одном процессе mitmdump!):
  HYENA_HOSTS="staging.company.local:8081" \\
  HYENA_ROLE_PORTS="8081:admin,8082:user,8083:user_b" \\
  mitmdump \\
    --mode reverse:https://staging.company.local@8081 \\
    --mode reverse:https://staging.company.local@8082 \\
    --mode reverse:https://staging.company.local@8083 \\
    --ssl-insecure \\
    -s mitm_addon/hyena_reverse_bridge.py

После запуска просто откройте в обычном браузере:
  - http://localhost:8081 — войдите и покликайте под Админом
  - http://localhost:8082 — (в инкогнито/другом профиле) под Пользователем А
  - http://localhost:8083 — под Пользователем Б (для горизонтального IDOR)
Все запросы и куки автоматически появятся в Hyena -> вкладка «Сбор трафика»!
"""
import json
import os
import queue
import re
import threading
import urllib.request
from typing import Dict, List, Tuple

from mitmproxy import http

# 1. Настройка хостов (можно задать через env HYENA_HOSTS="target.com:8081,sso.target.com:8084" или прямо здесь)
DEFAULT_HOSTS: Dict[str, int] = {
    "target.com": 8081,
    "www.target.com": 8081,
    # "sso.target.com": 8084,
}

HYENA_COLLECTOR_URL = os.environ.get("HYENA_URL", "http://127.0.0.1:8000").rstrip("/") + "/api/collector/ingest"
DEFAULT_ROLE = os.environ.get("HYENA_ROLE", "admin")

STATIC_SKIP_EXT = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".mp3", ".wasm",
)


def _load_hosts() -> Dict[str, int]:
    raw = os.environ.get("HYENA_HOSTS", "").strip()
    if not raw:
        return dict(DEFAULT_HOSTS)
    out: Dict[str, int] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if ":" in pair:
            h, p = pair.rsplit(":", 1)
            if h.strip() and p.strip().isdigit():
                out[h.strip()] = int(p.strip())
    return out or dict(DEFAULT_HOSTS)


def _load_role_ports() -> Dict[int, str]:
    raw = os.environ.get("HYENA_ROLE_PORTS", "8081:admin,8082:user,8083:user_b").strip()
    out: Dict[int, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if ":" in pair:
            p, r = pair.split(":", 1)
            if p.strip().isdigit() and r.strip():
                out[int(p.strip())] = r.strip()
    return out


HOSTS = _load_hosts()
ROLE_PORTS = _load_role_ports()


def _client_local_port(flow: http.HTTPFlow) -> int:
    try:
        sockname = flow.client_conn.sockname
        if sockname and len(sockname) >= 2:
            return int(sockname[1])
    except Exception:
        pass
    # Fallback: check Host header port
    host_hdr = flow.request.headers.get("host", "")
    if ":" in host_hdr:
        maybe_port = host_hdr.rsplit(":", 1)[1]
        if maybe_port.isdigit():
            return int(maybe_port)
    return next(iter(HOSTS.values()), 8081)


def to_local(text: str, active_port: int) -> str:
    """Переписывает https://target.com -> http://localhost:<active_port> для ответа в браузер."""
    primary_host = next(iter(HOSTS.keys()), None)
    for host, configured_port in HOSTS.items():
        # Для основного хоста сохраняем тот порт роли (8081/8082/8083), на который пришёл браузер!
        port = active_port if (host == primary_host or configured_port in ROLE_PORTS) else configured_port
        local = f"http://localhost:{port}"
        text = re.sub(rf"https?://{re.escape(host)}(:\d+)?", local, text)
        text = text.replace(f"//{host}", f"//localhost:{port}")
    return text


def to_upstream(text: str, upstream_host: str) -> str:
    """Восстанавливает http://localhost:<port> -> https://<upstream_host> для сервера и для Hyena."""
    all_ports = set(HOSTS.values()) | set(ROLE_PORTS.keys())
    for port in all_ports:
        text = text.replace(f"http://localhost:{port}", f"https://{upstream_host}")
        text = text.replace(f"http://127.0.0.1:{port}", f"https://{upstream_host}")
        text = text.replace(f"//localhost:{port}", f"//{upstream_host}")
    for host, port in HOSTS.items():
        text = text.replace(f"http://localhost:{port}", f"https://{host}")
    return text


# ---------------- Фоновая очередь отправки в Hyena (не тормозит браузер!) ----------------

_send_queue: "queue.Queue[dict]" = queue.Queue(maxsize=4000)


def _sender_worker() -> None:
    while True:
        batch: List[dict] = [item := _send_queue.get()]
        while len(batch) < 25:
            try:
                batch.append(_send_queue.get_nowait())
            except queue.Empty:
                break
        payload = json.dumps({"events": batch}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            HYENA_COLLECTOR_URL,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0):
                pass
        except Exception:
            # Если Hyena временно не запущена — тихо пропускаем, не ломая работу браузера
            pass


threading.Thread(target=_sender_worker, daemon=True).start()


# ---------------- Хуки mitmproxy ----------------

def request(flow: http.HTTPFlow) -> None:
    upstream_host = flow.request.pretty_host
    for h in ("origin", "referer"):
        v = flow.request.headers.get(h)
        if v:
            flow.request.headers[h] = to_upstream(v, upstream_host)

    # Восстанавливаем localhost -> upstream и внутри JSON/текстовых тел запросов (POST/PUT)
    ct = flow.request.headers.get("content-type", "").lower()
    if flow.request.raw_content and len(flow.request.raw_content) < 1_000_000:
        if any(t in ct for t in ("json", "text", "xml", "urlencoded")):
            try:
                txt = flow.request.get_text(strict=False)
                if txt and ("localhost:" in txt or "127.0.0.1:" in txt):
                    flow.request.text = to_upstream(txt, upstream_host)
            except Exception:
                pass


def response(flow: http.HTTPFlow) -> None:
    r = flow.response
    if r is None:
        return

    local_port = _client_local_port(flow)
    upstream_host = flow.request.pretty_host
    role_name = ROLE_PORTS.get(local_port, DEFAULT_ROLE)

    # 1. Снимаем копию реального запроса/ответа ДО переписывания ответа в localhost — и кладём в очередь Hyena
    path_only = flow.request.path.split("?", 1)[0].lower()
    if not any(path_only.endswith(ext) for ext in STATIC_SKIP_EXT):
        try:
            upstream_url = f"{flow.request.scheme}://{upstream_host}"
            if (flow.request.scheme == "https" and flow.request.port != 443) or (
                flow.request.scheme == "http" and flow.request.port != 80
            ):
                upstream_url += f":{flow.request.port}"
            upstream_url += flow.request.path

            req_headers = {k: v for k, v in flow.request.headers.items()}
            req_body = None
            if flow.request.raw_content and len(flow.request.raw_content) < 64_000:
                req_body = flow.request.get_text(strict=False)

            resp_ct = r.headers.get("content-type", "")
            resp_preview = ""
            if r.raw_content and len(r.raw_content) < 250_000:
                if any(t in resp_ct.lower() for t in ("json", "text", "html", "xml", "javascript")):
                    resp_preview = (r.get_text(strict=False) or "")[:12_000]

            event = {
                "role": role_name,
                "local_port": local_port,
                "method": flow.request.method.upper(),
                "url": upstream_url,
                "request_headers": req_headers,
                "request_body": req_body,
                "request_content_type": flow.request.headers.get("content-type"),
                "status_code": r.status_code,
                "response_content_type": resp_ct,
                "response_preview": resp_preview,
            }
            try:
                _send_queue.put_nowait(event)
            except queue.Full:
                pass
        except Exception:
            pass

    # 2. Переписываем ответ под http://localhost:<local_port> для работы браузера без прокси и SSL CA
    loc = r.headers.get("location")
    if loc:
        r.headers["location"] = to_local(loc, local_port)

    cookies = r.headers.get_all("set-cookie")
    if cookies:
        cleaned_cookies = []
        for c in cookies:
            # Убираем Domain=..., Secure и SameSite=None, чтобы куки гарантированно ставились на http://localhost
            c = re.sub(r";\s*domain=[^;]*", "", c, flags=re.I)
            c = re.sub(r";\s*secure\b", "", c, flags=re.I)
            c = re.sub(r";\s*samesite=none\b", "; SameSite=Lax", c, flags=re.I)
            cleaned_cookies.append(c)
        r.headers.set_all("set-cookie", cleaned_cookies)

    for h in (
        "content-security-policy",
        "content-security-policy-report-only",
        "strict-transport-security",
        "x-frame-options",
    ):
        r.headers.pop(h, None)

    ct = r.headers.get("content-type", "").lower()
    if r.raw_content and len(r.raw_content) < 10_000_000:
        if any(t in ct for t in ("html", "javascript", "json", "css")):
            try:
                r.text = to_local(r.text, local_port)
            except Exception:
                pass
