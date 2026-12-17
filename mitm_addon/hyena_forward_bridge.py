"""
Forward-MITM аддон-мост для mitmweb -> Hyena LiveTrafficCollector.

Загружается через `mitmweb -s mitm_addon/hyena_forward_bridge.py`.
Переменные окружения:
  - HYENA_URL           — адрес Hyena API (по умолчанию http://127.0.0.1:8000)
  - HYENA_ROLE          — имя текущей роли в коллекторе (по умолчанию admin)
  - HYENA_FORWARD_HOSTS — список целевых хостов через запятую (пусто = переливать все хосты)
"""
import json
import os
import queue
import threading
import urllib.request
from typing import Any, Dict, List, Optional, Set

STATIC_SKIP_EXT = (
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".bmp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".map",
    ".mp4",
    ".mp3",
    ".wasm",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
)

REQ_TEXT_TYPES = ("json", "text", "xml", "urlencoded")
RESP_TEXT_TYPES = ("json", "text", "html", "xml", "javascript")

MAX_REQ_BODY_BYTES = 64_000
MAX_RESP_BODY_BYTES = 250_000
MAX_RESP_PREVIEW_CHARS = 12_000
QUEUE_MAXSIZE = 4000
BATCH_MAX_ITEMS = 25
POST_TIMEOUT_SECONDS = 3.0


def parse_forward_hosts(raw: str) -> Set[str]:
    out: Set[str] = set()
    for part in (raw or "").split(","):
        host = part.strip().lower()
        if host:
            out.add(host)
    return out


HYENA_BASE_URL = os.environ.get("HYENA_URL", "http://127.0.0.1:8000").strip().rstrip("/") or "http://127.0.0.1:8000"
HYENA_INGEST_URL = f"{HYENA_BASE_URL}/api/collector/ingest"
HYENA_ROLE = os.environ.get("HYENA_ROLE", "admin").strip() or "admin"
FORWARD_HOSTS: Set[str] = parse_forward_hosts(os.environ.get("HYENA_FORWARD_HOSTS", ""))

_send_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=QUEUE_MAXSIZE)
# Обходим любые системные HTTP_PROXY при локальной доставке на 127.0.0.1
_direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _decode_content(message: Any, raw: bytes) -> str:
    getter = getattr(message, "get_text", None)
    if callable(getter):
        try:
            text = getter(strict=False)
            if text is not None:
                return str(text)
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace")


def _extract_url(req: Any) -> str:
    pretty_url = getattr(req, "pretty_url", None)
    if isinstance(pretty_url, str) and pretty_url:
        return pretty_url
    scheme = str(getattr(req, "scheme", "https") or "https")
    host = str(getattr(req, "pretty_host", "") or getattr(req, "host", ""))
    port = getattr(req, "port", None)
    default_port = 443 if scheme == "https" else 80
    port_suffix = f":{port}" if port and int(port) != default_port else ""
    path = str(getattr(req, "path", "/") or "/")
    return f"{scheme}://{host}{port_suffix}{path}"


def build_event(
    flow: Any,
    *,
    role: Optional[str] = None,
    allowed_hosts: Optional[Set[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Преобразует завершённый flow mitmproxy в событие коллектора Hyena (либо None, если отфильтровано)."""
    if flow is None:
        return None
    req = getattr(flow, "request", None)
    resp = getattr(flow, "response", None)
    if req is None or resp is None:
        return None

    pretty_host = str(getattr(req, "pretty_host", "") or "").strip().lower()
    if not pretty_host:
        return None

    hosts_filter = FORWARD_HOSTS if allowed_hosts is None else allowed_hosts
    if hosts_filter and pretty_host not in hosts_filter:
        return None

    raw_path = str(getattr(req, "path", "") or "")
    path_no_query = raw_path.split("?", 1)[0].split("#", 1)[0].lower()
    if any(path_no_query.endswith(ext) for ext in STATIC_SKIP_EXT):
        return None

    req_headers_obj = getattr(req, "headers", None)
    req_headers: Dict[str, str] = {}
    if req_headers_obj is not None:
        for k, v in req_headers_obj.items():
            req_headers[str(k)] = str(v)

    req_ct_raw = req_headers_obj.get("content-type") if req_headers_obj is not None else None
    req_ct: Optional[str] = str(req_ct_raw) if req_ct_raw is not None else None

    req_body: Optional[str] = None
    raw_req: Optional[bytes] = getattr(req, "raw_content", None)
    if raw_req and len(raw_req) < MAX_REQ_BODY_BYTES and req_ct:
        ct_low = req_ct.lower()
        if any(token in ct_low for token in REQ_TEXT_TYPES):
            req_body = _decode_content(req, raw_req)

    resp_headers_obj = getattr(resp, "headers", None)
    resp_ct_raw = resp_headers_obj.get("content-type", "") if resp_headers_obj is not None else ""
    resp_ct = str(resp_ct_raw or "")

    resp_preview = ""
    raw_resp: Optional[bytes] = getattr(resp, "raw_content", None)
    if raw_resp and len(raw_resp) < MAX_RESP_BODY_BYTES and resp_ct:
        resp_ct_low = resp_ct.lower()
        if any(token in resp_ct_low for token in RESP_TEXT_TYPES):
            resp_preview = _decode_content(resp, raw_resp)[:MAX_RESP_PREVIEW_CHARS]

    effective_role = (role if role is not None else HYENA_ROLE).strip() or "admin"
    return {
        "role": effective_role,
        "method": str(getattr(req, "method", "GET") or "GET").upper(),
        "url": _extract_url(req),
        "request_headers": req_headers,
        "request_body": req_body,
        "request_content_type": req_ct,
        "status_code": int(getattr(resp, "status_code", 0) or 0),
        "response_content_type": resp_ct,
        "response_preview": resp_preview,
    }


def send_batch(batch: List[Dict[str, Any]], ingest_url: str = HYENA_INGEST_URL, role: str = HYENA_ROLE) -> None:
    if not batch:
        return
    payload = json.dumps({"events": batch, "role": role}, ensure_ascii=False).encode("utf-8")
    request_obj = urllib.request.Request(
        ingest_url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with _direct_opener.open(request_obj, timeout=POST_TIMEOUT_SECONDS):
            pass
    except Exception:
        # Ошибки отправки молча игнорируются, чтобы браузер работал даже при остановленной Hyena.
        pass


def _sender_worker() -> None:
    while True:
        try:
            first = _send_queue.get()
            batch: List[Dict[str, Any]] = [first]
            while len(batch) < BATCH_MAX_ITEMS:
                try:
                    batch.append(_send_queue.get_nowait())
                except queue.Empty:
                    break
            send_batch(batch)
        except Exception:
            pass


_worker_thread = threading.Thread(target=_sender_worker, name="hyena-forward-bridge", daemon=True)
_worker_thread.start()


def response(flow: Any) -> None:
    """Хук mitmproxy: вызывается на каждый завершённый HTTP-ответ."""
    try:
        event = build_event(flow)
        if event is None:
            return
        try:
            _send_queue.put_nowait(event)
        except queue.Full:
            pass
    except Exception:
        # Аддон никогда не должен ронять mitmweb.
        pass
