import asyncio
import json
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .normalizer import (
    concretize_template_path,
    extract_routes_from_js,
    infer_path_tags,
    is_js_file,
    is_static_asset,
    normalize_path,
)
from .report_privacy import mask_cookie_header, report_url

AUTH_HEADER_NAMES = {
    "authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-requested-with",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class LiveTrafficCollector:
    """
    Thread-safe in-memory buffer for live HTTP traffic arriving from:
      1. `mitm_addon/hyena_reverse_bridge.py` (reverse-proxy localhost ports per role)
      2. `crawler-node/record_session.mjs` (interactive visible SberBrowser recording)

    Keeps raw cookies/tokens strictly in memory (never written raw to disk or returned unmasked in status),
    and preserves per-role concrete URLs & JSON samples for Horizontal IDOR (User A <-> User B) testing.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.total_events: int = 0
            self.host_counts: Dict[str, int] = {}
            self.origin_by_host: Dict[str, str] = {}
            # role -> {"cookie_header": str, "headers": Dict[str, str], "events_count": int, "last_seen": str}
            self.roles_auth: Dict[str, Dict[str, Any]] = {}
            # (method, norm_path) -> endpoint dict with role_samples: {role: {"url": str, "body": str, "resp_preview": str}}
            self.endpoints: Dict[Tuple[str, str], Dict[str, Any]] = {}
            self.js_hints: Set[str] = set()
            self.updated_at: Optional[str] = None

    def ingest_events(
        self,
        events: List[Dict[str, Any]],
        *,
        explicit_role: Optional[str] = None,
        explicit_cookie: Optional[str] = None,
        explicit_headers: Optional[Dict[str, str]] = None,
    ) -> int:
        accepted = 0
        now = _utc_now()
        with self._lock:
            if explicit_role and (explicit_cookie or explicit_headers):
                r_entry = self.roles_auth.setdefault(
                    explicit_role,
                    {"cookie_header": "", "headers": {}, "events_count": 0, "last_seen": now},
                )
                if explicit_cookie:
                    r_entry["cookie_header"] = explicit_cookie.strip()
                if explicit_headers:
                    for hk, hv in explicit_headers.items():
                        if hv:
                            r_entry["headers"][str(hk)] = str(hv)
                r_entry["last_seen"] = now

            for ev in events:
                url = str(ev.get("url") or "").strip()
                method = str(ev.get("method") or "GET").upper()
                role = str(explicit_role or ev.get("role") or "admin").strip()
                parsed = urlparse(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    continue

                host = parsed.hostname.lower()
                origin = f"{parsed.scheme}://{parsed.netloc}"
                self.host_counts[host] = self.host_counts.get(host, 0) + 1
                self.origin_by_host[host] = origin

                r_entry = self.roles_auth.setdefault(
                    role,
                    {"cookie_header": "", "headers": {}, "events_count": 0, "last_seen": now},
                )
                r_entry["events_count"] += 1
                r_entry["last_seen"] = now

                req_headers = ev.get("request_headers") or {}
                if isinstance(req_headers, dict):
                    for hk, hv in req_headers.items():
                        if not hv:
                            continue
                        hlow = str(hk).lower().strip()
                        if hlow == "cookie":
                            r_entry["cookie_header"] = str(hv).strip()
                        elif hlow in AUTH_HEADER_NAMES:
                            r_entry["headers"][str(hk)] = str(hv).strip()

                # Mine routes from passing JS bundles
                if is_js_file(parsed.path):
                    js_body = str(ev.get("response_preview") or "")
                    if js_body:
                        for rpath in extract_routes_from_js(js_body):
                            self.js_hints.add(rpath)
                            probe_path = concretize_template_path(rpath)
                            norm_js = normalize_path(probe_path)
                            js_key = ("GET", norm_js)
                            if js_key not in self.endpoints:
                                self.endpoints[js_key] = {
                                    "method": "GET",
                                    "normalized_path": norm_js,
                                    "sample_url": f"{origin}/{probe_path.lstrip('/')}",
                                    "sample_body": None,
                                    "sample_content_type": None,
                                    "discovery_source": "mitm-js",
                                    "discovered_by_roles": {role},
                                    "tags": set(infer_path_tags(norm_js) + ["mitm", "js-extracted"]),
                                    "role_samples": {},
                                }
                    continue

                if is_static_asset(parsed.path):
                    continue

                norm = normalize_path(url)
                key = (method, norm)
                req_body = ev.get("request_body")
                req_ct = ev.get("request_content_type")
                resp_preview = str(ev.get("response_preview") or "")[:8000]
                resp_ct = str(ev.get("response_content_type") or "")

                tags = set(infer_path_tags(norm) + ["live-captured"])
                if "json" in resp_ct.lower():
                    tags.add("api")

                if key not in self.endpoints:
                    self.endpoints[key] = {
                        "method": method,
                        "normalized_path": norm,
                        "sample_url": url,
                        "sample_body": str(req_body)[:8000] if req_body else None,
                        "sample_content_type": str(req_ct) if req_ct else None,
                        "discovery_source": "live-proxy",
                        "discovered_by_roles": {role},
                        "tags": tags,
                        "role_samples": {},
                    }
                else:
                    ep_rec = self.endpoints[key]
                    ep_rec["discovered_by_roles"].add(role)
                    ep_rec["tags"].update(tags)
                    if req_body and not ep_rec["sample_body"]:
                        ep_rec["sample_body"] = str(req_body)[:8000]
                        ep_rec["sample_content_type"] = str(req_ct) if req_ct else None

                # Store role-specific concrete URL & response preview for Horizontal IDOR ownership mapping!
                self.endpoints[key]["role_samples"][role] = {
                    "url": url,
                    "request_body": str(req_body)[:4000] if req_body else None,
                    "status_code": ev.get("status_code"),
                    "response_preview": resp_preview,
                }

                self.total_events += 1
                accepted += 1
                self.updated_at = now

        return accepted

    def inferred_base_url(self) -> Optional[str]:
        if not self.host_counts:
            return None
        top_host = max(self.host_counts.items(), key=lambda x: x[1])[0]
        return self.origin_by_host.get(top_host)

    def public_status(self) -> Dict[str, Any]:
        """Privacy-safe snapshot for the UI (cookie values masked, URLs sanitized)."""
        with self._lock:
            base = self.inferred_base_url()
            roles_summary = {}
            for rname, info in self.roles_auth.items():
                raw_c = info.get("cookie_header") or ""
                cookie_cnt = len([p for p in raw_c.split(";") if "=" in p]) if raw_c else 0
                roles_summary[rname] = {
                    "events_count": info["events_count"],
                    "cookies_count": cookie_cnt,
                    "masked_cookies": mask_cookie_header(raw_c) if raw_c else "",
                    "header_names": sorted(info.get("headers", {}).keys()),
                    "last_seen": info["last_seen"],
                }

            recent_eps = []
            for ep in list(self.endpoints.values())[-40:]:
                recent_eps.append(
                    {
                        "method": ep["method"],
                        "normalized_path": ep["normalized_path"],
                        "sample_url": report_url(ep["sample_url"]),
                        "roles": sorted(ep["discovered_by_roles"]),
                    }
                )

            return {
                "total_events": self.total_events,
                "unique_endpoints": len(self.endpoints),
                "js_hints_count": len(self.js_hints),
                "inferred_base_url": base,
                "observed_hosts": sorted(self.host_counts.keys()),
                "roles": roles_summary,
                "recent_endpoints": list(reversed(recent_eps)),
                "updated_at": self.updated_at,
            }

    def export_for_scan(self) -> Dict[str, Any]:
        """Export internal snapshot (including live in-memory cookies & role samples) to launch a scan."""
        with self._lock:
            eps = []
            for ep in self.endpoints.values():
                eps.append(
                    {
                        "method": ep["method"],
                        "normalized_path": ep["normalized_path"],
                        "sample_url": ep["sample_url"],
                        "sample_body": ep["sample_body"],
                        "sample_content_type": ep["sample_content_type"],
                        "discovery_source": ep["discovery_source"],
                        "discovered_by_roles": sorted(ep["discovered_by_roles"]),
                        "tags": sorted(ep["tags"]),
                        "role_samples": dict(ep["role_samples"]),
                    }
                )
            return {
                "inferred_base_url": self.inferred_base_url(),
                "observed_hosts": sorted(self.host_counts.keys()),
                "roles_auth": {
                    k: {"cookie_header": v["cookie_header"], "headers": dict(v["headers"])}
                    for k, v in self.roles_auth.items()
                },
                "endpoints": eps,
                "js_hints": sorted(self.js_hints),
            }


async def run_visible_browser_recorder(
    target_url: str,
    role_name: str,
    collector: LiveTrafficCollector,
    max_seconds: int = 300,
    browser_executable_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Launch visible SberBrowser/Chrome for interactive login & workflow capture into collector."""
    script_path = Path(__file__).resolve().parent.parent / "crawler-node" / "record_session.mjs"
    if not script_path.exists():
        raise RuntimeError("record_session.mjs not found")

    payload = {
        "targetUrl": target_url,
        "role": role_name,
        "maxSeconds": max_seconds,
        "browserExecutablePath": browser_executable_path,
    }
    proc = await asyncio.create_subprocess_exec(
        "node",
        str(script_path),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(json.dumps(payload).encode("utf-8")),
            timeout=max_seconds + 15.0,
        )
    except asyncio.TimeoutError:
        if proc.returncode is None:
            proc.kill()
        raise RuntimeError("Время записи в браузере истекло")

    if proc.returncode != 0:
        err = stderr.decode("utf-8", errors="replace").strip()[:300]
        raise RuntimeError(f"Браузер не запустился: {err}")

    data = json.loads(stdout.decode("utf-8", errors="replace") or "{}")
    ingested = collector.ingest_events(
        data.get("events") or [],
        explicit_role=role_name,
        explicit_cookie=data.get("cookieHeader") or None,
        explicit_headers=data.get("authHeaders") or None,
    )
    return {
        "role": role_name,
        "ingested_events": ingested,
        "cookies_captured": bool(data.get("cookieHeader")),
    }
