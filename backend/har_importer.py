import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

from .normalizer import (
    concretize_template_path,
    extract_routes_from_js,
    infer_path_tags,
    is_js_file,
    is_static_asset,
    normalize_path,
)

AUTH_HEADER_NAMES = {
    "authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-requested-with",
}


def parse_har_data(
    har_obj: Dict[str, Any],
    *,
    role_name: str,
    allowed_hosts: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Parse a Chrome/Firefox/Edge HAR 1.2 JSON object and extract:
    - endpoints: deduplicated list of real requests (with sample_url, method, body, content_type)
    - extracted_cookies: Cookie dict from the first matching in-scope request
    - extracted_headers: Auth/CSRF headers from in-scope requests
    - js_hints: routes discovered inside JS response bodies captured in the HAR
    - inferred_base_url: most frequent origin in the HAR (helpful when user uploads HAR without typing URL)
    """
    entries = (har_obj.get("log") or {}).get("entries") or []
    host_counts: Dict[str, int] = {}
    origin_by_host: Dict[str, str] = {}

    for entry in entries:
        req = entry.get("request") or {}
        url = req.get("url") or ""
        parsed = urlparse(url)
        if parsed.scheme in ("http", "https") and parsed.hostname:
            h = parsed.hostname.lower()
            host_counts[h] = host_counts.get(h, 0) + 1
            origin_by_host[h] = f"{parsed.scheme}://{parsed.netloc}"

    inferred_base_url: Optional[str] = None
    if host_counts:
        top_host = max(host_counts.items(), key=lambda x: x[1])[0]
        inferred_base_url = origin_by_host[top_host]
        if not allowed_hosts:
            allowed_hosts = {top_host}

    allowed = {h.lower() for h in (allowed_hosts or set())}

    endpoints_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    extracted_cookies: Dict[str, str] = {}
    extracted_headers: Dict[str, str] = {}
    js_hints: Set[str] = set()

    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = req.get("url") or ""
        method = (req.get("method") or "GET").upper()

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if allowed and parsed.hostname.lower() not in allowed:
            continue

        # Extract cookies & auth headers from in-scope requests
        if not extracted_cookies:
            # 1) Structured HAR cookies array
            for c in req.get("cookies") or []:
                if isinstance(c, dict) and c.get("name"):
                    extracted_cookies[str(c["name"]).strip()] = str(c.get("value", "")).strip()
            # 2) Raw Cookie header fallback
            if not extracted_cookies:
                for h in req.get("headers") or []:
                    if str(h.get("name", "")).lower() == "cookie":
                        raw = str(h.get("value", ""))
                        for part in raw.split(";"):
                            if "=" in part:
                                k, v = part.split("=", 1)
                                if k.strip():
                                    extracted_cookies[k.strip()] = v.strip()

        for h in req.get("headers") or []:
            hname = str(h.get("name", "")).strip()
            hval = str(h.get("value", "")).strip()
            if hname.lower() in AUTH_HEADER_NAMES and hval:
                extracted_headers.setdefault(hname, hval)

        # If this entry is a JS file with captured content, mine routes from it!
        if is_js_file(parsed.path):
            content_text = (resp.get("content") or {}).get("text") or ""
            if content_text:
                origin = f"{parsed.scheme}://{parsed.netloc}"
                for route in extract_routes_from_js(content_text):
                    js_hints.add(route)
                    probe_path = concretize_template_path(route)
                    norm = normalize_path(probe_path)
                    key = ("GET", norm)
                    if key not in endpoints_by_key:
                        endpoints_by_key[key] = {
                            "method": "GET",
                            "normalized_path": norm,
                            "sample_url": origin + "/" + probe_path.lstrip("/"),
                            "discovery_source": "har-js",
                            "discovered_by_role": role_name,
                            "tags": infer_path_tags(norm) + ["har", "js-extracted"],
                            "sample_body": None,
                            "sample_content_type": None,
                        }
            continue

        if is_static_asset(parsed.path):
            continue

        # Capture POST/PUT/PATCH body if present
        post_data = req.get("postData") or {}
        sample_body = post_data.get("text") if isinstance(post_data, dict) else None
        sample_ct = post_data.get("mimeType") if isinstance(post_data, dict) else None

        norm = normalize_path(url)
        key = (method, norm)
        tags = infer_path_tags(norm) + ["har"]
        resp_mime = ((resp.get("content") or {}).get("mimeType") or "").lower()
        if "json" in resp_mime or "graphql" in norm.lower():
            tags.append("api")

        if key not in endpoints_by_key:
            endpoints_by_key[key] = {
                "method": method,
                "normalized_path": norm,
                "sample_url": url,
                "discovery_source": "har",
                "discovered_by_role": role_name,
                "tags": sorted(set(tags)),
                "sample_body": sample_body[:8000] if isinstance(sample_body, str) else None,
                "sample_content_type": sample_ct,
            }
        elif sample_body and not endpoints_by_key[key].get("sample_body"):
            endpoints_by_key[key]["sample_body"] = sample_body[:8000]
            endpoints_by_key[key]["sample_content_type"] = sample_ct

    return {
        "endpoints": list(endpoints_by_key.values()),
        "extracted_cookies": extracted_cookies,
        "extracted_headers": extracted_headers,
        "js_hints": sorted(js_hints),
        "inferred_base_url": inferred_base_url,
    }


def parse_har_file(
    path: Union[str, Path],
    *,
    role_name: str,
    allowed_hosts: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    return parse_har_data(raw, role_name=role_name, allowed_hosts=allowed_hosts)
