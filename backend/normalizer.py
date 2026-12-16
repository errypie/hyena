import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

STATIC_EXTENSIONS = {
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".mp3",
    ".pdf", ".zip", ".gz", ".tar", ".wasm",
}

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
INT_RE = re.compile(r"^\d+$")
HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{24,64}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Extract API-like relative routes from JS bundles (broad SPA + REST + GraphQL coverage)
JS_ROUTE_RE = re.compile(
    r"""["'`](\/(?:api|rest|svc|service|services|backend|gateway|bff|v\d+|admin|internal|manage|management|portal|console|auth|oauth|sso|graphql|users?|orders?|reports?|settings?|config|billing|payments?|invoices?|audit|logs?|debug|health|metrics|account|profile|roles?|permissions?|projects?|tasks?|tickets?|files?|documents?|export|import|search|notifications?|webhooks?|tokens?|keys?)[a-zA-Z0-9_\-\/\.{}\$:]*)["'`]""",
    re.IGNORECASE,
)

# Extract fetch/axios/http-client calls with relative paths
JS_FETCH_RE = re.compile(
    r"""(?:fetch|(?:axios|http|api|client|\$http)\.(?:get|post|put|patch|delete|request))\(\s*["'`](\/[a-zA-Z0-9_\-\/\.{}\$:]+)["'`]""",
    re.IGNORECASE,
)

# Extract React/Vue/Angular router path definitions: path: "/admin/users" or url: "/api/..."
JS_ROUTER_PROP_RE = re.compile(
    r"""(?:path|url|endpoint|route|uri)\s*:\s*["'`](\/[a-zA-Z0-9_\-\/\.{}\$:]{2,140})["'`]""",
    re.IGNORECASE,
)

# Extract lazy JS chunk references from Webpack / Vite / Rollup bundles
JS_CHUNK_URL_RE = re.compile(
    r"""["'`]((?:\.?\.?\/)?(?:[a-zA-Z0-9_\-\/]*\/)?[a-zA-Z0-9_\-\.]+\.(?:m?js))["'`]""",
    re.IGNORECASE,
)

# Webpack chunk map pattern: { 123: "a1b2c3d4" } + ".chunk.js"
WEBPACK_CHUNK_HASH_RE = re.compile(
    r"""["']?([a-zA-Z0-9_\-]+)["']?\s*:\s*["']([0-9a-f]{6,20})["']""",
    re.IGNORECASE,
)

NOISE_ROUTE_PREFIXES = ("/node_modules", "/webpack", "/@vite", "/__vite", "/src/", "/assets/", "/static/", "/fonts/", "/images/", "/img/", "/icons/")

ADMIN_HINTS = ("admin", "internal", "manage", "staff", "superuser", "audit", "debug", "config", "system", "metrics", "roles", "permissions", "export")


def is_static_asset(path: str) -> bool:
    lower = path.lower().split("?", 1)[0]
    return any(lower.endswith(ext) for ext in STATIC_EXTENSIONS)


def is_js_file(path: str) -> bool:
    lower = path.lower().split("?", 1)[0]
    return lower.endswith(".js") or lower.endswith(".mjs")


def normalize_path(url_or_path: str) -> str:
    parsed = urlparse(url_or_path)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    segments = []
    for seg in path.split("/"):
        if not seg:
            continue
        if UUID_RE.match(seg):
            segments.append("{uuid}")
        elif INT_RE.match(seg):
            segments.append("{int}")
        elif HEX_ID_RE.match(seg):
            segments.append("{hex_id}")
        elif DATE_RE.match(seg):
            segments.append("{date}")
        elif seg.startswith("${") and seg.endswith("}"):
            segments.append("{param}")
        elif seg.startswith(":") and len(seg) > 1:
            segments.append("{" + seg[1:] + "}")
        else:
            segments.append(seg)
    normalized = "/" + "/".join(segments)
    return normalized


def clean_sample_url(base_url: str, href: str) -> Optional[str]:
    if not href:
        return None
    href = href.strip()
    if href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
        return None
    full = urljoin(base_url + "/", href)
    parsed = urlparse(full)
    if parsed.scheme not in ("http", "https"):
        return None
    # Strip fragment
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", parsed.query, ""))


def extract_routes_from_js(js_text: str) -> List[str]:
    found: Set[str] = set()
    for regex in (JS_ROUTE_RE, JS_FETCH_RE, JS_ROUTER_PROP_RE):
        for match in regex.findall(js_text):
            cleaned = match.split("?", 1)[0].strip()
            if len(cleaned) < 2 or len(cleaned) > 160:
                continue
            if cleaned.startswith("//") or any(cleaned.lower().startswith(p) for p in NOISE_ROUTE_PREFIXES):
                continue
            if is_static_asset(cleaned) or is_js_file(cleaned):
                continue
            if any(bad in cleaned for bad in (" ", "\n", "\t", "\\", "<", ">", "*", "..")):
                continue
            found.add(cleaned)
    return sorted(found)


def extract_js_chunk_refs(js_text: str, source_js_url: str, base_url: str) -> List[str]:
    """
    Extract referenced lazy-loaded JS chunks (Vite assets/*.js, Webpack chunks/*.js, dynamic imports)
    relative to the current JS file URL or site base URL.
    """
    urls: Set[str] = set()
    for ref in JS_CHUNK_URL_RE.findall(js_text):
        ref = ref.strip()
        if not ref or ref.startswith(("http://", "https://", "//", "data:")):
            continue
        if len(ref) > 180 or "node_modules" in ref or ".test." in ref or ".spec." in ref:
            continue
        if ref.startswith("/"):
            urls.add(urljoin(base_url + "/", ref.lstrip("/")))
        else:
            urls.add(urljoin(source_js_url, ref))

    # Detect Webpack runtime chunk pattern: e.g. e + "." + {0: "ab12cd34"}[e] + ".chunk.js"
    if ".chunk.js" in js_text:
        js_dir = source_js_url.rsplit("/", 1)[0] + "/"
        for cid, chash in WEBPACK_CHUNK_HASH_RE.findall(js_text)[:40]:
            urls.add(urljoin(js_dir, f"{cid}.{chash}.chunk.js"))

    return sorted(urls)[:80]


def concretize_template_path(path: str) -> str:
    """Turn template placeholders like /api/users/{id} or /api/users/${id} into probeable paths."""
    result = re.sub(r"\$\{[^}]+\}", "1", path)
    result = re.sub(r"\{[^}]+\}", "1", result)
    result = re.sub(r"/:([a-zA-Z_][a-zA-Z0-9_]*)", "/1", result)
    return result


def parse_openapi_spec(spec: Dict[str, Any], base_url: str) -> List[Tuple[str, str, List[str]]]:
    """Extract (method, url, tags) from OpenAPI 3.x or Swagger 2.0 JSON."""
    results: List[Tuple[str, str, List[str]]] = []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return results

    base_prefix = ""
    if "basePath" in spec and isinstance(spec["basePath"], str):
        base_prefix = spec["basePath"].rstrip("/")
    elif "servers" in spec and isinstance(spec["servers"], list) and spec["servers"]:
        srv_url = spec["servers"][0].get("url", "")
        if srv_url.startswith("/"):
            base_prefix = srv_url.rstrip("/")

    for raw_path, methods_obj in paths.items():
        if not isinstance(methods_obj, dict):
            continue
        full_path = base_prefix + raw_path
        probe_path = concretize_template_path(full_path)
        for method, meta in methods_obj.items():
            m = method.upper()
            if m not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                continue
            tags = ["openapi"]
            if isinstance(meta, dict) and isinstance(meta.get("tags"), list):
                tags.extend(str(t) for t in meta["tags"][:3])
            url = urljoin(base_url + "/", probe_path.lstrip("/"))
            results.append((m, url, tags))
    return results


def infer_path_tags(path: str) -> List[str]:
    lower = path.lower()
    tags: List[str] = []
    if "/api" in lower or "/v1/" in lower or "/v2/" in lower or "/graphql" in lower:
        tags.append("api")
    if any(h in lower for h in ADMIN_HINTS):
        tags.append("admin-hint")
    if any(tok in lower for tok in ("{int}", "{uuid}", "{hex_id}")):
        tags.append("object-id")
    return tags


def summarize_json_structure(text: str, max_depth: int = 3) -> Optional[str]:
    """Create a tiny structural schema of JSON response (keys + types + counts) to save LLM context."""
    try:
        data = json.loads(text)
    except Exception:
        return None

    def _describe(obj: Any, depth: int) -> Any:
        if depth > max_depth:
            return "..."
        if isinstance(obj, dict):
            summary = {}
            for k in list(obj.keys())[:25]:
                summary[str(k)] = _describe(obj[k], depth + 1)
            if len(obj) > 25:
                summary["__more_keys__"] = len(obj) - 25
            return summary
        if isinstance(obj, list):
            if not obj:
                return "list(len=0)"
            return {"list_len": len(obj), "sample_item": _describe(obj[0], depth + 1)}
        if isinstance(obj, str):
            return f"str(len={len(obj)})"
        return type(obj).__name__

    try:
        return json.dumps(_describe(data, 0), ensure_ascii=False)
    except Exception:
        return None


def compute_body_hash(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()[:16]
