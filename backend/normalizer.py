import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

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


# Extract human-readable Russian phrases or standard HTTP error titles embedded inside inline Webpack bundles
INLINE_HUMAN_TEXT_RE = re.compile(
    r"""["']((?:[А-Яа-яЁё0-9][А-Яа-яЁё0-9\s,.:;!?«»\-—()\/]{5,140})|(?:404\s+Not\s+Found|Page\s+Not\s+Found|Access\s+Denied|403\s+Forbidden|Unauthorized|Sign\s+In|Log\s+In))["']""",
    re.IGNORECASE,
)


def format_readable_body(
    raw_bytes: bytes,
    text: str,
    content_type: str,
    max_preview_chars: int = 4000,
) -> Tuple[str, str]:
    """
    Convert raw HTTP response into a clean, human- & LLM-readable preview AND a stable structural hash:
    - Pretty-prints JSON so fields are easy to inspect.
    - Strips giant inline <script>/<style>/<svg> Webpack & Dynatrace bundles from HTML pages,
      extracting <title>, headings, forms, visible text, and embedded Russian/error messages
      (even when <body> sits past byte 50,000 after inline scripts!).
    - Computes a script-agnostic structural hash for HTML so dynamic Dynatrace/CSP nonces
      do not defeat Soft-404 / SPA-shell detection.
    """
    if not raw_bytes or not text:
        return "", compute_body_hash(raw_bytes or b"")

    ct_lower = (content_type or "").lower()
    stripped = text.lstrip()

    # 1. JSON response -> pretty-print
    if "json" in ct_lower or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            pretty = json.dumps(parsed, indent=2, ensure_ascii=False)
            return pretty[:max_preview_chars], compute_body_hash(
                json.dumps(parsed, sort_keys=True, ensure_ascii=False).encode("utf-8", errors="ignore")
            )
        except Exception:
            return text[:max_preview_chars], compute_body_hash(raw_bytes)

    # 2. HTML response (even if inline Webpack <script> dominates the first 40KB!)
    looks_html = (
        "html" in ct_lower
        or stripped[:200].lower().startswith(("<!doctype", "<html", "<head", "<body", "<meta", "<script"))
        or ("<html" in text[:2000].lower() or "<body" in text.lower())
    )
    if looks_html:
        try:
            soup = BeautifulSoup(text[:350000], "html.parser")
            title = (soup.title.get_text(" ", strip=True) if soup.title else "").strip()

            scripts = soup.find_all("script")
            script_count = len(scripts)

            # Mine human-readable Russian/error messages from inline scripts BEFORE removing them
            # (crucial for single-file Webpack 404/error HTML pages where text is rendered by inline JS!)
            inline_phrases: List[str] = []
            seen_phrases: Set[str] = set()
            for sc in scripts:
                sc_text = sc.string or ""
                if not sc_text or len(sc_text) < 20:
                    continue
                for m in INLINE_HUMAN_TEXT_RE.findall(sc_text):
                    phrase = " ".join(m.split()).strip()
                    # Must contain Cyrillic letters or known error keywords, not CSS/code tokens
                    has_cyr = any("а" <= ch.lower() <= "я" or ch.lower() == "ё" for ch in phrase)
                    is_err_kw = any(k in phrase.lower() for k in ("404", "not found", "access denied", "forbidden", "unauthorized", "sign in"))
                    if (has_cyr or is_err_kw) and phrase not in seen_phrases:
                        seen_phrases.add(phrase)
                        inline_phrases.append(phrase)
                        if len(inline_phrases) >= 12:
                            break
                if len(inline_phrases) >= 12:
                    break

            # Detect SPA mount containers & forms before stripping tags
            spa_roots = []
            for root_id in ("root", "app", "__next", "__nuxt"):
                if soup.find(id=root_id):
                    spa_roots.append(f"#{root_id}")

            forms_info = []
            for f in soup.find_all("form")[:4]:
                action = f.get("action") or "(current)"
                inputs = [inp.get("name") or inp.get("type") or "input" for inp in f.find_all("input")[:6]]
                forms_info.append(f"form[action={action}, inputs={','.join(inputs)}]")

            # Remove noisy tags
            for noisy in soup(["script", "style", "svg", "noscript", "link"]):
                noisy.decompose()

            headings = []
            for h in soup.find_all(["h1", "h2", "h3"])[:8]:
                ht = h.get_text(" ", strip=True)
                if ht and ht not in headings:
                    headings.append(ht)

            body_el = soup.body or soup
            visible_lines = [
                line.strip()
                for line in body_el.get_text("\n", strip=True).splitlines()
                if line.strip()
            ]
            visible_text = "\n".join(visible_lines)

            lines: List[str] = []
            kind = "SPA HTML-оболочка" if (not visible_text and (spa_roots or script_count > 0)) else "HTML-страница"
            lines.append(f"[{kind} · {len(raw_bytes)} Б · скриптов: {script_count}]")
            if title:
                lines.append(f"Заголовок <title>: {title}")
            if headings:
                lines.append(f"Заголовки H1-H3: {' | '.join(headings)}")
            if forms_info:
                lines.append(f"Формы: {'; '.join(forms_info)}")
            if spa_roots and not visible_text:
                lines.append(
                    f"Контейнер SPA: {', '.join(spa_roots)} (видимого текста в HTML нет — страница рендерится через JS в браузере)"
                )
            if visible_text:
                lines.append("Видимый текст страницы:")
                lines.append(visible_text[:2400])
            if inline_phrases:
                lines.append("Тексты внутри JS-бандла страницы:")
                lines.append(" • " + "\n • ".join(inline_phrases))

            # Clean stripped HTML snippet (without <script>/<style>)
            clean_html = str(body_el).strip()
            if clean_html and len(clean_html) < 1200 and not visible_text:
                lines.append("Структура <body> (без скриптов/стилей):")
                lines.append(clean_html)

            digest = "\n".join(lines)[:max_preview_chars]
            # Structural hash ignores dynamic Dynatrace/CSP script nonces!
            fingerprint_src = f"HTML|{title}|{'|'.join(headings)}|{'|'.join(forms_info)}|{'|'.join(spa_roots)}|{visible_text[:2000]}|{'|'.join(inline_phrases)}"
            struct_hash = compute_body_hash(fingerprint_src.encode("utf-8", errors="ignore"))
            return digest, struct_hash
        except Exception:
            pass

    # 3. Raw minified Webpack/JS bundle returned directly
    if stripped.startswith(("(()=>{", "!function(", "(function(", "\"use strict\";(()=>{")):
        phrases = [
            " ".join(m.split()).strip()
            for m in INLINE_HUMAN_TEXT_RE.findall(text[:200000])[:10]
        ]
        summary = f"[Минифицированный JS-бандл · {len(raw_bytes)} Б]"
        if phrases:
            summary += "\nНайденные текстовые строки:\n • " + "\n • ".join(dict.fromkeys(phrases))
        else:
            summary += "\n" + text[:600] + " …"
        return summary[:max_preview_chars], compute_body_hash(raw_bytes)

    return text[:max_preview_chars], compute_body_hash(raw_bytes)
