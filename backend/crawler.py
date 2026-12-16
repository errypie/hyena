import asyncio
import json
import subprocess
from collections import deque
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .config import AppConfig
from .http_client import RoleHttpClientPool
from .normalizer import (
    clean_sample_url,
    concretize_template_path,
    extract_routes_from_js,
    infer_path_tags,
    is_js_file,
    is_static_asset,
    normalize_path,
    parse_openapi_spec,
)

OPENAPI_CANDIDATE_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/docs/openapi.json",
]


async def discover_from_crawl(
    config: AppConfig,
    pool: RoleHttpClientPool,
    log: Callable[[str], None],
) -> Tuple[List[Dict[str, object]], Set[str]]:
    """
    Crawl target under each configured role (highest privilege first):
    - HTML links & forms
    - JavaScript bundle route extraction
    - OpenAPI / Swagger auto-discovery
    - Optional Node.js Playwright SPA network capture
    Returns (discovered_endpoints, js_snippets_for_llm_context).
    """
    discovered: List[Dict[str, object]] = []
    js_visited: Set[str] = set()
    js_hints: Set[str] = set()
    base_url = config.target.base_url

    def _add(method: str, url: str, source: str, role_name: str, extra_tags: Optional[List[str]] = None) -> None:
        if not pool.is_in_scope(url):
            return
        parsed = urlparse(url)
        if is_static_asset(parsed.path) or is_js_file(parsed.path):
            return
        norm = normalize_path(url)
        tags = infer_path_tags(norm) + (extra_tags or [])
        discovered.append(
            {
                "method": method.upper(),
                "normalized_path": norm,
                "sample_url": url,
                "discovery_source": source,
                "discovered_by_role": role_name,
                "tags": tags,
            }
        )

    roles = config.sorted_roles_desc()
    highest_role = roles[0].name if roles else "admin"

    # 1. OpenAPI / Swagger discovery (under highest role)
    if config.crawl.discover_openapi:
        openapi_urls = [urljoin(base_url + "/", p.lstrip("/")) for p in OPENAPI_CANDIDATE_PATHS]
        for custom_url in config.target.openapi_urls:
            openapi_urls.append(
                custom_url if custom_url.startswith("http") else urljoin(base_url + "/", custom_url.lstrip("/"))
            )
        for oa_url in dict.fromkeys(openapi_urls):
            resp = await pool.request(highest_role, "GET", oa_url, max_preview_chars=120000)
            if resp.get("status_code") == 200 and resp.get("full_text"):
                try:
                    spec = json.loads(resp["full_text"])
                    if isinstance(spec, dict) and ("paths" in spec or "openapi" in spec or "swagger" in spec):
                        oa_routes = parse_openapi_spec(spec, base_url)
                        log(f"[OpenAPI] Найдена спецификация {oa_url}: извлечено {len(oa_routes)} эндпоинтов")
                        for m, u, tags in oa_routes:
                            _add(m, u, "openapi", highest_role, tags)
                except Exception:
                    pass

    # 2. robots.txt / sitemap.xml (quick passive hints)
    robots = await pool.request(highest_role, "GET", urljoin(base_url + "/", "robots.txt"))
    if robots.get("status_code") == 200 and robots.get("full_text"):
        for line in robots["full_text"].splitlines():
            line = line.strip()
            if line.lower().startswith(("disallow:", "allow:")):
                path = line.split(":", 1)[1].strip()
                if path.startswith("/") and "*" not in path:
                    u = clean_sample_url(base_url, path)
                    if u:
                        _add("GET", u, "robots", highest_role, ["robots"])

    # 3. Multi-role HTML + JS crawl (critical so admin-only links & JS routes are found!)
    # Only crawl authenticated roles + highest role (skip duplicate crawling for unauth unless it's the only role)
    crawl_roles = [r for r in roles if r.privilege_level > 0] or roles[:1]

    for role in crawl_roles:
        log(f"[Crawl] Обход под ролью '{role.name}' (max_pages={config.crawl.max_pages_per_role})")
        visited_pages: Set[str] = set()
        queue: deque = deque()
        for sp in config.target.seed_paths:
            full = clean_sample_url(base_url, sp)
            if full and pool.is_in_scope(full):
                queue.append((full, 0))
                _add("GET", full, "seed", role.name)

        while queue and len(visited_pages) < config.crawl.max_pages_per_role:
            url, depth = queue.popleft()
            if url in visited_pages or depth > config.crawl.max_depth:
                continue
            visited_pages.add(url)

            resp = await pool.request(role.name, "GET", url, max_preview_chars=150000)
            status = resp.get("status_code")
            if not status:
                continue

            _add("GET", url, "crawl", role.name)

            # Follow same-scope redirect target as a discovered page
            loc = resp.get("redirect_location")
            if loc:
                redir_url = clean_sample_url(url, loc)
                if redir_url and pool.is_in_scope(redir_url) and redir_url not in visited_pages:
                    queue.append((redir_url, depth + 1))

            ctype = (resp.get("content_type") or "").lower()
            text = resp.get("full_text") or ""

            if "html" not in ctype:
                continue

            soup = BeautifulSoup(text, "html.parser")

            # Links (<a href>)
            for a in soup.find_all("a", href=True):
                target = clean_sample_url(url, a["href"])
                if not target or not pool.is_in_scope(target):
                    continue
                if is_static_asset(urlparse(target).path):
                    continue
                _add("GET", target, "crawl", role.name)
                if target not in visited_pages and depth + 1 <= config.crawl.max_depth:
                    queue.append((target, depth + 1))

            # Forms (<form action method>)
            for form in soup.find_all("form"):
                action = form.get("action") or url
                method = (form.get("method") or "GET").upper()
                target = clean_sample_url(url, action)
                if target and pool.is_in_scope(target):
                    _add(method, target, "form", role.name, ["form"])

            # Inline scripts & external JS bundles
            if config.crawl.parse_js_bundles:
                for script in soup.find_all("script"):
                    src = script.get("src")
                    if src:
                        js_url = clean_sample_url(url, src)
                        if js_url and pool.is_in_scope(js_url) and js_url not in js_visited:
                            js_visited.add(js_url)
                            js_resp = await pool.request(role.name, "GET", js_url, max_preview_chars=400000)
                            js_body = js_resp.get("full_text") or ""
                            if js_body:
                                routes = extract_routes_from_js(js_body)
                                for rpath in routes:
                                    js_hints.add(rpath)
                                    probe = clean_sample_url(base_url, concretize_template_path(rpath))
                                    if probe:
                                        _add("GET", probe, "js", role.name, ["js-extracted"])
                    elif script.string:
                        routes = extract_routes_from_js(script.string)
                        for rpath in routes:
                            js_hints.add(rpath)
                            probe = clean_sample_url(base_url, concretize_template_path(rpath))
                            if probe:
                                _add("GET", probe, "js-inline", role.name, ["js-extracted"])

    # 4. Optional Node.js Playwright SPA network interceptor
    if config.crawl.use_playwright_spa:
        spa_results = await _run_playwright_spa_crawler(config, log)
        for item in spa_results:
            _add(
                item["method"],
                item["url"],
                "playwright-spa",
                item["role"],
                ["spa-xhr"],
            )

    return discovered, js_hints


async def _run_playwright_spa_crawler(
    config: AppConfig, log: Callable[[str], None]
) -> List[Dict[str, str]]:
    """Invoke crawler-node/spa_crawler.mjs if Playwright is installed."""
    script_path = Path(__file__).resolve().parent.parent / "crawler-node" / "spa_crawler.mjs"
    if not script_path.exists():
        log("[Playwright] spa_crawler.mjs не найден, пропускаем SPA-краулинг")
        return []

    payload = {
        "baseUrl": config.target.base_url,
        "allowedHosts": config.target.resolved_allowed_hosts(),
        "seedPaths": config.target.seed_paths,
        "ignoreHTTPSErrors": not config.tls.verify_ssl,
        "maxPages": config.crawl.playwright_max_pages,
        "roles": [
            {
                "name": r.name,
                "cookies": r.normalized_cookies(),
                "headers": r.headers,
            }
            for r in config.sorted_roles_desc()
            if r.privilege_level > 0
        ],
    }

    log("[Playwright] Запуск Node.js SPA-краулера для перехвата XHR/Fetch...")
    try:
        proc = await asyncio.create_subprocess_exec(
            "node",
            str(script_path),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(json.dumps(payload).encode("utf-8")),
            timeout=180.0,
        )
        if proc.returncode != 0:
            err_msg = stderr.decode("utf-8", errors="replace").strip()[:400]
            log(f"[Playwright] Пропущено (ошибка запуска Node/Playwright): {err_msg}")
            return []
        data = json.loads(stdout.decode("utf-8", errors="replace") or "[]")
        log(f"[Playwright] Перехвачено {len(data)} XHR/Fetch API-запросов")
        return data
    except Exception as exc:
        log(f"[Playwright] Не удалось запустить SPA-краулер: {exc}")
        return []
