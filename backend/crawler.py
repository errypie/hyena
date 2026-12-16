import asyncio
import json
import subprocess
from collections import deque
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from .config import AppConfig
from .http_client import RoleHttpClientPool
from .normalizer import (
    clean_sample_url,
    concretize_template_path,
    extract_js_chunk_refs,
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
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/api/v2/openapi.json",
    "/swagger/v1/swagger.json",
    "/docs/openapi.json",
]

MANIFEST_CANDIDATE_PATHS = [
    "/asset-manifest.json",
    "/manifest.json",
    "/.vite/manifest.json",
    "/static/manifest.json",
]


async def discover_from_crawl(
    config: AppConfig,
    pool: RoleHttpClientPool,
    log: Callable[[str], None],
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    """
    Multi-source API & route discovery under configured roles:
    1. OpenAPI / Swagger auto-discovery
    2. robots.txt hints
    3. Multi-role HTML + Forms crawl
    4. Deep recursive JS bundle + Webpack/Vite lazy-chunk analyzer
    5. Optional Node.js Playwright interactive SPA crawler (menus/tabs + XHR/Fetch + runtime JS chunks)
    """
    discovered: List[Dict[str, Any]] = []
    js_queue: deque = deque()
    js_visited: Set[str] = set()
    js_hints: Set[str] = set()
    base_url = config.target.base_url

    def _add(
        method: str,
        url: str,
        source: str,
        role_name: str,
        extra_tags: Optional[List[str]] = None,
        sample_body: Optional[str] = None,
        sample_content_type: Optional[str] = None,
    ) -> None:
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
                "sample_body": sample_body,
                "sample_content_type": sample_content_type,
            }
        )

    def _enqueue_js(js_url: Optional[str], role_name: str) -> None:
        if not js_url or js_url in js_visited or not pool.is_in_scope(js_url):
            return
        if not is_js_file(urlparse(js_url).path):
            return
        js_queue.append((js_url, role_name))

    roles = config.sorted_roles_desc()
    highest_role = roles[0].name if roles else "admin"

    # 1. OpenAPI / Swagger discovery
    if config.crawl.discover_openapi:
        openapi_urls = [urljoin(base_url + "/", p.lstrip("/")) for p in OPENAPI_CANDIDATE_PATHS]
        for custom_url in config.target.openapi_urls:
            openapi_urls.append(
                custom_url if custom_url.startswith("http") else urljoin(base_url + "/", custom_url.lstrip("/"))
            )
        for oa_url in dict.fromkeys(openapi_urls):
            resp = await pool.request(highest_role, "GET", oa_url, max_preview_chars=150000)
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

    # 2. Webpack / Vite build manifests (uncovers lazy JS chunks even without clicking!)
    if config.crawl.parse_js_bundles and config.crawl.parse_js_chunks:
        for mpath in MANIFEST_CANDIDATE_PATHS:
            murl = urljoin(base_url + "/", mpath.lstrip("/"))
            mresp = await pool.request(highest_role, "GET", murl, max_preview_chars=120000)
            if mresp.get("status_code") == 200 and mresp.get("full_text"):
                try:
                    mjson = json.loads(mresp["full_text"])
                    for chunk_url in _extract_js_from_manifest(mjson, base_url):
                        _enqueue_js(chunk_url, highest_role)
                    log(f"[JS-Manifest] Обнаружен манифест {mpath} (в очереди JS-чанков: {len(js_queue)})")
                except Exception:
                    pass

    # 3. robots.txt passive hints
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

    # 4. Multi-role HTML + script collection
    crawl_roles = [r for r in roles if r.privilege_level > 0] or roles[:1]

    for role in crawl_roles:
        log(f"[Crawl] HTML-обход под ролью '{role.name}' (max_pages={config.crawl.max_pages_per_role})")
        visited_pages: Set[str] = set()
        queue: deque = deque()
        for sp in config.target.seed_paths:
            full = clean_sample_url(base_url, sp)
            if full and pool.is_in_scope(full):
                queue.append((full, 0))
                _add("GET", full, "seed", role.name)

        while queue and len(visited_pages) < config.crawl.max_pages_per_role:
            batch_items: List[Tuple[str, int]] = []
            while queue and len(batch_items) < 8 and (len(visited_pages) + len(batch_items)) < config.crawl.max_pages_per_role:
                url, depth = queue.popleft()
                if url in visited_pages or depth > config.crawl.max_depth:
                    continue
                visited_pages.add(url)
                batch_items.append((url, depth))

            if not batch_items:
                break

            resps = await asyncio.gather(
                *[pool.request(role.name, "GET", u, max_preview_chars=180000) for u, _ in batch_items]
            )

            for (url, depth), resp in zip(batch_items, resps):
                status = resp.get("status_code")
                if not status:
                    continue

                _add("GET", url, "crawl", role.name)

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

                for a in soup.find_all("a", href=True):
                    target = clean_sample_url(url, a["href"])
                    if not target or not pool.is_in_scope(target):
                        continue
                    if is_static_asset(urlparse(target).path):
                        continue
                    _add("GET", target, "crawl", role.name)
                    if target not in visited_pages and depth + 1 <= config.crawl.max_depth:
                        queue.append((target, depth + 1))

                for form in soup.find_all("form"):
                    action = form.get("action") or url
                    method = (form.get("method") or "GET").upper()
                    target = clean_sample_url(url, action)
                    if target and pool.is_in_scope(target):
                        _add(method, target, "form", role.name, ["form"])

                if config.crawl.parse_js_bundles:
                    for link in soup.find_all("link", href=True):
                        href = link.get("href") or ""
                        if is_js_file(href):
                            _enqueue_js(clean_sample_url(url, href), role.name)

                    for script in soup.find_all("script"):
                        src = script.get("src")
                        if src:
                            _enqueue_js(clean_sample_url(url, src), role.name)
                        elif script.string:
                            for rpath in extract_routes_from_js(script.string):
                                js_hints.add(rpath)
                                probe = clean_sample_url(base_url, concretize_template_path(rpath))
                                if probe:
                                    _add("GET", probe, "js-inline", role.name, ["js-extracted"])

    # 5. Optional Node.js Playwright interactive SPA crawler (menus/tabs/rows + XHR/Fetch + runtime chunks)
    if config.crawl.use_playwright_spa:
        spa_data = await _run_playwright_spa_crawler(config, log)
        for item in spa_data.get("apiRequests", []):
            _add(
                item["method"],
                item["url"],
                "playwright-spa",
                item["role"],
                ["spa-xhr"],
                sample_body=item.get("postData"),
                sample_content_type=item.get("contentType"),
            )
        for chunk_url in spa_data.get("jsChunkUrls", []):
            _enqueue_js(chunk_url, highest_role)
        for chained_url in spa_data.get("chainedApiUrls", []):
            _add("GET", chained_url, "spa-chained", highest_role, ["api", "chained-id"])

    # 6. Process JS queue concurrently in batches (analyzes main bundles + lazy Webpack/Vite chunks!)
    if config.crawl.parse_js_bundles and js_queue:
        js_routes_count = 0
        while js_queue and len(js_visited) < config.crawl.max_js_files:
            js_batch: List[Tuple[str, str]] = []
            while js_queue and len(js_batch) < 8 and (len(js_visited) + len(js_batch)) < config.crawl.max_js_files:
                js_url, role_name = js_queue.popleft()
                if js_url in js_visited:
                    continue
                js_visited.add(js_url)
                js_batch.append((js_url, role_name))

            if not js_batch:
                break

            js_resps = await asyncio.gather(
                *[pool.request(rname, "GET", jurl, max_preview_chars=500000) for jurl, rname in js_batch]
            )
            for (js_url, role_name), js_resp in zip(js_batch, js_resps):
                if js_resp.get("status_code") != 200:
                    continue
                js_body = js_resp.get("full_text") or ""
                if not js_body:
                    continue

                routes = extract_routes_from_js(js_body)
                js_routes_count += len(routes)
                src_tag = "js-chunk" if len(js_visited) > 3 else "js"
                for rpath in routes:
                    js_hints.add(rpath)
                    probe = clean_sample_url(base_url, concretize_template_path(rpath))
                    if probe:
                        _add("GET", probe, src_tag, role_name, ["js-extracted"])

                if config.crawl.parse_js_chunks and len(js_visited) < config.crawl.max_js_files:
                    for chunk_ref in extract_js_chunk_refs(js_body, js_url, base_url):
                        _enqueue_js(chunk_ref, role_name)

        log(
            f"[JS-Analyzer] Разобрано {len(js_visited)} JS-файлов/чанков, "
            f"извлечено {js_routes_count} упоминаний маршрутов"
        )

    # 7. Response-Driven Follow-Up API Chaining (extracts real IDs & nested URLs from JSON API responses!)
    if config.crawl.chain_api_responses:
        chained_found = await _discover_chained_apis(discovered, highest_role, base_url, pool, log)
        for ch_url in chained_found:
            _add("GET", ch_url, "api-chained", highest_role, ["api", "chained-id"])

    return discovered, js_hints


async def _discover_chained_apis(
    discovered: List[Dict[str, Any]],
    role_name: str,
    base_url: str,
    pool: RoleHttpClientPool,
    log: Callable[[str], None],
) -> List[str]:
    """
    Mimic browser follow-up requests: inspect JSON responses of discovered GET API endpoints,
    extract real entity IDs and embedded /api/... links, and generate concrete detail/sub-resource URLs.
    """
    api_urls: List[str] = []
    seen_norm: Set[str] = set()
    for ep in discovered:
        if ep["method"] != "GET":
            continue
        norm = str(ep["normalized_path"])
        if norm in seen_norm:
            continue
        if any(k in norm.lower() for k in ("/api", "/v1/", "/v2/", "/rest/", "/admin/")):
            seen_norm.add(norm)
            api_urls.append(str(ep["sample_url"]))

    if not api_urls:
        return []

    id_keys = ("id", "uuid", "userId", "user_id", "orgId", "org_id", "projectId", "project_id", "orderId", "order_id")
    sub_resources = ("settings", "roles", "permissions", "users", "audit", "logs", "details")
    found_urls: Set[str] = set()

    def _walk_json(obj: Any, base_path: str, origin: str, depth: int = 0) -> None:
        if depth > 4 or len(found_urls) > 120:
            return
        if isinstance(obj, list):
            for item in obj[:3]:
                _walk_json(item, base_path, origin, depth + 1)
            return
        if isinstance(obj, dict):
            extracted_ids: List[str] = []
            for k, v in obj.items():
                if isinstance(v, str):
                    vs = v.strip()
                    if vs.startswith(("/api/", "/v1/", "/v2/", "/admin/", "/internal/")) and " " not in vs and len(vs) < 140:
                        found_urls.add(origin + vs)
                    elif k in id_keys and 1 <= len(vs) <= 64 and all(c.isalnum() or c in "-_" for c in vs):
                        extracted_ids.append(vs)
                elif isinstance(v, int) and not isinstance(v, bool) and k in id_keys and v > 0:
                    extracted_ids.append(str(v))
                elif isinstance(v, (dict, list)):
                    _walk_json(v, base_path, origin, depth + 1)

            clean_base = base_path.rstrip("/")
            if clean_base and not clean_base.split("/")[-1].isdigit():
                for eid in extracted_ids[:2]:
                    detail_url = f"{origin}{clean_base}/{eid}"
                    found_urls.add(detail_url)
                    for sub in sub_resources[:3]:
                        found_urls.add(f"{detail_url}/{sub}")

    # Probe up to 25 top API endpoints for real IDs & embedded links
    async def _inspect(url: str) -> None:
        resp = await pool.request(role_name, "GET", url, max_preview_chars=80000)
        if resp.get("status_code") != 200:
            return
        ct = (resp.get("content_type") or "").lower()
        body = resp.get("full_text") or ""
        if "json" not in ct and not body.lstrip().startswith(("{", "[")):
            return
        try:
            data = json.loads(body)
            parsed = urlparse(url)
            origin = f"{parsed.scheme}://{parsed.netloc}"
            _walk_json(data, parsed.path, origin)
        except Exception:
            pass

    await asyncio.gather(*[_inspect(u) for u in api_urls[:25]])
    new_urls = [u for u in sorted(found_urls) if normalize_path(u) not in seen_norm and pool.is_in_scope(u)]
    if new_urls:
        log(f"[API-Chaining] Из JSON-ответов извлечено {len(new_urls)} вложенных/детальных эндпоинтов с реальными ID")
    return new_urls[:80]


def _extract_js_from_manifest(obj: Any, base_url: str) -> List[str]:
    """Recursively collect .js file paths from Webpack asset-manifest.json or Vite manifest.json."""
    found: Set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            if is_js_file(node) and not node.startswith(("http://", "https://", "data:")):
                found.add(urljoin(base_url + "/", node.lstrip("/")))
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        elif isinstance(node, dict):
            for val in node.values():
                _walk(val)

    _walk(obj)
    return sorted(found)[:60]


async def _run_playwright_spa_crawler(
    config: AppConfig, log: Callable[[str], None]
) -> Dict[str, Any]:
    """Invoke crawler-node/spa_crawler.mjs if Playwright is installed."""
    script_path = Path(__file__).resolve().parent.parent / "crawler-node" / "spa_crawler.mjs"
    if not script_path.exists():
        log("[Playwright] spa_crawler.mjs не найден, пропускаем SPA-краулинг")
        return {"apiRequests": [], "jsChunkUrls": []}

    payload = {
        "baseUrl": config.target.base_url,
        "allowedHosts": config.target.resolved_allowed_hosts(),
        "seedPaths": config.target.seed_paths,
        "ignoreHTTPSErrors": not config.tls.verify_ssl,
        "maxPages": config.crawl.playwright_max_pages,
        "clickNavigation": config.crawl.playwright_click_navigation,
        "maxClicksPerPage": config.crawl.playwright_max_clicks_per_page,
        "browserExecutablePath": config.crawl.browser_executable_path,
        "roles": [
            {
                "name": r.name,
                "cookies": r.normalized_cookies(),
                "rawCookie": r.raw_cookie_header(),
                "headers": r.headers,
                "clientCertPath": r.client_cert_path or config.tls.client_cert_path,
                "clientKeyPath": r.client_key_path or config.tls.client_key_path,
            }
            for r in config.sorted_roles_desc()
            if r.privilege_level > 0
        ],
    }

    log(
        f"[Playwright] Запуск интерактивного SPA-краулера "
        f"(max_pages={config.crawl.playwright_max_pages}, click_nav={config.crawl.playwright_click_navigation})..."
    )
    proc = None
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
            timeout=150.0,
        )
        if proc.returncode != 0:
            err_msg = stderr.decode("utf-8", errors="replace").strip()[:400]
            log(f"[Playwright] Пропущено (ошибка Node/Playwright): {err_msg}")
            return {"apiRequests": [], "jsChunkUrls": []}
        data = json.loads(stdout.decode("utf-8", errors="replace") or "{}")
        if isinstance(data, list):
            data = {"apiRequests": data, "jsChunkUrls": [], "chainedApiUrls": []}
        browser_note = stderr.decode("utf-8", errors="replace").strip().splitlines()[:1]
        if browser_note:
            log(browser_note[0])
        log(
            f"[Playwright] Перехвачено {len(data.get('apiRequests', []))} XHR/Fetch запросов, "
            f"{len(data.get('jsChunkUrls', []))} runtime JS-чанков и "
            f"{len(data.get('chainedApiUrls', []))} вложенных URL из JSON"
        )
        return data
    except asyncio.TimeoutError:
        if proc and proc.returncode is None:
            proc.kill()
        log("[Playwright] Превышен лимит времени SPA-краулера (150с), продолжаем со статическими маршрутами")
        return {"apiRequests": [], "jsChunkUrls": []}
    except Exception as exc:
        if proc and proc.returncode is None:
            proc.kill()
        log(f"[Playwright] Не удалось запустить SPA-краулер: {exc}")
        return {"apiRequests": [], "jsChunkUrls": []}
