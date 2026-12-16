"""Local navigation notice. No upstream requests or changes to proxy routing."""
import re
from html import escape
from typing import Optional
from urllib.parse import urlsplit

from starlette.responses import HTMLResponse


def www_notice(target: str, location: str, status: int) -> Optional[HTMLResponse]:
    """Offer a direct HTTPS homepage link for an exact change of the www prefix."""
    origin = urlsplit(target)
    if not origin.hostname or origin.scheme not in ("http", "https"):
        return None
    try:
        dest = urlsplit(location.strip(), scheme=origin.scheme)
        if (dest.scheme not in ("http", "https") or dest.username is not None
                or not dest.hostname or "\\" in dest.netloc):
            return None
        for url in (origin, dest):
            if url.port not in (None, 443 if url.scheme == "https" else 80):
                return None
    except ValueError:
        return None

    before, after = origin.hostname, dest.hostname
    if after != "www." + before and before != "www." + after:
        return None
    bare = min(before, after, key=len)
    if origin.scheme == "https" and dest.scheme == "http":
        return None
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,63}", bare):
        return None

    # Never embed the upstream Location, response body, query or fragment.
    homepage = escape(f"https://{after}/")
    return HTMLResponse(
        f"""<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Переход на другой хост · Hyena</title>
<style>
body {{ margin:0; background:#111214; color:#f4f4f2; font:16px/1.5 system-ui,sans-serif }}
main {{ max-width:32rem; margin:12vh auto 0; padding:1.5rem; overflow-wrap:anywhere }}
small {{ color:#c6f24e; font-weight:650 }}
h1 {{ font-size:1.6rem; line-height:1.25 }}
p {{ color:#c3c4ca }}
a {{ display:inline-block; padding:.75rem 1rem; color:#14160b; background:#c6f24e;
     border-radius:.8rem; font-weight:600; text-decoration:none }}
</style></head>
<body><main>
<small>Hyena · HTTP {status}</small>
<h1>Сайт меняет адрес</h1>
<p><bdi>{escape(before)}</bdi> → <bdi>{escape(after)}</bdi></p>
<p>Переход через прокси остановлен. Можно открыть главную страницу в отдельной вкладке.
Запросы из неё не попадут в Hyena.</p>
<a href="{homepage}" target="_blank" rel="noopener noreferrer">Открыть {escape(after)} по HTTPS ↗</a>
</main></body></html>""",
        status_code=300,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-DNS-Prefetch-Control": "off",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        },
    )
