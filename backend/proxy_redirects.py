"""Limits on browser navigation from the built-in proxy. Never log redirect URLs."""
import re
from typing import Iterator, Tuple
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup, SoupStrainer


class BlockedRedirect(ValueError):
    """Only fixed reason codes may be exposed to the UI."""


def http_origin(url: str) -> Tuple[str, str, int]:
    try:
        parts = urlsplit(url)
        if (parts.scheme not in ("http", "https") or not parts.hostname
                or parts.username is not None or "\\" in parts.netloc
                or re.search(r"[\x00-\x20\x7f]", parts.netloc)):
            raise ValueError
        port = parts.port
    except ValueError:
        raise BlockedRedirect("invalid") from None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return parts.scheme, parts.hostname, port


def local_location(value: str, target: str, local: str) -> str:
    """Allow relative URLs and exact upstream origins, including network-path references."""
    value = value.strip()
    # Browsers may interpret backslashes as slashes or ignore control characters.
    if not value or re.search(r"[\\\x00-\x1f\x7f]", value) or value.startswith("///"):
        raise BlockedRedirect("invalid")
    if not value.startswith("//") and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", value):
        return value

    scheme, host, port = http_origin(target)
    absolute = scheme + ":" + value if value.startswith("//") else value
    dest_scheme, dest_host, dest_port = http_origin(absolute)
    if dest_host != host:
        raise BlockedRedirect("host")
    if dest_scheme != scheme:
        raise BlockedRedirect("scheme")
    if dest_port != port:
        raise BlockedRedirect("port")
    parts = urlsplit(absolute)
    # Keep the explicit local origin even if the remaining path starts with '//'.
    return local + urlunsplit(("", "", parts.path or "/", parts.query, parts.fragment))


def local_refresh(value: str, target: str, local: str) -> str:
    """Handle a reload delay or a delay followed by a URL. Reject ambiguous forms."""
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(?:[;,]\s*(?:url\s*=\s*)?(.+))?", value, re.I)
    if not match:
        raise BlockedRedirect("invalid")
    delay, location = match.groups()
    if location is None:
        return delay
    location = location.strip()
    if location.startswith(("'", '"')):
        if len(location) < 2 or location[-1] != location[0]:
            raise BlockedRedirect("invalid")
        location = location[1:-1]
    return f"{delay}; url={local_location(location, target, local)}"


def meta_refreshes(html: str) -> Iterator[str]:
    """Inspect static refresh directives without reserializing the page."""
    if not re.search(r"\bhttp-equiv\s*=", html, re.I):
        return
    head = BeautifulSoup(html, "html.parser", parse_only=SoupStrainer("meta"))
    for tag in head.find_all("meta", content=True):
        if tag.get("http-equiv", "").strip().lower() == "refresh":
            yield tag["content"]
