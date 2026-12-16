"""Presentation and storage boundaries for diagnostic data, including older scans."""

import json
import re
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit


MASK = "[скрыто]"
_SECRET_NAME = re.compile(
    r"cookie|authorization|apikey|accesskey|password|passwd|secret|token|sessionid|"
    r"^session$|^sid$|^jwt$|^csrf$|^xsrf$|privatekey|^pwd$"
)
# Truncated JSON, HTML and plain text cannot be reliably redacted field by field.
_SECRET_TEXT = re.compile(
    r"""(?ix)
    (?:cookie|authorization|api[-_]?key|access[-_]?key|password|passwd|secret|token|
        session[-_]?id|session|sid|jwt|csrf|xsrf|private[-_]?key|pwd)
        ["']?\s*[:=]
    |\bbearer\s+\S+
    |\beyJ[\w-]+\.[\w-]+\.[\w-]+
    """
)
# Only retain existing simple commands. No extra arguments, userinfo, query or fragment.
_PLAIN_COMMAND = re.compile(r"curl -i -X [A-Z]+ (?:-k )?https?://[a-zA-Z0-9._:/~-]+")


def role_metadata(config: Dict[str, Any]) -> Dict[str, Any]:
    """The report only needs role labels and their display order."""
    return {"roles": [
        {"name": role["name"], "privilege_level": role.get("privilege_level", 0)}
        for role in config.get("roles") or []
    ]}


def report_command(value: Optional[str]) -> Optional[str]:
    return value if value and _PLAIN_COMMAND.fullmatch(value) else None


def report_url(value: Optional[str]) -> Optional[str]:
    if not value:
        return value
    try:
        parts = urlsplit(value)
        if parts.scheme and parts.scheme.lower() not in ("http", "https"):
            return MASK
        return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))
    except ValueError:
        return MASK


def _mask_fields(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: MASK if _SECRET_NAME.search(re.sub("[^a-z0-9]", "", k.lower())) else _mask_fields(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_mask_fields(item) for item in value]
    if isinstance(value, str) and _SECRET_TEXT.search(value):
        return MASK
    return value


def report_text(text: Optional[str]) -> Optional[str]:
    if not text:
        return text
    if text.lstrip().startswith(("{", "[")):
        try:
            original = json.loads(text)
            masked = _mask_fields(original)
            return text if original == masked else json.dumps(masked, ensure_ascii=False)
        except (ValueError, RecursionError):
            # A preview can end in the middle of a credential.
            pass
    return MASK if _SECRET_TEXT.search(text) else text


def report_headers(headers: Dict[str, str]) -> Dict[str, str]:
    result = {}
    for key, value in headers.items():
        name = key.lower()
        if name == "location":
            result[key] = report_url(value)
        elif name in {"content-type", "cache-control", "allow", "access-control-allow-origin",
                      "server", "x-powered-by"}:
            result[key] = report_text(value)
    return result


def mask_cookie_header(raw_cookie: str) -> str:
    """Preserve cookie names for debugging while masking every secret cookie value."""
    if not raw_cookie:
        return ""
    cleaned = raw_cookie.strip()
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    parts = []
    for chunk in cleaned.split(";"):
        chunk = chunk.strip()
        if "=" in chunk:
            cname = chunk.split("=", 1)[0].strip()
            if cname:
                parts.append(f"{cname}={MASK}")
    return "; ".join(parts) if parts else MASK


def report_request_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Sanitize outbound per-role request headers: keep header & cookie names, mask secret values."""
    result: Dict[str, str] = {}
    for key, value in headers.items():
        name = key.lower().strip()
        val_str = str(value)
        if name == "cookie":
            result[key] = mask_cookie_header(val_str)
        elif _SECRET_NAME.search(re.sub("[^a-z0-9]", "", name)):
            if name == "authorization" and " " in val_str.strip():
                scheme = val_str.strip().split(" ", 1)[0]
                result[key] = f"{scheme} {MASK}"
            else:
                result[key] = MASK
        else:
            result[key] = report_text(val_str) or ""
    return result


def report_log(message: str, level: str) -> str:
    """Do not publish exception strings or stderr from old or new task logs."""
    if message.startswith("[HAR] Не удалось"):
        return "Не удалось прочитать HAR-файл."
    if level.upper() in ("ERROR", "CRITICAL"):
        return "Ошибка задачи. Дополнительные сведения скрыты."
    if message.startswith("[Playwright]") and ("ошибка" in message or "Не удалось" in message):
        return "Браузерный сервис недоступен."
    if message.startswith("[LLM") and ("Ошибка" in message or "недоступен" in message):
        return "Сервис модели недоступен."
    if message.startswith("[Fuzzer/ffuf] Ошибка"):
        return "Внешний процесс завершился с ошибкой."
    return report_text(message)


def report_error(error: Optional[str]) -> Optional[str]:
    if not error:
        return None
    return "Ответ не получен или запрос пропущен."
