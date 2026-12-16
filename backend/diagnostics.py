"""Public error vocabulary and defensive reading of saved reports."""
import json
import math
from typing import Any, Dict

from .report_privacy import role_metadata

MESSAGES = {
    "CONFIG_INVALID": "Проверьте параметры запроса и формат конфигурации.",
    "DATABASE_UNAVAILABLE": "Хранилище Hyena недоступно.",
    "DATA_CORRUPTED": "Часть сохранённых данных повреждена.",
    "SERVICE_UNAVAILABLE": "Сервис недоступен.",
    "TASK_INTERRUPTED": "Работа прервана при остановке сервиса.",
    "TASK_CANCELLED": "Работа отменена пользователем.",
    "TASK_FAILED": "Задача завершилась с ошибкой.",
    "TASK_INACTIVE": "Задача уже завершена или запущена в другом процессе.",
    "RESULT_INCOMPLETE": "Недостаточно данных для достоверной оценки.",
    "SAVE_FAILED": "Не удалось сохранить решение.",
    "NOT_FOUND": "Запись не найдена.",
    "INTERNAL_ERROR": "Внутренняя ошибка Hyena.",
}
STATUS_CODES = {
    "interrupted": "TASK_INTERRUPTED", "failed": "TASK_FAILED",
    "cancelled": "TASK_CANCELLED", "partial": "RESULT_INCOMPLETE",
}
ACTIVE = ("queued", "running")


def warning(item: Dict[str, Any], code: str) -> None:
    codes = item.setdefault("warnings", [])
    if code not in codes:
        codes.append(code)


def read_field(item: Dict[str, Any], name: str) -> Any:
    """Drop only a bad field, keeping other rows readable. Never echo the input."""
    fallback = {} if name in ("config", "stats", "headers", "request_headers", "role_evaluations") else []
    raw = item.pop(name + "_json", None)
    if raw is None:
        return fallback
    try:
        value = json.loads(raw)
        if not isinstance(value, type(fallback)):
            raise ValueError
        if name == "config":
            roles = value.get("roles", [])
            valid = isinstance(roles, list) and all(
                isinstance(r, dict) and isinstance(r.get("name"), str)
                and isinstance(r.get("privilege_level", 0), int) for r in roles
            )
        elif name == "stats":
            valid = all(isinstance(v, (int, float)) and math.isfinite(v) for v in value.values())
        elif name in ("headers", "request_headers"):
            valid = all(isinstance(v, str) for v in value.values())
        elif name == "role_evaluations":
            valid = all(isinstance(k, str) and isinstance(v, dict) for k, v in value.items())
        else:
            valid = all(isinstance(v, str) for v in value)
        if valid:
            # SQLite may contain escaped lone surrogates that JSONResponse cannot encode.
            json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
            return value
    except (ValueError, TypeError, RecursionError, OverflowError):
        pass
    warning(item, "DATA_CORRUPTED")
    return fallback


def scan_record(item: Dict[str, Any]) -> Dict[str, Any]:
    item.pop("owner_pid", None)
    if "config_json" in item:
        item["config"] = role_metadata(read_field(item, "config"))
        item["config_damaged"] = bool(item.get("warnings"))
    item["stats"] = read_field(item, "stats")
    if item.get("warnings") and item["status"] == "completed":
        item["status"] = "partial"
    code = STATUS_CODES.get(item["status"])
    if item["status"] == "partial":
        # Raw counters can include rows with incomplete evidence.
        for key in ("anomalies_found", "needs_review"):
            item["stats"].pop(key, None)
    item["error_code"] = code
    # Raw exception text from older databases may contain secrets.
    item["error"] = MESSAGES.get(code)
    return item


def report_row_state(row, roles, config_damaged=False):
    """Report completeness is separate from the stored HTTP status and assessment."""
    responses = row["responses"]
    assessment = row["assessment"]
    if config_damaged or any(r.get("warnings") for r in responses.values()) or (assessment or {}).get("warnings"):
        warning(row, "DATA_CORRUPTED")
    if row.get("warnings") or not roles or not assessment:
        return "RESULT_INCOMPLETE"
    for role in roles:
        response = responses.get(role["name"])
        if not response or response.get("error") or not response.get("status_code"):
            return "RESULT_INCOMPLETE"
        # A guest may legitimately receive 401. It cannot confirm a signed-in identity.
        if response["status_code"] == 401 and role["privilege_level"] > 0:
            return "RESULT_INCOMPLETE"
    return None
