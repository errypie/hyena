#!/usr/bin/env python3
"""
CLI-запуск фонового сканирования RBAC-Atlas без UI (удобно для cron / CI / headless-сервера).

Пример:
    python3 run_scan.py --config config.demo.yaml
    python3 run_scan.py --config config.my-staging.yaml --export report.md
"""
import argparse
import asyncio
import uuid
from pathlib import Path

from backend.config import load_config
from backend.rbac_engine import run_scan_pipeline
from backend.storage import Storage


async def main() -> None:
    parser = argparse.ArgumentParser(description="Hyena CLI Scanner (Stage 1 MVP)")
    parser.add_argument("--config", "-c", required=True, help="Путь к YAML-конфигу")
    parser.add_argument("--db", default="data/hyena.db", help="Путь к SQLite БД")
    args = parser.parse_args()

    cfg = load_config(args.config)
    storage = Storage(args.db)
    scan_id = uuid.uuid4().hex[:12]
    storage.create_scan(scan_id, cfg.target.name, cfg.target.base_url, cfg.model_dump())

    print(f"[*] Запуск сканирования {scan_id} -> {cfg.target.base_url}")
    await run_scan_pipeline(scan_id, cfg, storage)

    matrix = storage.get_matrix(scan_id)
    scan = matrix["scan"]
    print(f"\n[*] Статус: {scan['status']} | Статистика: {scan['stats']}")
    print("\n=== Найденные аномалии и точки ревью ===")
    for row in matrix["rows"]:
        a = row.get("assessment") or {}
        verdict = a.get("verdict", "")
        if verdict in ("VULNERABLE_BFLA", "VULNERABLE_UNAUTH", "POTENTIAL_IDOR", "SUSPICIOUS_REVIEW"):
            statuses = ", ".join(
                f"{r}:{row['responses'][r].get('status_code')}"
                for r in row["responses"]
            )
            print(
                f"  [{verdict}] ({a.get('severity', '').upper()}, {int(float(a.get('confidence', 0))*100)}%) "
                f"{row['method']} {row['normalized_path']} | {statuses}"
            )
            print(f"      -> {a.get('llm_explanation', '')}")
    print(f"\n[*] Подробная матрица доступна в Web UI (scan_id={scan_id}): uvicorn backend.api:app --port 8000")


if __name__ == "__main__":
    asyncio.run(main())
