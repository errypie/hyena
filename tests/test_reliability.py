"""Offline regression tests. No target, credentials or model service needed."""
import asyncio
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import api
from backend.storage import Storage


class StoreFixture:
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "reports.sqlite"
        self.store = Storage(str(self.path))
        self.config = {"roles": [{"name": "example", "privilege_level": 1}]}
        self.create("one")

    def create(self, key, title="Example"):
        self.store.create_scan(key, title, "https://example.invalid", self.config)

    def sql(self, stmt, *args):
        with sqlite3.connect(self.path) as db:
            db.execute(stmt, args)

    def add_row(self, status_code=200):
        key = self.store.upsert_endpoint("one", "GET", "/fixture", "/fixture", "fixture", "example")
        self.store.save_assessment("one", key, {"verdict": "OK_PUBLIC", "severity": "info", "confidence": .5})
        if status_code is not None:
            self.store.save_role_response("one", key, dict(
                role_name="example", privilege_level=1, status_code=status_code,
                body_preview="Example", body_size=7))
        return key


class StorageTests(StoreFixture, unittest.TestCase):
    def test_error_not_exposed_in_log_or_response(self):
        self.store.add_log("one", "arbitrary FAKE_SECRET", "ERROR")
        key = self.add_row()
        self.store.save_role_response("one", key, dict(
            role_name="example", privilege_level=1, error="Exception: FAKE_SECRET"))
        report = self.store.get_matrix("one")
        self.assertNotIn("FAKE_SECRET", str(report))
        self.assertTrue(report["rows"][0]["responses"]["example"]["error"])

    def test_missing_database_does_not_create_empty_file(self):
        self.path.rename(self.path.with_suffix(".offline"))
        with self.assertRaises(sqlite3.Error):
            self.store.list_scans()
        self.assertFalse(self.path.exists())

    def test_bad_stats_isolated_and_not_rewritten(self):
        self.create("two")
        self.store.update_scan("two", stats={"total_endpoints": 23})
        for raw in ('{', '[]', 'null', '{"total_endpoints":{}}', '{"a":NaN}', '{"a":1e999}'):
            with self.subTest(raw=raw):
                self.sql("UPDATE scans SET stats_json=? WHERE id='one'", raw)
                items = {s['id']: s for s in self.store.list_scans()}
                self.assertEqual(items["two"]["stats"]["total_endpoints"], 23)
                self.assertEqual(items["one"]["stats"], {})
                self.assertIn("DATA_CORRUPTED", items["one"]["warnings"])
                with sqlite3.connect(self.path) as db:
                    self.assertEqual(db.execute("SELECT stats_json FROM scans WHERE id='one'").fetchone()[0], raw)

    def test_bad_fields_never_break_matrix(self):
        self.add_row()
        for table, field, raw in (
            ("scans", "config_json", '{"roles":[null]}'),
            ("role_responses", "headers_json", '{"content-type":42}'),
            ("assessments", "deterministic_flags_json", "not-json"),
            ("assessments", "affected_roles_json", '[{}]'),
            ("endpoints", "tags_json", '[null]'),
            ("endpoints", "discovered_by_roles_json", '{}'),
        ):
            with self.subTest(field=field):
                with sqlite3.connect(self.path) as db:
                    previous = db.execute(f"SELECT {field} FROM {table}").fetchone()[0]
                self.sql(f"UPDATE {table} SET {field}=?", raw)
                report = self.store.get_matrix("one")
                self.assertIn("DATA_CORRUPTED", report["scan"]["warnings"])
                row = report["rows"][0]
                self.assertEqual(row["result_code"], "RESULT_INCOMPLETE")
                self.assertEqual(row["responses"]["example"]["status_code"], 200)
                self.sql(f"UPDATE {table} SET {field}=?", previous)

    def test_completed_clears_previous_error(self):
        self.add_row()
        self.store.update_scan("one", error="old")
        self.store.update_scan("one", status="completed", error=None)
        self.store.finish_active("one", "failed")
        self.assertEqual(self.store.get_scan("one")["status"], "completed")
        self.assertIsNone(self.store.get_scan("one")["error"])
        with sqlite3.connect(self.path) as db:
            self.assertIsNone(db.execute("SELECT error FROM scans").fetchone()[0])

    def test_missing_data_is_partial(self):
        self.add_row(None)
        self.store.update_scan("one", status="completed")
        self.assertEqual(self.store.list_scans()[0]["status"], "partial")
        self.assertEqual(self.store.get_scan("one")["error_code"], "RESULT_INCOMPLETE")

    def test_recovery_is_idempotent_and_preserves_live_owner(self):
        self.create("old")
        self.create("dead")
        self.sql("UPDATE scans SET owner_pid=NULL WHERE id='old'")
        self.sql("UPDATE scans SET owner_pid=?,status='running' WHERE id='dead'", os.getpid()+100)
        with patch("backend.storage.os.kill", side_effect=lambda pid, _: None if pid == os.getpid() else self.dead()):
            self.assertEqual(self.store.recover_interrupted(), 2)
            self.assertEqual(self.store.recover_interrupted(), 0)
        self.assertEqual(self.store.get_scan("one")["status"], "queued")
        self.assertEqual(self.store.get_scan("old")["error_code"], "TASK_INTERRUPTED")
        self.assertEqual(self.store.get_scan("dead")["status"], "interrupted")

    @staticmethod
    def dead():
        raise ProcessLookupError

    def test_old_schema_migration(self):
        legacy = self.path.parent / "legacy.sqlite"
        with sqlite3.connect(legacy) as db:
            db.execute("CREATE TABLE scans (id TEXT PRIMARY KEY, created_at TEXT)")
        Storage(str(legacy))
        Storage(str(legacy))
        with sqlite3.connect(legacy) as db:
            columns = [row[1] for row in db.execute("PRAGMA table_info(scans)")]
        self.assertEqual(columns.count("owner_pid"), 1)


class ApiTests(StoreFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        storage_patch = patch.object(api, "storage", self.store)
        storage_patch.start()
        self.addCleanup(storage_patch.stop)
        self.client = TestClient(api.app, raise_server_exceptions=False)
        self.addCleanup(self.client.close)

    def test_health_live_and_unavailable(self):
        self.assertEqual(self.client.get("/api/health").json()["database"], "ok")
        self.path.rename(self.path.with_suffix(".offline"))
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.json()["code"], "DATABASE_UNAVAILABLE")
        self.assertFalse(self.path.exists())

    def test_paginated_search_with_ties(self):
        self.create("two", "Пример 1")
        self.create("three", "ПРИМЕР 2")
        self.sql("UPDATE scans SET created_at='2026-01-01'")
        first, second = [self.client.get("/api/scans", params={"q": "пример", "limit": 1, "offset": i}).json()
                         for i in range(2)]
        self.assertEqual(first["total"], 2)
        self.assertEqual([x["scans"][0]["id"] for x in (first, second)], ["two", "three"])
        self.assertEqual(len(self.client.get("/api/scans").json()["scans"]), 3)
        self.assertEqual(self.client.get("/api/scans?limit=0").status_code, 422)

    def test_safe_errors(self):
        for url, data in [("/api/scans", {"config_yaml": "{FAKE_SECRET"}),
                          ("/api/har/inspect", {"har_json": {"FAKE_SECRET": 1}})]:
            res = self.client.post(url, json=data)
            self.assertEqual(res.json()["code"], "CONFIG_INVALID")
            self.assertNotIn("FAKE_SECRET", res.text)
        self.assertEqual(self.client.get("/api/scans/missing/matrix").json()["code"], "NOT_FOUND")
        with patch.object(self.store, "history", side_effect=ValueError("FAKE_SECRET")):
            res = self.client.get("/api/scans")
            self.assertEqual(res.json()["code"], "INTERNAL_ERROR")
            self.assertNotIn("FAKE_SECRET", res.text)

    def test_decision_write_failure(self):
        with patch.object(self.store, "set_human_decision", side_effect=sqlite3.OperationalError("FAKE_SECRET")):
            res = self.client.post("/api/scans/one/decisions", json={
                "method": "GET", "normalized_path": "/fixture", "decision": "ignore"})
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.json()["code"], "SAVE_FAILED")
        self.assertNotIn("FAKE_SECRET", res.text)

    def test_incomplete_report_keeps_original_http_status(self):
        self.add_row(401)
        self.store.update_scan("one", status="completed")
        for path in ("matrix", "export?format=json"):
            data = self.client.get("/api/scans/one/" + path).json()
            self.assertEqual(data["scan"]["status"], "partial")
            self.assertEqual(data["rows"][0]["responses"]["example"]["status_code"], 401)
            self.assertEqual(data["rows"][0]["result_code"], "RESULT_INCOMPLETE")
        markdown = self.client.get("/api/scans/one/export").text
        self.assertIn("RESULT_INCOMPLETE", markdown)
        self.assertNotIn("OK_PUBLIC", markdown)

    def test_probe_hides_exception(self):
        with patch.object(api.LLMAgentSuite, "initialize", side_effect=ValueError("FAKE_SECRET")):
            res = self.client.get("/api/llm/probe")
        self.assertFalse(res.json()["ready"])
        self.assertEqual(res.json()["code"], "SERVICE_UNAVAILABLE")
        self.assertNotIn("FAKE_SECRET", res.text)


class TaskTests(StoreFixture, unittest.IsolatedAsyncioTestCase):
    def register(self, coro):
        task = asyncio.create_task(coro)
        api._running_tasks["one"] = task
        task.add_done_callback(lambda done: api.task_done("one", done, self.store))
        return task

    async def test_cancel_before_first_step(self):
        task = self.register(asyncio.sleep(60))
        self.assertEqual((await api.cancel_scan("one")).status_code, 202)
        await asyncio.gather(task, return_exceptions=True)
        self.assertEqual(self.store.get_scan("one")["status"], "cancelled")
        self.assertNotIn("one", api._running_tasks)

    async def test_finish_while_offline(self):
        with patch.object(api, "storage", self.store), patch.object(api, "_pending_finishes", {}):
            task = self.register(asyncio.sleep(60))
            offline = self.path.with_suffix(".offline")
            self.path.rename(offline)
            await api.cancel_scan("one")
            await asyncio.gather(task, return_exceptions=True)
            self.assertEqual(api._pending_finishes, {"one": "cancelled"})
            offline.rename(self.path)
            self.assertEqual(api.get_store().get_scan("one")["status"], "cancelled")
            self.assertFalse(api._pending_finishes)

    async def test_shutdown(self):
        with patch.object(api, "storage", self.store):
            async with api.lifespan(api.app):
                self.register(asyncio.sleep(60))
                await asyncio.sleep(0)
        self.assertEqual(self.store.get_scan("one")["status"], "interrupted")
        self.assertFalse(api._running_tasks)

    async def test_escaped_exception(self):
        async def fail():
            raise RuntimeError("FAKE_SECRET")
        await asyncio.gather(self.register(fail()), return_exceptions=True)
        saved = self.store.get_scan("one")
        self.assertEqual(saved["status"], "failed")
        self.assertNotIn("FAKE_SECRET", str(saved))
