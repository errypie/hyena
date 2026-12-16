"""Tests for Live Traffic Collector (reverse mitmproxy bridge) and Horizontal IDOR / BOLA engine."""
import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import uvicorn
from fastapi import Cookie, FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from backend import api
from backend.collector import LiveTrafficCollector
from backend.config import AppConfig, LLMConfig, ReplayConfig, RoleConfig, TargetConfig
from backend.rbac_engine import run_scan_pipeline
from backend.reverse_proxy import BuiltinReverseProxyManager
from backend.storage import Storage


class CollectorAndIdorTests(unittest.IsolatedAsyncioTestCase):
    def test_collector_privacy_and_per_role_samples(self):
        coll = LiveTrafficCollector()
        coll.ingest_events(
            [
                {
                    "role": "user",
                    "method": "GET",
                    "url": "https://staging.example.invalid/api/v1/orders/501?secret=FAKE_SECRET_URL",
                    "request_headers": {
                        "Cookie": "sid=FAKE_SECRET_COOKIE_A; theme=dark",
                        "Authorization": "Bearer FAKE_SECRET_JWT_A",
                    },
                    "status_code": 200,
                    "response_content_type": "application/json",
                    "response_preview": '{"id": 501, "owner": "user"}',
                },
                {
                    "role": "user_b",
                    "method": "GET",
                    "url": "https://staging.example.invalid/api/v1/orders/772",
                    "request_headers": {"Cookie": "sid=FAKE_SECRET_COOKIE_B"},
                    "status_code": 200,
                    "response_content_type": "application/json",
                    "response_preview": '{"id": 772, "owner": "user_b"}',
                },
            ]
        )

        pub = coll.public_status()
        self.assertNotIn("FAKE_SECRET", str(pub))
        self.assertEqual(pub["unique_endpoints"], 1)  # both collapse to /api/v1/orders/{int}
        self.assertEqual(pub["roles"]["user"]["cookies_count"], 2)

        snap = coll.export_for_scan()
        ep = snap["endpoints"][0]
        self.assertEqual(ep["normalized_path"], "/api/v1/orders/{int}")
        self.assertIn("501", ep["role_samples"]["user"]["url"])
        self.assertIn("772", ep["role_samples"]["user_b"]["url"])

    def test_collector_api_endpoints(self):
        fresh = LiveTrafficCollector()
        with patch.object(api, "live_collector", fresh):
            client = TestClient(api.app)
            r = client.post(
                "/api/collector/ingest",
                json={
                    "events": [
                        {
                            "role": "admin",
                            "method": "GET",
                            "url": "https://portal.example.invalid/api/v1/admin/stats",
                            "request_headers": {"Cookie": "admin_sid=FAKE_SECRET_99"},
                            "status_code": 200,
                            "response_content_type": "application/json",
                        }
                    ]
                },
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["accepted"], 1)

            st = client.get("/api/collector/status").json()
            self.assertNotIn("FAKE_SECRET_99", str(st))
            self.assertEqual(st["unique_endpoints"], 1)

            client.post("/api/collector/clear")
            self.assertEqual(client.get("/api/collector/status").json()["unique_endpoints"], 0)

    async def test_builtin_reverse_proxy_rewrites_and_records_by_role_port(self):
        import httpx

        upstream = FastAPI()

        @upstream.get("/portal")
        async def portal():
            resp = JSONResponse({"api_link": "http://127.0.0.1:18896/api/v1/orders/501"})
            resp.headers["Set-Cookie"] = "sid=LIVE_ADMIN_COOKIE; Domain=127.0.0.1; Secure; SameSite=None; Path=/"
            return resp

        srv = uvicorn.Server(uvicorn.Config(upstream, host="127.0.0.1", port=18896, log_level="error"))
        th = threading.Thread(target=srv.run, daemon=True)
        th.start()
        await asyncio.sleep(0.35)

        coll = LiveTrafficCollector()
        mgr = BuiltinReverseProxyManager(coll)
        try:
            st = await mgr.start("http://127.0.0.1:18896", role_ports={"admin": 18081, "user": 18082})
            self.assertTrue(st["running"])

            async with httpx.AsyncClient(trust_env=False) as hc:
                r = await hc.get("http://127.0.0.1:18081/portal", headers={"Cookie": "sid=ADMIN_SENT"})
                self.assertEqual(r.status_code, 200)
                # Changing 127.0.0.1 to localhost would change the browser origin.
                self.assertEqual(r.json()["api_link"], "http://127.0.0.1:18081/api/v1/orders/501")
                # Set-Cookie stripped of Domain and Secure!
                sc = r.headers.get("set-cookie", "")
                self.assertNotIn("Domain=", sc)
                self.assertNotIn("Secure", sc)
                self.assertIn("SameSite=Lax", sc)

            snap = coll.export_for_scan()
            self.assertEqual(len(snap["endpoints"]), 1)
            self.assertEqual(snap["endpoints"][0]["sample_url"], "http://127.0.0.1:18896/portal")
            self.assertIn("ADMIN_SENT", snap["roles_auth"]["admin"]["cookie_header"])
        finally:
            await mgr.stop()
            srv.should_exit = True

    async def test_horizontal_idor_detects_real_leak_and_ignores_self_echo_trap(self):
        target = FastAPI()

        ORDERS = {
            501: {"id": 501, "owner": "user_a", "invoice_total": 145000, "address": "Moscow, Lenina 10"},
            772: {"id": 772, "owner": "user_b", "invoice_total": 3200, "address": "Kazan, Baumana 5"},
        }

        def who(sid):
            return {"tok_admin": "admin", "tok_a": "user", "tok_b": "user_b"}.get(sid, "unauth")

        @target.get("/api/v1/orders/{oid}")
        async def get_order(oid: int, sid: str = Cookie(default="")):
            # REAL BOLA / IDOR BUG: checks authentication, but NEVER checks order ownership!
            if who(sid) == "unauth":
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if oid not in ORDERS:
                return JSONResponse({"error": "Not found"}, status_code=404)
            return ORDERS[oid]

        @target.get("/api/v1/me-echo/{uid}")
        async def self_echo_trap(uid: int, sid: str = Cookie(default="")):
            # CLASSIC FALSE-POSITIVE TRAP: ignores {uid} in path and always returns caller's OWN profile!
            role = who(sid)
            if role == "unauth":
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if role == "user":
                return {"uid": 101, "login": "alice", "email": "alice@company.local"}
            if role == "user_b":
                return {"uid": 202, "login": "bob", "email": "bob@company.local"}
            return {"uid": 1, "login": "admin", "email": "admin@company.local"}

        @target.get("/api/v1/docs/{did}")
        async def protected_doc(did: int, sid: str = Cookie(default="")):
            # PROPERLY PROTECTED: only user (tok_a) or admin can read doc 501
            role = who(sid)
            if role == "unauth":
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
            if did == 501 and role not in ("admin", "user"):
                return JSONResponse({"error": "Forbidden"}, status_code=403)
            return {"doc_id": did, "secret_note": "Private contract"}

        server = uvicorn.Server(uvicorn.Config(target, host="127.0.0.1", port=18895, log_level="error"))
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        await asyncio.sleep(0.4)

        try:
            coll = LiveTrafficCollector()
            coll.ingest_events(
                [
                    {"role": "admin", "method": "GET", "url": "http://127.0.0.1:18895/api/v1/orders/501", "request_headers": {"Cookie": "sid=tok_admin"}, "status_code": 200},
                    {"role": "user", "method": "GET", "url": "http://127.0.0.1:18895/api/v1/orders/501", "request_headers": {"Cookie": "sid=tok_a"}, "status_code": 200},
                    {"role": "user_b", "method": "GET", "url": "http://127.0.0.1:18895/api/v1/orders/772", "request_headers": {"Cookie": "sid=tok_b"}, "status_code": 200},
                    {"role": "user", "method": "GET", "url": "http://127.0.0.1:18895/api/v1/me-echo/101", "request_headers": {"Cookie": "sid=tok_a"}, "status_code": 200},
                    {"role": "user_b", "method": "GET", "url": "http://127.0.0.1:18895/api/v1/me-echo/202", "request_headers": {"Cookie": "sid=tok_b"}, "status_code": 200},
                    {"role": "user", "method": "GET", "url": "http://127.0.0.1:18895/api/v1/docs/501", "request_headers": {"Cookie": "sid=tok_a"}, "status_code": 200},
                ]
            )

            with tempfile.TemporaryDirectory() as tmp:
                store = Storage(str(Path(tmp) / "idor.db"))
                cfg = AppConfig(
                    target=TargetConfig(name="IDOR Test", base_url="http://127.0.0.1:18895", seed_paths=[]),
                    roles=[
                        RoleConfig(name="admin", privilege_level=100),
                        RoleConfig(name="user", privilege_level=10),
                        RoleConfig(name="user_b", privilege_level=10),
                        RoleConfig(name="unauth", privilege_level=0),
                    ],
                    replay=ReplayConfig(check_idor=True, requests_per_second=60, concurrency=10),
                    llm=LLMConfig(enabled=False),
                )
                cfg.crawl.enabled = False
                cfg.fuzzing.enabled = False

                store.create_scan("idor1", "IDOR Test", cfg.target.base_url, cfg.model_dump())
                await run_scan_pipeline("idor1", cfg, store, collector_snapshot=coll.export_for_scan())

                matrix = store.get_matrix("idor1")
                self.assertEqual(matrix["scan"]["status"], "completed")
                by_path = {r["normalized_path"]: r["assessment"]["verdict"] for r in matrix["rows"]}

                # 1. Real horizontal IDOR MUST be flagged POTENTIAL_IDOR!
                self.assertEqual(by_path["/api/v1/orders/{int}"], "POTENTIAL_IDOR")
                # 2. Self-echo trap MUST NOT be flagged POTENTIAL_IDOR!
                self.assertNotEqual(by_path["/api/v1/me-echo/{int}"], "POTENTIAL_IDOR")
                # 3. Properly protected doc MUST NOT be flagged POTENTIAL_IDOR!
                self.assertNotEqual(by_path["/api/v1/docs/{int}"], "POTENTIAL_IDOR")
        finally:
            server.should_exit = True
