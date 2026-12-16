"""Tests for cookie immutability, logout guard, per-role request transcripts, soft-404, and Qwen Serve (:4170) SSE integration."""
import asyncio
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from backend.config import AppConfig, LLMConfig, RoleConfig, TargetConfig
from backend.http_client import RoleHttpClientPool
from backend.llm_agents import LLMAgentSuite
from backend.normalizer import format_readable_body
from backend.rbac_engine import evaluate_deterministic
from backend.report_privacy import MASK
from backend.storage import Storage


class SessionAndTranscriptTests(unittest.IsolatedAsyncioTestCase):
    async def test_cookie_pinned_against_set_cookie_mutation_and_logout_blocked(self):
        received_cookies = []
        logout_hit = []

        target = FastAPI()

        @target.get("/step1")
        async def step1(req: Request):
            received_cookies.append(req.headers.get("cookie", ""))
            # Server tries to overwrite/clear the session cookie via Set-Cookie!
            resp = JSONResponse({"ok": True})
            resp.set_cookie("PLATFORM_SESSION", "CORRUPTED_GUEST_SESSION")
            return resp

        @target.get("/step2")
        async def step2(req: Request):
            received_cookies.append(req.headers.get("cookie", ""))
            return JSONResponse({"ok": True})

        @target.get("/api/auth/logout")
        async def logout():
            logout_hit.append(True)
            return JSONResponse({"logged_out": True})

        server = uvicorn.Server(uvicorn.Config(target, host="127.0.0.1", port=18891, log_level="error"))
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        await asyncio.sleep(0.4)

        try:
            cfg = AppConfig(
                target=TargetConfig(base_url="http://127.0.0.1:18891"),
                roles=[
                    RoleConfig(
                        name="admin",
                        privilege_level=100,
                        cookies="Cookie: dtCookie=v_4_srv; PLATFORM_SESSION=GOOD_ADMIN_TOKEN==",
                    )
                ],
            )
            pool = RoleHttpClientPool(cfg)
            try:
                r1 = await pool.request("admin", "GET", "http://127.0.0.1:18891/step1")
                r2 = await pool.request("admin", "GET", "http://127.0.0.1:18891/step2")
                r_logout = await pool.request("admin", "GET", "http://127.0.0.1:18891/api/auth/logout")

                self.assertEqual(r1["status_code"], 200)
                self.assertEqual(r2["status_code"], 200)
                # Set-Cookie from /step1 MUST NOT overwrite the pinned Cookie header on /step2!
                self.assertEqual(received_cookies[0], "dtCookie=v_4_srv; PLATFORM_SESSION=GOOD_ADMIN_TOKEN==")
                self.assertEqual(received_cookies[1], "dtCookie=v_4_srv; PLATFORM_SESSION=GOOD_ADMIN_TOKEN==")
                # Logout URL MUST be blocked centrally so sessions never get revoked!
                self.assertFalse(logout_hit)
                self.assertIsNotNone(r_logout["error"])
                # Per-role request transcript recorded
                self.assertEqual(r1["request_method"], "GET")
                self.assertIn("Cookie", r1["request_headers"])
            finally:
                await pool.close()
        finally:
            server.should_exit = True

    def test_per_role_request_privacy_and_effective_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Storage(str(Path(tmp) / "test.db"))
            store.create_scan("s1", "Demo", "https://example.invalid", {"roles": [{"name": "admin", "privilege_level": 100}]})
            ep_id = store.upsert_endpoint("s1", "POST", "/api/test", "https://example.invalid/api/test", "har", "admin")
            store.save_role_response(
                "s1",
                ep_id,
                {
                    "role_name": "admin",
                    "privilege_level": 100,
                    "status_code": 200,
                    "effective_status": 404,
                    "effective_meaning": "Мягкий 404 (Страница не найдена)",
                    "body_size": 40,
                    "body_preview": "<html><h1>404 Страница не найдена</h1></html>",
                    "request_method": "POST",
                    "request_url": "https://example.invalid/api/test?secret=FAKE_SECRET",
                    "request_headers": {
                        "Cookie": "dtCookie=FAKE_SECRET_1; PLATFORM_SESSION=FAKE_SECRET_2",
                        "Authorization": "Bearer FAKE_SECRET_3",
                        "Accept": "application/json",
                    },
                    "request_body": '{"query":"hello","token":"FAKE_SECRET_4"}',
                },
            )
            store.save_assessment(
                "s1",
                ep_id,
                {
                    "verdict": "OK_NOT_FOUND",
                    "severity": "info",
                    "confidence": 0.95,
                    "user_hint": "Реальный код 404, страница не существует.",
                    "role_evaluations": {"admin": {"effective_status": 404, "meaning": "Мягкий 404"}},
                    "analyzed_by": "llm:qwen-serve",
                },
            )
            matrix = store.get_matrix("s1")
            self.assertNotIn("FAKE_SECRET", str(matrix))
            rr = matrix["rows"][0]["responses"]["admin"]
            self.assertEqual(rr["effective_status"], 404)
            self.assertEqual(rr["request_headers"]["Cookie"], f"dtCookie={MASK}; PLATFORM_SESSION={MASK}")
            self.assertEqual(rr["request_headers"]["Authorization"], f"Bearer {MASK}")
            self.assertEqual(rr["request_headers"]["Accept"], "application/json")
            self.assertEqual(matrix["rows"][0]["assessment"]["user_hint"], "Реальный код 404, страница не существует.")

    def test_soft_404_classified_as_ok_not_found(self):
        roles = [
            RoleConfig(name="admin", privilege_level=100),
            RoleConfig(name="user", privilege_level=10),
        ]
        resps = {
            "admin": {"role_name": "admin", "status_code": 200, "body_size": 120, "body_preview": "<html><title>404</title>Страница не найдена</html>"},
            "user": {"role_name": "user", "status_code": 200, "body_size": 120, "body_preview": "<html><title>404</title>Страница не найдена</html>"},
        }
        assessment, _ = evaluate_deterministic(
            {"method": "GET", "normalized_path": "/api/nonexistent", "discovered_by_roles": ["fuzz"]},
            roles,
            resps,
        )
        self.assertEqual(assessment["verdict"], "OK_NOT_FOUND")
        self.assertEqual(assessment["role_evaluations"]["admin"]["effective_status"], 404)
        self.assertEqual(assessment["role_evaluations"]["user"]["effective_status"], 404)

    def test_webpack_inline_html_stripped_to_readable_digest_and_stable_hash(self):
        # Simulate a 30KB inline Webpack CSS/JS bundle in <head> before <body> (exact screenshot scenario!)
        webpack_noise_1 = '(()=>{var t={5223(t,e,r){"use strict";s.push([t.id,".cls{color:#000}"])}};var nonce="dt_111";const msg="Страница не найдена";})();' * 80
        webpack_noise_2 = '(()=>{var t={5223(t,e,r){"use strict";s.push([t.id,".cls{color:#000}"])}};var nonce="dt_999_diff";const msg="Страница не найдена";})();' * 80
        html1 = f"<!doctype html><html><head><title>Ошибка 404</title><script>{webpack_noise_1}</script></head><body><h1>404</h1><p>Запрашиваемый раздел отсутствует</p></body></html>"
        html2 = f"<!doctype html><html><head><title>Ошибка 404</title><script>{webpack_noise_2}</script></head><body><h1>404</h1><p>Запрашиваемый раздел отсутствует</p></body></html>"

        preview1, hash1 = format_readable_body(html1.encode("utf-8"), html1, "text/html; charset=utf-8")
        preview2, hash2 = format_readable_body(html2.encode("utf-8"), html2, "text/html; charset=utf-8")

        # Minified Webpack noise must NOT appear in preview
        self.assertNotIn("5223(t,e,r)", preview1)
        # Actual page title, headings, visible text & inline Russian error message MUST appear
        self.assertIn("Ошибка 404", preview1)
        self.assertIn("Запрашиваемый раздел отсутствует", preview1)
        self.assertIn("Страница не найдена", preview1)
        # Dynamic script nonces must NOT alter structural hash!
        self.assertEqual(hash1, hash2)


class QwenServeProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_qwen_serve_sse_session_and_priority(self):
        deleted_sessions = []
        mock_qwen = FastAPI()

        @mock_qwen.get("/health")
        async def health():
            return {"status": "ok"}

        @mock_qwen.get("/capabilities")
        async def caps():
            return {"mode": "http-bridge", "features": ["session_create", "prompt", "events"]}

        @mock_qwen.post("/session")
        async def create_session():
            return {"sessionId": "qs-test-1"}

        @mock_qwen.post("/session/{sid}/prompt")
        async def send_prompt(sid: str):
            return JSONResponse({"promptId": "p-1", "lastEventId": 0}, status_code=202)

        @mock_qwen.get("/session/{sid}/events")
        async def events(sid: str):
            reply = json.dumps(
                {
                    "verdict": "OK_NOT_FOUND",
                    "severity": "info",
                    "confidence": 0.96,
                    "expected_min_role": "admin",
                    "affected_roles": [],
                    "role_evaluations": {
                        "admin": {"effective_status": 404, "meaning": "SPA 404 Страница не найдена", "is_auth_failure": False},
                        "user": {"effective_status": 404, "meaning": "SPA 404 Страница не найдена", "is_auth_failure": False},
                    },
                    "user_hint": "Ложный 200 OK — в теле HTML-заглушка 404.",
                    "explanation": "Обе роли получили страницу 404 со статусом 200.",
                    "evidence": "Текст 'Страница не найдена'",
                },
                ensure_ascii=False,
            )

            async def gen():
                ev1 = json.dumps({"type": "session_update", "data": {"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": reply}}}}, ensure_ascii=False)
                ev2 = json.dumps({"type": "turn_complete", "promptId": "p-1"})
                yield f"id: 1\nevent: session_update\ndata: {ev1}\n\n"
                yield f"id: 2\nevent: turn_complete\ndata: {ev2}\n\n"

            return StreamingResponse(gen(), media_type="text/event-stream")

        @mock_qwen.delete("/session/{sid}")
        async def delete_session(sid: str):
            deleted_sessions.append(sid)
            return {"closed": True}

        server = uvicorn.Server(uvicorn.Config(mock_qwen, host="127.0.0.1", port=14170, log_level="error"))
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        await asyncio.sleep(0.4)

        try:
            suite = LLMAgentSuite(
                LLMConfig(
                    enabled=True,
                    provider="auto",
                    qwen_serve_url="http://127.0.0.1:14170",
                    base_url="http://127.0.0.1:19998/proxy/v1",  # offline GigaCode
                )
            )
            info = await suite.initialize()
            self.assertTrue(info["ready"])
            self.assertEqual(info["provider"], "qwen_serve")

            res = await suite.analyze_rbac_diff(
                {"method": "GET", "normalized_path": "/ghost", "sample_url": "http://x/ghost", "discovery_source": "fuzz", "discovered_by_roles": ["admin"], "tags": []},
                [
                    {"role_name": "admin", "privilege_level": 100, "status_code": 200, "body_preview": "Страница не найдена"},
                    {"role_name": "user", "privilege_level": 10, "status_code": 200, "body_preview": "Страница не найдена"},
                ],
                [],
            )
            self.assertIsNotNone(res)
            self.assertEqual(res["verdict"], "OK_NOT_FOUND")
            self.assertEqual(res["role_evaluations"]["admin"]["effective_status"], 404)
            self.assertIn("404", res["user_hint"])

            await suite.close()
            self.assertIn("qs-test-1", deleted_sessions)
        finally:
            server.should_exit = True
