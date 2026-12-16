import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.report_privacy import MASK, report_command, report_text, report_url
from backend.storage import Storage


class ReportPrivacyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "reports.sqlite"
        self.store = Storage(str(self.path))
        self.config = {
            "roles": [{"name": "example", "privilege_level": 1,
                       "cookies": {"sid": "FAKE_SECRET"}, "headers": {"X-Key": "FAKE_SECRET"}}],
            "llm": {"api_key": "FAKE_SECRET"},
        }
        self.store.create_scan("demo", "Example", "https://example.invalid", self.config)
        self.endpoint = self.store.upsert_endpoint(
            "demo", "GET", "/example", "https://example.invalid/example?token=FAKE_SECRET",
            "fixture", "example", sample_body='{"access_token":"FAKE_SECRET","visible":true}',
        )

    def test_metadata_minimized_on_disk(self):
        with sqlite3.connect(self.path) as db:
            raw = db.execute("SELECT config_json FROM scans").fetchone()[0]
        self.assertEqual(json.loads(raw), {"roles": [{"name": "example", "privilege_level": 1}]})
        self.assertEqual(self.config["llm"]["api_key"], "FAKE_SECRET")

    def test_new_and_legacy_reports(self):
        response = dict(role_name="example", privilege_level=1, status_code=401,
                        body_preview='{"message":"Sign in","data":[{"sessionId":"FAKE_SECRET"}]}',
                        headers={"Set-Cookie": "FAKE_SECRET", "Content-Type": "application/json"},
                        redirect_location="/?key=FAKE_SECRET", curl_command="curl -H 'Cookie: FAKE_SECRET'")
        self.store.save_role_response("demo", self.endpoint, response)
        with sqlite3.connect(self.path) as db:
            saved = db.execute("SELECT * FROM role_responses").fetchone()
            self.assertNotIn("FAKE_SECRET", str(saved))
            # Existing databases must be safe to read without rewriting original records.
            db.execute("UPDATE scans SET config_json = ?", (json.dumps(self.config),))
            db.execute("UPDATE role_responses SET headers_json=?, body_preview=?, curl_command=?",
                       (json.dumps(response["headers"]), response["body_preview"], response["curl_command"]))
        self.assertNotIn("FAKE_SECRET", str(self.store.get_scan("demo")))
        report = self.store.get_matrix("demo")
        self.assertNotIn("FAKE_SECRET", str(report))
        item = report["rows"][0]
        self.assertTrue(json.loads(item["sample_body"])["visible"])
        rr = item["responses"]["example"]
        self.assertEqual(rr["status_code"], 401)
        self.assertEqual(json.loads(rr["body_preview"])["message"], "Sign in")
        self.assertEqual(rr["headers"], {"Content-Type": "application/json"})
        self.assertIsNone(rr["curl_command"])

    def test_partial_or_unstructured_text(self):
        for text in ['{"refresh_token":"FAKE_SECRET', 'Cookie: sid=FAKE_SECRET',
                     'user=someone&password=FAKE_SECRET', 'Bearer FAKE_SECRET']:
            with self.subTest(text=text):
                self.assertEqual(report_text(text), MASK)
        self.assertEqual(report_text("Sign in"), "Sign in")

    def test_urls_and_commands(self):
        self.assertEqual(report_url("https://a:b@example.invalid/a?query=x#secret"), "https://example.invalid/a")
        self.assertEqual(report_url("http://[invalid"), MASK)
        plain = "curl -i -X GET https://example.invalid/"
        self.assertEqual(report_command(plain), plain)
        for extra in ["?key=value", " --data-raw secret", " -H 'Authorization: secret'", " --cert secret"]:
            self.assertIsNone(report_command(plain + extra))
