"""Offline acceptance tests for backend/mitm_manager.py and mitm_addon/hyena_forward_bridge.py."""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import api
from backend.collector import LiveTrafficCollector
from backend.mitm_manager import MitmManager
from mitm_addon import hyena_forward_bridge as bridge


def _free_ports(count: int = 2):
    sockets = []
    ports = []
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        sockets.append(s)
    for s in sockets:
        s.close()
    return ports


def _write_executable(path: Path, code: str) -> Path:
    script = f"#!{sys.executable}\n" + textwrap.dedent(code).lstrip()
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def _sample_flow(
    *,
    host: str = "kalita-ift.delta.sbrf.ru",
    path: str = "/main/api/v1/deals/42",
    method: str = "GET",
    req_headers=None,
    req_body: bytes = b"",
    status_code: int = 200,
    resp_ct: str = "application/json",
    resp_body: bytes = b'{"id": 42, "status": "ok"}',
):
    headers = dict(req_headers or {})
    req = SimpleNamespace(
        scheme="https",
        pretty_host=host,
        port=443,
        path=path,
        method=method,
        headers=headers,
        raw_content=req_body,
        pretty_url=f"https://{host}{path}",
    )
    resp = SimpleNamespace(
        status_code=status_code,
        headers={"content-type": resp_ct} if resp_ct else {},
        raw_content=resp_body,
    )
    return SimpleNamespace(request=req, response=resp)


class ForwardBridgeTests(unittest.TestCase):
    def test_host_filter_static_skip_js_keep_and_collector_contract(self):
        allowed = bridge.parse_forward_hosts("kalita-ift.delta.sbrf.ru, extra.delta.sbrf.ru")

        # 1. Чужой SSO-хост отсекается при заданном HYENA_FORWARD_HOSTS
        sso_flow = _sample_flow(host="idp02.auth-alpha-ift.delta.sbrf.ru", path="/auth/realms/sso")
        self.assertIsNone(bridge.build_event(sso_flow, role="admin", allowed_hosts=allowed))

        # 2. Пустой фильтр пропускает все хосты
        self.assertIsNotNone(bridge.build_event(sso_flow, role="admin", allowed_hosts=set()))

        # 3. Статика отсекается даже с query-строкой, а .js-чанки проходят в коллектор!
        for ext in (".css", ".png", ".woff2", ".svg", ".pdf", ".zip", ".map"):
            st_flow = _sample_flow(path=f"/assets/app{ext}?v=123")
            self.assertIsNone(bridge.build_event(st_flow, role="admin", allowed_hosts=allowed))

        js_flow = _sample_flow(
            path="/static/chunk-admin.js?hash=abcd",
            resp_ct="application/javascript",
            resp_body=b'fetch("/api/v2/internal/audit-log")',
        )
        js_ev = bridge.build_event(js_flow, role="admin", allowed_hosts=allowed)
        self.assertIsNotNone(js_ev)

        # 4. Тело запроса (<64 КБ) и превью ответа (обрезка до 12 000 символов)
        long_resp = ('{"data":"' + ("A" * 15_000) + '"}').encode("utf-8")
        api_flow = _sample_flow(
            host="KALITA-IFT.DELTA.SBRF.RU",
            path="/api/v1/orders/901",
            method="POST",
            req_headers={
                "cookie": "SESSION=FAKE_SECRET_COOKIE_123",
                "x-csrf-token": "FAKE_SECRET_CSRF",
                "content-type": "application/json",
            },
            req_body=b'{"amount": 500}',
            resp_ct="application/json; charset=utf-8",
            resp_body=long_resp,
        )
        api_ev = bridge.build_event(api_flow, role="admin", allowed_hosts=allowed)
        self.assertIsNotNone(api_ev)
        self.assertEqual(api_ev["role"], "admin")
        self.assertEqual(api_ev["method"], "POST")
        self.assertEqual(api_ev["request_body"], '{"amount": 500}')
        self.assertEqual(len(api_ev["response_preview"]), 12_000)

        # Проверяем контракт с LiveTrafficCollector + маскирование кук в public_status()
        coll = LiveTrafficCollector()
        accepted = coll.ingest_events([js_ev, api_ev], explicit_role="admin")
        self.assertEqual(accepted, 1)  # api_ev засчитан как live-event, а js_ev извлёк скрытый роут
        pub = coll.public_status()
        self.assertNotIn("FAKE_SECRET", str(pub))
        self.assertEqual(pub["roles"]["admin"]["cookies_count"], 1)
        snap = coll.export_for_scan()
        paths = {e["normalized_path"] for e in snap["endpoints"]}
        self.assertIn("/api/v1/orders/{int}", paths)
        self.assertIn("/api/v2/internal/audit-log", paths)

    def test_hook_swallows_unexpected_errors(self):
        bridge.response(None)
        bridge.response(SimpleNamespace(request=None, response=None))

        class BrokenFlow:
            @property
            def request(self):
                raise RuntimeError("boom")

        # Не должно выбрасывать исключений наружу
        bridge.response(BrokenFlow())


class MitmManagerAndApiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_dir = Path(tmp.name)
        self.collector = LiveTrafficCollector()

        self.nssdb_dir = self.tmp_dir / "nssdb"
        self.ca_cert = self.tmp_dir / "mitmproxy-ca-cert.pem"
        self.ca_cert.write_text("-----BEGIN CERTIFICATE-----\nFAKE_CA\n-----END CERTIFICATE-----\n", encoding="utf-8")

        self.fake_certutil = _write_executable(
            self.tmp_dir / "fake-certutil",
            """
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            db_arg = args[args.index("-d") + 1]
            db_dir = Path(db_arg.replace("sql:", "", 1))
            store = db_dir / "trusted.txt"

            if "-N" in args:
                db_dir.mkdir(parents=True, exist_ok=True)
                (db_dir / "cert9.db").write_text("ok", encoding="utf-8")
                sys.exit(0)
            if "-A" in args:
                nick = args[args.index("-n") + 1]
                trust = args[args.index("-t") + 1]
                db_dir.mkdir(parents=True, exist_ok=True)
                entries = store.read_text(encoding="utf-8").splitlines() if store.exists() else []
                entries.append(f"{nick} {trust}")
                store.write_text("\\n".join(entries) + "\\n", encoding="utf-8")
                sys.exit(0)
            if "-D" in args:
                nick = args[args.index("-n") + 1]
                if not store.exists():
                    sys.exit(255)
                entries = [e for e in store.read_text(encoding="utf-8").splitlines() if not e.startswith(nick + " ")]
                store.write_text("\\n".join(entries) + ("\\n" if entries else ""), encoding="utf-8")
                sys.exit(0)
            if "-L" in args:
                entries = store.read_text(encoding="utf-8").splitlines() if store.exists() else []
                if "-n" in args:
                    nick = args[args.index("-n") + 1]
                    matched = [e for e in entries if e.startswith(nick + " ")]
                    if not matched:
                        sys.exit(255)
                    print("\\n".join(matched))
                    sys.exit(0)
                for e in entries:
                    print(e)
                sys.exit(0)
            sys.exit(1)
            """,
        )

        self.mitm_state_file = self.tmp_dir / "mitm_spawned.json"
        self.fake_mitmweb = _write_executable(
            self.tmp_dir / "fake-mitmweb",
            f"""
            import json, os, signal, socket, sys, time

            args = sys.argv[1:]
            host = args[args.index("--listen-host") + 1]
            p_port = int(args[args.index("--listen-port") + 1])
            w_port = int(args[args.index("--web-port") + 1])

            s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s1.bind((host, p_port))
            s1.listen(5)

            s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s2.bind((host, w_port))
            s2.listen(5)

            print(f"Web server listening at http://127.0.0.1:{{w_port}}/?token=tok_mitm_ui_998877", flush=True)

            with open({str(self.mitm_state_file)!r}, "w", encoding="utf-8") as fh:
                json.dump({{
                    "args": args,
                    "HYENA_URL": os.environ.get("HYENA_URL"),
                    "HYENA_ROLE": os.environ.get("HYENA_ROLE"),
                    "HYENA_FORWARD_HOSTS": os.environ.get("HYENA_FORWARD_HOSTS"),
                }}, fh)

            stop = False
            def _handle(_sig, _frm):
                global stop
                stop = True
            signal.signal(signal.SIGTERM, _handle)
            signal.signal(signal.SIGINT, _handle)

            while not stop:
                time.sleep(0.1)
            s1.close()
            s2.close()
            sys.exit(0)
            """,
        )

        self.browser_record_file = self.tmp_dir / "browser_args.json"
        self.fake_browser = _write_executable(
            self.tmp_dir / "sberbrowser-browser",
            f"""
            import json, os, signal, sys, time

            with open({str(self.browser_record_file)!r}, "w", encoding="utf-8") as fh:
                json.dump({{"pid": os.getpid(), "args": sys.argv[1:]}}, fh)

            stop = False
            def _handle(_sig, _frm):
                global stop
                stop = True
            signal.signal(signal.SIGTERM, _handle)
            while not stop:
                time.sleep(0.1)
            sys.exit(0)
            """,
        )

        self.pid_file = self.tmp_dir / "hyena-mitm.pid"
        self.settings_file = self.tmp_dir / "mitm_settings.json"
        self.manager = MitmManager(
            self.collector,
            pid_file=self.pid_file,
            log_dir=self.tmp_dir,
            settings_file=self.settings_file,
            nssdb_dir=self.nssdb_dir,
            ca_cert_path=self.ca_cert,
            certutil_bin=str(self.fake_certutil),
            startup_timeout_s=4.0,
        )
        self.patch_mgr = patch.object(api, "mitm_manager", self.manager)
        self.patch_coll = patch.object(api, "live_collector", self.collector)
        self.patch_mgr.start()
        self.patch_coll.start()
        self.addCleanup(self.patch_mgr.stop)
        self.addCleanup(self.patch_coll.stop)

        self.client_ctx = TestClient(api.app, raise_server_exceptions=False)
        self.client = self.client_ctx.__enter__()
        self.addCleanup(self._teardown_client)

    def _teardown_client(self):
        self._cleanup_processes()
        self.client_ctx.__exit__(None, None, None)

    def _cleanup_processes(self):
        try:
            self.client.post("/api/mitm/stop", json={"stop_browser": True})
        except Exception:
            pass

    def test_legacy_files_and_endpoints_removed(self):
        repo_root = Path(__file__).resolve().parent.parent
        for deleted_rel in (
            "backend/reverse_proxy.py",
            "backend/proxy_redirects.py",
            "backend/redirect_notice.py",
            "mitm_addon/hyena_reverse_bridge.py",
            "crawler-node/record_session.mjs",
        ):
            self.assertFalse((repo_root / deleted_rel).exists(), f"File must be removed: {deleted_rel}")

        for method, path in (
            ("GET", "/api/collector/proxy/status"),
            ("POST", "/api/collector/proxy/start"),
            ("POST", "/api/collector/proxy/stop"),
            ("POST", "/api/collector/browser-record"),
        ):
            res = self.client.request(method, path, json={})
            self.assertEqual(res.status_code, 404, f"{method} {path} should return 404")

    def test_validation_hardening_returns_400(self):
        p_port, w_port = _free_ports(2)
        base = {
            "proxy_port": p_port,
            "web_port": w_port,
            "mitmweb_bin": str(self.fake_mitmweb),
        }
        # Запрет биндинга вне 127.0.0.1
        r_host = self.client.post("/api/mitm/start", json={**base, "listen_host": "0.0.0.0"})
        self.assertEqual(r_host.status_code, 400)
        self.assertEqual(r_host.json()["code"], "MITM_INVALID_HOST")

        # Запрет привилегированных портов и порта 8000
        for bad_port in (80, 8000, w_port):
            r_port = self.client.post("/api/mitm/start", json={**base, "proxy_port": bad_port})
            self.assertEqual(r_port.status_code, 400)
            self.assertEqual(r_port.json()["code"], "MITM_INVALID_PORT")

        # Запрет внешнего HYENA_URL
        r_url = self.client.post("/api/mitm/start", json={**base, "hyena_url": "https://evil.example.invalid"})
        self.assertEqual(r_url.status_code, 400)
        self.assertEqual(r_url.json()["code"], "MITM_INVALID_HYENA_URL")

    def test_mitm_lifecycle_409_pid_persistence_and_stop(self):
        p_port, w_port = _free_ports(2)
        payload = {
            "proxy_port": p_port,
            "web_port": w_port,
            "listen_host": "127.0.0.1",
            "ssl_insecure": True,
            "forward_hosts": ["kalita-ift.delta.sbrf.ru"],
            "role": "admin",
            "mitmweb_bin": str(self.fake_mitmweb),
        }

        r_start = self.client.post("/api/mitm/start", json=payload)
        self.assertEqual(r_start.status_code, 200, r_start.text)
        body = r_start.json()
        self.assertTrue(body["mitmweb"]["running"])
        self.assertEqual(body["mitmweb"]["proxy_port"], p_port)
        self.assertEqual(body["mitmweb"]["listen_host"], "127.0.0.1")
        self.assertTrue(body["mitmweb"]["web_token_present"])
        self.assertEqual(body["mitmweb"]["web_url"], f"http://127.0.0.1:{w_port}/?token=tok_mitm_ui_998877")
        self.assertTrue(self.pid_file.is_file())

        spawned = json.loads(self.mitm_state_file.read_text(encoding="utf-8"))
        self.assertIn("--ssl-insecure", spawned["args"])
        self.assertEqual(spawned["HYENA_ROLE"], "admin")
        self.assertEqual(spawned["HYENA_FORWARD_HOSTS"], "kalita-ift.delta.sbrf.ru")

        # Повторный start при живом прокси -> 409
        r_dup = self.client.post("/api/mitm/start", json=payload)
        self.assertEqual(r_dup.status_code, 409)
        self.assertEqual(r_dup.json()["code"], "MITM_ALREADY_RUNNING")

        # Переживание перезапуска самого Hyena через pid-файл
        restarted_mgr = MitmManager(
            self.collector,
            pid_file=self.pid_file,
            log_dir=self.tmp_dir,
            nssdb_dir=self.nssdb_dir,
            ca_cert_path=self.ca_cert,
            certutil_bin=str(self.fake_certutil),
        )
        with patch.object(api, "mitm_manager", restarted_mgr):
            st = self.client.get("/api/mitm/status").json()
            self.assertTrue(st["mitmweb"]["running"])
            self.assertEqual(st["mitmweb"]["pid"], body["mitmweb"]["pid"])
            self.assertEqual(st["mitmweb"]["web_url"], f"http://127.0.0.1:{w_port}/?token=tok_mitm_ui_998877")

        # Остановка освобождает порты и удаляет pid-файл
        r_stop = self.client.post("/api/mitm/stop", json={"stop_browser": False})
        self.assertEqual(r_stop.status_code, 200)
        self.assertFalse(r_stop.json()["mitmweb"]["running"])
        self.assertFalse(self.pid_file.exists())

    def test_startup_failure_returns_503_with_sanitized_log_tail(self):
        broken_mitm = _write_executable(
            self.tmp_dir / "broken-mitmweb",
            """
            import sys
            sys.stderr.write("Addon error at https://kalita-ift.delta.sbrf.ru/api?token=FAKE_SECRET_QUERY\\n")
            sys.stderr.write("Cookie: SESSION=FAKE_SECRET_COOKIE\\n")
            sys.stderr.flush()
            sys.exit(1)
            """,
        )
        p_port, w_port = _free_ports(2)
        res = self.client.post(
            "/api/mitm/start",
            json={
                "proxy_port": p_port,
                "web_port": w_port,
                "mitmweb_bin": str(broken_mitm),
            },
        )
        self.assertEqual(res.status_code, 503)
        data = res.json()
        self.assertEqual(data["code"], "MITM_START_FAILED")
        self.assertIn("Addon error", data.get("log_tail", ""))
        self.assertNotIn("FAKE_SECRET", res.text)

    def test_trust_ca_untrust_ca_and_browser_restart_workflow(self):
        # 1. Доверие CA и отзыв
        self.assertFalse(self.client.get("/api/mitm/status").json()["ca_trusted"])
        r_trust = self.client.post("/api/mitm/trust-ca")
        self.assertEqual(r_trust.status_code, 200)
        self.assertTrue(r_trust.json()["ca_trusted"])
        self.assertTrue(self.client.get("/api/mitm/status").json()["ca_trusted"])

        r_untrust = self.client.post("/api/mitm/untrust-ca")
        self.assertEqual(r_untrust.status_code, 200)
        self.assertFalse(r_untrust.json()["ca_trusted"])
        self.assertFalse(self.client.get("/api/mitm/status").json()["ca_trusted"])

        # 2. Запускаем «старый» сеанс Сбербраузера без прокси
        old_proc = subprocess.Popen(
            [str(self.fake_browser), "--password-store=basic"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(lambda: old_proc.kill() if old_proc.poll() is None else None)
        time.sleep(0.25)

        p_port, w_port = _free_ports(2)
        start_payload = {
            "proxy_port": p_port,
            "web_port": w_port,
            "mitmweb_bin": str(self.fake_mitmweb),
            "browser": {
                "bin": str(self.fake_browser),
                "password_store": "basic",
                "restore_last_session": True,
                "open_url": "https://kalita-ift.delta.sbrf.ru/",
            },
            "launch_browser": True,
            "confirm_browser_restart": False,
        }

        # Без confirm_browser_restart -> 409!
        r_need_confirm = self.client.post("/api/mitm/start", json=start_payload)
        self.assertEqual(r_need_confirm.status_code, 409)
        self.assertEqual(r_need_confirm.json()["code"], "BROWSER_RESTART_REQUIRED")

        # С confirm_browser_restart=True -> авто-доверие CA, мягкая остановка старого сеанса и старт нового с флагами прокси
        r_ok = self.client.post(
            "/api/mitm/start",
            json={**start_payload, "confirm_browser_restart": True},
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        st = r_ok.json()
        self.assertTrue(st["ca_trusted"])
        self.assertTrue(st["mitmweb"]["running"])
        self.assertTrue(st["browser"]["running_via_proxy"])

        old_proc.wait(timeout=3.0)
        recorded = json.loads(self.browser_record_file.read_text(encoding="utf-8"))
        self.assertNotEqual(recorded["pid"], old_proc.pid)
        self.assertIn("--password-store=basic", recorded["args"])
        self.assertIn(f"--proxy-server=http://127.0.0.1:{p_port}", recorded["args"])
        self.assertIn("--restore-last-session", recorded["args"])
        self.assertIn("https://kalita-ift.delta.sbrf.ru/", recorded["args"])
        for arg in recorded["args"]:
            self.assertNotIn("ignore-certificate-errors", arg)

    def test_custom_user_paths_save_inspect_and_persist(self):
        # Создадим отдельную директорию проекта с venv/bin/mitmweb, кастомный CA и кастомную nssdb
        custom_proj = self.tmp_dir / "my-mitm-folder"
        custom_bin_dir = custom_proj / "venv" / "bin"
        custom_bin_dir.mkdir(parents=True)
        custom_mitmweb = custom_bin_dir / "mitmweb"
        custom_mitmweb.write_text(self.fake_mitmweb.read_text(encoding="utf-8"), encoding="utf-8")
        custom_mitmweb.chmod(0o755)

        custom_ca = self.tmp_dir / "custom-ca" / "my-ca.pem"
        custom_ca.parent.mkdir(parents=True)
        custom_ca.write_text("-----BEGIN CERTIFICATE-----\nCUSTOM\n-----END CERTIFICATE-----\n", encoding="utf-8")
        custom_nss = self.tmp_dir / "custom-nssdb"

        p_port, w_port = _free_ports(2)
        save_res = self.client.post(
            "/api/mitm/settings",
            json={
                "proxy_port": p_port,
                "web_port": w_port,
                # Передаём папку проекта — менеджер сам должен найти venv/bin/mitmweb внутри неё!
                "mitmweb_bin": str(custom_proj),
                "ca_cert_path": str(custom_ca),
                "nssdb_dir": str(custom_nss),
                "certutil_bin": str(self.fake_certutil),
                "browser": {
                    "bin": str(self.fake_browser),
                    "password_store": "basic",
                    "user_data_dir": str(self.tmp_dir / "custom-profile"),
                },
            },
        )
        self.assertEqual(save_res.status_code, 200, save_res.text)
        st = save_res.json()
        self.assertTrue(self.settings_file.is_file())
        self.assertEqual(st["paths_check"]["mitmweb_bin"]["resolved"], str(custom_mitmweb))
        self.assertTrue(st["paths_check"]["mitmweb_bin"]["exists"])
        self.assertTrue(st["paths_check"]["ca_cert_path"]["exists"])

        # Проверяем trust-ca по кастомным путям
        t_res = self.client.post("/api/mitm/trust-ca")
        self.assertEqual(t_res.status_code, 200)
        self.assertTrue((custom_nss / "trusted.txt").is_file())

        # Новый экземпляр менеджера подхватывает сохранённые пути из settings_file
        reloaded = MitmManager(
            self.collector,
            pid_file=self.pid_file,
            log_dir=self.tmp_dir,
            settings_file=self.settings_file,
        )
        with patch.object(api, "mitm_manager", reloaded):
            reloaded_st = self.client.get("/api/mitm/status").json()
            self.assertEqual(reloaded_st["settings"]["mitmweb_bin"], str(custom_proj))
            self.assertTrue(reloaded_st["ca_trusted"])


class ScanGroupsAndDeletionTests(unittest.TestCase):
    def setUp(self):
        from backend.storage import Storage

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / "groups.sqlite"
        self.store = Storage(str(self.db_path))

        self.patch_store = patch.object(api, "storage", self.store)
        self.patch_store.start()
        self.addCleanup(self.patch_store.stop)

        self.client_ctx = TestClient(api.app, raise_server_exceptions=False)
        self.client = self.client_ctx.__enter__()
        self.addCleanup(lambda: self.client_ctx.__exit__(None, None, None))

    def _seed_scan(self, scan_id: str, title: str, group: str = ""):
        cfg = {"roles": [{"name": "admin", "privilege_level": 100}]}
        self.store.create_scan(scan_id, title, "https://kalita-ift.delta.sbrf.ru", cfg, group_name=group)
        ep_id = self.store.upsert_endpoint(scan_id, "GET", "/api/v1/items", "/api/v1/items", "live-proxy", "admin")
        self.store.save_role_response(
            scan_id,
            ep_id,
            {"role_name": "admin", "privilege_level": 100, "status_code": 200, "body_preview": "ok", "body_size": 2},
        )
        self.store.save_assessment(scan_id, ep_id, {"verdict": "OK_PROTECTED", "severity": "info", "confidence": 0.9})
        self.store.add_log(scan_id, "Scan started", "INFO")

    def test_group_create_filter_rename_ungroup_and_delete_scans(self):
        self._seed_scan("s1", "Скан 1", group="Kalita Релиз 1")
        self._seed_scan("s2", "Скан 2", group="Kalita Релиз 1")
        self._seed_scan("s3", "Скан без группы", group="")
        self.store.set_human_decision("https://kalita-ift.delta.sbrf.ru", "GET", "/api/v1/items", "expected_ok")

        # 1. Список групп и фильтрация по группе / без группы
        all_res = self.client.get("/api/scans").json()
        self.assertEqual(all_res["total"], 3)
        self.assertEqual(all_res["groups"], [{"name": "Kalita Релиз 1", "count": 2}])
        self.assertEqual(all_res["unassigned_count"], 1)

        grp_res = self.client.get("/api/scans", params={"group": "Kalita Релиз 1"}).json()
        self.assertEqual(grp_res["total"], 2)

        none_res = self.client.get("/api/scans", params={"group": "__none__"}).json()
        self.assertEqual(none_res["total"], 1)
        self.assertEqual(none_res["scans"][0]["id"], "s3")

        # 2. Перенос скана в группу через PATCH /api/scans/{id}
        patch_res = self.client.patch(
            "/api/scans/s3",
            json={"group_name": "Отдельная группа", "target_name": "Скан 3 обновлённый"},
        )
        self.assertEqual(patch_res.status_code, 200)
        m3 = self.client.get("/api/scans/s3/matrix").json()
        self.assertEqual(m3["scan"]["group_name"], "Отдельная группа")
        self.assertEqual(m3["scan"]["target_name"], "Скан 3 обновлённый")

        # 3. Переименование группы
        ren_res = self.client.post(
            "/api/scans/groups/rename",
            json={"old_name": "Kalita Релиз 1", "new_name": "Kalita Релиз 2"},
        )
        self.assertEqual(ren_res.status_code, 200)
        self.assertEqual(ren_res.json()["updated_count"], 2)
        self.assertEqual(self.client.get("/api/scans/s1/matrix").json()["scan"]["group_name"], "Kalita Релиз 2")

        # 4. Удаление одного скана (со всеми дочерними таблицами, но с сохранением human_decisions)
        del_one = self.client.delete("/api/scans/s3")
        self.assertEqual(del_one.status_code, 200)
        self.assertEqual(self.client.get("/api/scans/s3/matrix").status_code, 404)
        self.assertEqual(self.client.delete("/api/scans/s3").status_code, 404)

        # Решение аналитика для s1 сохранилось
        m1 = self.client.get("/api/scans/s1/matrix").json()
        self.assertEqual(m1["rows"][0]["human_decision"]["decision"], "expected_ok")

        # 5. Удаление всех сканов группы целиком
        del_grp = self.client.post("/api/scans/groups/delete", json={"group_name": "Kalita Релиз 2"})
        self.assertEqual(del_grp.status_code, 200)
        self.assertEqual(del_grp.json()["deleted_count"], 2)
        self.assertEqual(self.client.get("/api/scans").json()["total"], 0)

    def test_merge_domain_scans_deduplicates_and_recomputes_multi_role_bfla(self):
        # Скан 1: только под admin
        self.store.create_scan(
            "d1",
            "Kalita часть 1",
            "https://kalita-ift.delta.sbrf.ru",
            {"roles": [{"name": "admin", "privilege_level": 100}]},
        )
        ep1_adm = self.store.upsert_endpoint("d1", "GET", "/api/v1/admin/users", "/api/v1/admin/users", "live-proxy", "admin")
        self.store.save_role_response(
            "d1",
            ep1_adm,
            {
                "role_name": "admin",
                "privilege_level": 100,
                "status_code": 200,
                "body_preview": '[{"id":1,"login":"boss","role":"admin"}]',
                "body_size": 42,
                "body_hash": "h_users",
            },
        )
        ep1_cat = self.store.upsert_endpoint("d1", "GET", "/api/v1/catalog", "/api/v1/catalog", "live-proxy", "admin")
        self.store.save_role_response(
            "d1", ep1_cat, {"role_name": "admin", "privilege_level": 100, "status_code": 200, "body_preview": "[]", "body_size": 2}
        )

        # Скан 2: только под user (дублирует /api/v1/admin/users + добавляет /api/v1/profile)
        self.store.create_scan(
            "d2",
            "Kalita часть 2",
            "https://kalita-ift.delta.sbrf.ru",
            {"roles": [{"name": "user", "privilege_level": 10}]},
        )
        ep2_adm = self.store.upsert_endpoint("d2", "GET", "/api/v1/admin/users", "/api/v1/admin/users", "fuzzer", "user")
        self.store.save_role_response(
            "d2",
            ep2_adm,
            {
                "role_name": "user",
                "privilege_level": 10,
                "status_code": 200,
                "body_preview": '[{"id":1,"login":"boss","role":"admin"}]',
                "body_size": 42,
                "body_hash": "h_users",
            },
        )
        ep2_prof = self.store.upsert_endpoint("d2", "GET", "/api/v1/profile", "/api/v1/profile", "live-proxy", "user")
        self.store.save_role_response(
            "d2", ep2_prof, {"role_name": "user", "privilege_level": 10, "status_code": 200, "body_preview": '{"me":"alice"}', "body_size": 14}
        )

        # Скан 3: с протухшей кукой user (401) на /api/v1/profile + новый маршрут /api/v1/reports
        self.store.create_scan(
            "d3",
            "Kalita часть 3",
            "https://kalita-ift.delta.sbrf.ru",
            {"roles": [{"name": "admin", "privilege_level": 100}, {"name": "user", "privilege_level": 10}]},
        )
        ep3_prof = self.store.upsert_endpoint("d3", "GET", "/api/v1/profile", "/api/v1/profile", "live-proxy", "admin")
        self.store.save_role_response(
            "d3", ep3_prof, {"role_name": "user", "privilege_level": 10, "status_code": 401, "body_preview": "Unauthorized", "body_size": 12}
        )
        ep3_rep = self.store.upsert_endpoint("d3", "GET", "/api/v1/reports", "/api/v1/reports", "fuzzer", "admin")
        self.store.save_role_response(
            "d3", ep3_rep, {"role_name": "admin", "privilege_level": 100, "status_code": 200, "body_preview": '{"ok":true}', "body_size": 11}
        )

        # Проверяем сводку по доменам в GET /api/scans
        hist = self.client.get("/api/scans").json()
        self.assertEqual(len(hist["domains"]), 1)
        self.assertEqual(hist["domains"][0]["domain"], "kalita-ift.delta.sbrf.ru")
        self.assertEqual(hist["domains"][0]["scans_count"], 3)
        self.assertEqual(hist["domains"][0]["unique_endpoints"], 4)

        # Объединяем все сканы домена в одну карту с удалением старых
        m_res = self.client.post(
            "/api/scans/merge",
            json={
                "domain": "kalita-ift.delta.sbrf.ru",
                "target_name": "Kalita Полная Карта",
                "target_group": "Сводные",
                "delete_sources": True,
            },
        )
        self.assertEqual(m_res.status_code, 200, m_res.text)
        merged_body = m_res.json()
        self.assertEqual(merged_body["unique_endpoints"], 4)
        merged_id = merged_body["scan_id"]

        # Остался ровно 1 сводный скан без дублей
        after_hist = self.client.get("/api/scans").json()
        self.assertEqual(after_hist["total"], 1)
        self.assertEqual(after_hist["scans"][0]["id"], merged_id)

        matrix = self.client.get(f"/api/scans/{merged_id}/matrix").json()
        by_path = {r["normalized_path"]: r for r in matrix["rows"]}
        self.assertEqual(set(by_path.keys()), {"/api/v1/admin/users", "/api/v1/catalog", "/api/v1/profile", "/api/v1/reports"})

        # Валидный 200 от user из d2 НЕ перезатёрся протухшим 401 из d3!
        self.assertEqual(by_path["/api/v1/profile"]["responses"]["user"]["status_code"], 200)
        # А слияние admin(200) из d1 + user(200) из d2 на /api/v1/admin/users выявило BFLA!
        self.assertEqual(by_path["/api/v1/admin/users"]["assessment"]["verdict"], "VULNERABLE_BFLA")

    def test_collector_role_auth_and_extra_roles_with_domain_history_reuse(self):
        import asyncio
        import threading
        import uvicorn
        from fastapi import Cookie, FastAPI
        from fastapi.responses import JSONResponse

        app_target = FastAPI()
        port = _free_ports(1)[0]

        @app_target.get("/api/v1/live-mitm")
        async def live_ep(sid: str = Cookie(default="")):
            if sid == "tok_admin":
                return {"data": "admin_secret"}
            if sid == "tok_user":
                return JSONResponse({"error": "Forbidden"}, status_code=403)
            return JSONResponse({"error": "Unauthorized"}, status_code=401)

        @app_target.get("/api/v1/old-discovered-admin")
        async def historical_ep(sid: str = Cookie(default="")):
            # Уязвимый старый эндпоинт из прошлого скана домена: пускает и admin, и user!
            if sid in ("tok_admin", "tok_user"):
                return {"secret_config": "internal_keys_list", "items": [1, 2, 3]}
            return JSONResponse({"error": "Unauthorized"}, status_code=401)

        srv = uvicorn.Server(uvicorn.Config(app_target, host="127.0.0.1", port=port, log_level="error"))
        th = threading.Thread(target=srv.run, daemon=True)
        th.start()
        time.sleep(0.35)

        fresh_coll = LiveTrafficCollector()
        try:
            # 1. В истории уже был старый скан этого же домена с маршрутом /api/v1/old-discovered-admin
            base_url = f"http://127.0.0.1:{port}"
            self.store.create_scan("prev_scan", "Прошлый скан", base_url, {"roles": [{"name": "admin", "privilege_level": 100}]})
            self.store.upsert_endpoint(
                "prev_scan",
                "GET",
                "/api/v1/old-discovered-admin",
                f"{base_url}/api/v1/old-discovered-admin",
                "fuzzer",
                "admin",
            )

            # 2. В текущем MITM-буфере захвачен только admin и только /api/v1/live-mitm
            fresh_coll.ingest_events(
                [
                    {
                        "role": "admin",
                        "method": "GET",
                        "url": f"{base_url}/api/v1/live-mitm",
                        "request_headers": {"Cookie": "sid=tok_admin"},
                        "status_code": 200,
                        "response_content_type": "application/json",
                    }
                ]
            )

            with patch.object(api, "live_collector", fresh_coll):
                # Проверяем ручное сохранение роли через /api/collector/role-auth и маскирование секрета
                r_auth = self.client.post(
                    "/api/collector/role-auth",
                    json={"name": "user_b", "cookies": "Cookie: sid=FAKE_SECRET_USER_B"},
                )
                self.assertEqual(r_auth.status_code, 200)
                self.assertNotIn("FAKE_SECRET_USER_B", r_auth.text)
                self.assertIn("user_b", r_auth.json()["roles"])

                self.client.delete("/api/collector/role-auth/user_b")
                self.assertNotIn("user_b", self.client.get("/api/collector/status").json()["roles"])

                # 3. Запускаем скан из MITM-буфера, передав куку второй роли 'user' прямо в extra_roles + reuse_domain_endpoints=True
                start_res = self.client.post(
                    "/api/collector/start-scan",
                    json={
                        "target_name": "MITM + Вторая учётка + История домена",
                        "base_url": base_url,
                        "crawl_enabled": False,
                        "fuzzing_enabled": False,
                        "check_idor": False,
                        "reuse_domain_endpoints": True,
                        "extra_roles": [
                            {"name": "user", "privilege_level": 10, "cookies": "Cookie: sid=tok_user"}
                        ],
                    },
                )
                self.assertEqual(start_res.status_code, 200, start_res.text)
                new_sid = start_res.json()["scan_id"]

                # Дожидаемся завершения фонового пайплайна
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    m = self.client.get(f"/api/scans/{new_sid}/matrix").json()
                    if m["scan"]["status"] not in ("queued", "running"):
                        break
                    time.sleep(0.15)

                final_m = self.client.get(f"/api/scans/{new_sid}/matrix").json()
                rows_by_path = {r["normalized_path"]: r for r in final_m["rows"]}
                # Проверены ОБА маршрута (новый из MITM + старый из истории домена) под всеми ролями (admin, user, unauth)!
                self.assertIn("/api/v1/live-mitm", rows_by_path)
                self.assertIn("/api/v1/old-discovered-admin", rows_by_path)
                self.assertEqual(rows_by_path["/api/v1/live-mitm"]["responses"]["user"]["status_code"], 403)
                self.assertEqual(rows_by_path["/api/v1/old-discovered-admin"]["responses"]["user"]["status_code"], 200)
        finally:
            srv.should_exit = True
