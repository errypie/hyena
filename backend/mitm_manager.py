"""
Lifecycle-менеджер forward-MITM (`mitmweb` + пользовательское хранилище CA `~/.pki/nssdb` + SberBrowser).

Не импортирует `mitmproxy` внутрь процесса Hyena — вызывает бинарник `mitmweb` из его venv как подпроцесс.
Все сетевые слушатели жёстко зафиксированы на `127.0.0.1`.
"""
import asyncio
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator

from .collector import LiveTrafficCollector

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ADDON_PATH = BASE_DIR / "mitm_addon" / "hyena_forward_bridge.py"
DEFAULT_PID_FILE = Path("/tmp/hyena-mitm.pid")
DEFAULT_LOG_DIR = Path("/tmp")
DEFAULT_CORPORATE_MITMWEB = Path("/home/sigma.sbrf.ru@24059246@sigma.sbrf.ru/mitm/venv/bin/mitmweb")

_SECRET_LOG_RE = re.compile(
    r"(?i)((?:cookie|authorization|token|secret|password|session|sid|jwt)[^=\n:]{0,20}[=:]\s*)([^\s;&\"',]+)"
)
_URL_QUERY_RE = re.compile(r"(https?://[^\s\"'<>?]+)\?[^\s\"'<>]+")


def sanitize_log_tail(raw_text: str, max_lines: int = 35, max_chars: int = 4000) -> str:
    """Возвращает хвост лога mitmweb без query-параметров и потенциальных секретов."""
    if not raw_text:
        return ""
    lines = raw_text.splitlines()[-max_lines:]
    joined = "\n".join(lines)
    joined = _URL_QUERY_RE.sub(r"\1?[скрыто]", joined)
    joined = _SECRET_LOG_RE.sub(r"\1[скрыто]", joined)
    if len(joined) > max_chars:
        joined = joined[-max_chars:]
    return joined.strip()


class MitmManagerError(Exception):
    """Структурированная ошибка менеджера MITM с HTTP-статусом, кодом и хвостом лога."""

    def __init__(self, http_status: int, code: str, detail: str, log_tail: str = "") -> None:
        super().__init__(detail)
        self.http_status = http_status
        self.code = code
        self.detail = detail
        self.log_tail = sanitize_log_tail(log_tail) if log_tail else ""

    def to_payload(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "code": self.code,
            "detail": self.detail,
        }
        if self.log_tail:
            payload["log_tail"] = self.log_tail
        return payload


class MitmBrowserConfig(BaseModel):
    bin: str = "/usr/bin/sberbrowser-browser"
    password_store: str = "basic"  # обязательно: иначе куки профиля не расшифруются
    restore_last_session: bool = True
    open_url: Optional[str] = None  # опционально: открываемый при запуске URL (напр. kalita-ift)


class MitmSettings(BaseModel):
    proxy_port: int = 8880  # >=1024, != 8000
    web_port: int = 8881
    listen_host: str = "127.0.0.1"  # ЖЁСТКО localhost (hardening): из UI не редактируется, только показ
    ssl_insecure: bool = True
    forward_hosts: List[str] = Field(default_factory=lambda: ["kalita-ift.delta.sbrf.ru"])  # пусто = все хосты
    role: str = "admin"
    hyena_url: str = "http://127.0.0.1:8000"
    mitmweb_bin: Optional[str] = None  # авто: /home/.../mitm/venv/bin/mitmweb, иначе PATH
    addon_path: Optional[str] = None  # авто: <hyena>/mitm_addon/hyena_forward_bridge.py
    browser: MitmBrowserConfig = Field(default_factory=MitmBrowserConfig)

    @field_validator("forward_hosts", mode="before")
    @classmethod
    def _coerce_forward_hosts(cls, value: Any) -> List[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [h.strip() for h in value.split(",") if h.strip()]
        if isinstance(value, list):
            return [str(h).strip() for h in value if str(h).strip()]
        raise ValueError("Некорректный список хостов")


class MitmStartRequest(MitmSettings):
    launch_browser: bool = False
    confirm_browser_restart: bool = False

    @model_validator(mode="before")
    @classmethod
    def _unwrap_nested_settings(cls, value: Any) -> Any:
        if isinstance(value, dict) and isinstance(value.get("settings"), dict):
            merged = dict(value["settings"])
            for extra_key in ("launch_browser", "confirm_browser_restart"):
                if extra_key in value:
                    merged[extra_key] = value[extra_key]
            return merged
        return value


class MitmStopRequest(BaseModel):
    stop_browser: bool = False


class MitmManager:
    """Управление подпроцессами mitmweb, пользовательским NSS CA и SberBrowser."""

    def __init__(
        self,
        collector: LiveTrafficCollector,
        *,
        pid_file: Path = DEFAULT_PID_FILE,
        log_dir: Path = DEFAULT_LOG_DIR,
        nssdb_dir: Optional[Path] = None,
        ca_cert_path: Optional[Path] = None,
        certutil_bin: str = "certutil",
        startup_timeout_s: float = 15.0,
    ) -> None:
        self.collector = collector
        self.pid_file = Path(pid_file)
        self.log_dir = Path(log_dir)
        self.nssdb_dir = Path(nssdb_dir) if nssdb_dir is not None else (Path.home() / ".pki" / "nssdb")
        self.ca_cert_path = (
            Path(ca_cert_path)
            if ca_cert_path is not None
            else (Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem")
        )
        self.certutil_bin = certutil_bin
        self.startup_timeout_s = startup_timeout_s

        self._lock: Optional[asyncio.Lock] = None
        self._lock_loop: Optional[asyncio.AbstractEventLoop] = None
        self._settings = MitmSettings()
        self._pid: Optional[int] = None
        self._started_at: Optional[float] = None
        self._browser_pid: Optional[int] = None
        self._mitm_proc: Optional[asyncio.subprocess.Process] = None
        self._browser_proc: Optional[asyncio.subprocess.Process] = None
        self._reaper_tasks: Set[asyncio.Task] = set()

        self._restore_from_pid_file_sync()

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    # ---------------- Вспомогательные проверки портов, процессов и файлов ----------------

    def _mitm_log_path(self, proxy_port: Optional[int] = None) -> Path:
        port = proxy_port if proxy_port is not None else self._settings.proxy_port
        return self.log_dir / f"mitmweb-{port}.log"

    def _browser_log_path(self) -> Path:
        return self.log_dir / "sberbrowser-mitm.log"

    def _read_log_tail_sync(self, log_path: Path) -> str:
        try:
            if not log_path.is_file():
                return ""
            raw = log_path.read_bytes()[-24_000:].decode("utf-8", errors="replace")
            return sanitize_log_tail(raw)
        except OSError:
            return ""

    @staticmethod
    def _is_port_listening_sync(host: str, port: int) -> bool:
        if port <= 0 or port > 65535:
            return False
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return True
        except OSError:
            return False

    def _is_pid_alive_sync(self, pid: Optional[int]) -> bool:
        if not pid or pid <= 0:
            return False
        if self._mitm_proc is not None and self._mitm_proc.pid == pid:
            if self._mitm_proc.returncode is not None:
                return False
        if self._browser_proc is not None and self._browser_proc.pid == pid:
            if self._browser_proc.returncode is not None:
                return False

        proc_stat = Path(f"/proc/{pid}/stat")
        if proc_stat.exists():
            try:
                content = proc_stat.read_text(encoding="utf-8", errors="replace")
                rparen = content.rfind(")")
                if rparen != -1:
                    parts = content[rparen + 2 :].split()
                    if parts and parts[0] == "Z":
                        return False
            except OSError:
                return False

        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    def _write_pid_file_sync(self) -> None:
        if not self._pid:
            return
        data = {
            "pid": self._pid,
            "proxy_port": self._settings.proxy_port,
            "web_port": self._settings.web_port,
            "listen_host": "127.0.0.1",
            "started_at": self._started_at or time.time(),
            "browser_pid": self._browser_pid,
            "role": self._settings.role,
            "forward_hosts": list(self._settings.forward_hosts),
            "ssl_insecure": self._settings.ssl_insecure,
            "open_url": self._settings.browser.open_url,
            "browser_bin": self._settings.browser.bin,
        }
        try:
            self.pid_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.pid_file.with_suffix(".pid.tmp")
            tmp_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            tmp_path.replace(self.pid_file)
        except OSError:
            pass

    def _remove_pid_file_sync(self) -> None:
        try:
            self.pid_file.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass

    def _restore_from_pid_file_sync(self) -> None:
        if not self.pid_file.is_file():
            return
        try:
            raw = self.pid_file.read_text(encoding="utf-8").strip()
            if not raw:
                return
            if raw.isdigit():
                pid = int(raw)
                if self._is_pid_alive_sync(pid):
                    self._pid = pid
                    self._started_at = time.time()
                else:
                    self._remove_pid_file_sync()
                return

            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                return
            pid = int(parsed.get("pid") or 0)
            proxy_port = int(parsed.get("proxy_port") or self._settings.proxy_port)
            web_port = int(parsed.get("web_port") or self._settings.web_port)
            if pid > 0 and self._is_pid_alive_sync(pid):
                self._pid = pid
                self._started_at = float(parsed.get("started_at") or time.time())
                b_pid = parsed.get("browser_pid")
                self._browser_pid = int(b_pid) if isinstance(b_pid, int) and b_pid > 0 else None
                self._settings.proxy_port = proxy_port
                self._settings.web_port = web_port
                self._settings.listen_host = "127.0.0.1"
                if isinstance(parsed.get("role"), str) and parsed["role"].strip():
                    self._settings.role = parsed["role"].strip()
                if isinstance(parsed.get("forward_hosts"), list):
                    self._settings.forward_hosts = [str(h) for h in parsed["forward_hosts"] if str(h).strip()]
                if isinstance(parsed.get("ssl_insecure"), bool):
                    self._settings.ssl_insecure = parsed["ssl_insecure"]
                if isinstance(parsed.get("open_url"), str):
                    self._settings.browser.open_url = parsed["open_url"]
                if isinstance(parsed.get("browser_bin"), str) and parsed["browser_bin"].strip():
                    self._settings.browser.bin = parsed["browser_bin"].strip()
            else:
                self._remove_pid_file_sync()
        except Exception:
            pass

    def _resolve_mitmweb_bin(self, explicit_bin: Optional[str]) -> str:
        if explicit_bin and explicit_bin.strip():
            return explicit_bin.strip()
        env_bin = os.environ.get("HYENA_MITMWEB_BIN", "").strip()
        if env_bin:
            return env_bin
        candidates = [
            Path.home() / "mitm" / "venv" / "bin" / "mitmweb",
            DEFAULT_CORPORATE_MITMWEB,
            BASE_DIR / ".venv" / "bin" / "mitmweb",
            BASE_DIR / "venv" / "bin" / "mitmweb",
        ]
        for cand in candidates:
            if cand.is_file() and os.access(str(cand), os.X_OK):
                return str(cand)
        found = shutil.which("mitmweb")
        return found or str(Path.home() / "mitm" / "venv" / "bin" / "mitmweb")

    @staticmethod
    def _resolve_addon_path(explicit_addon: Optional[str]) -> str:
        if explicit_addon and explicit_addon.strip():
            return explicit_addon.strip()
        return str(DEFAULT_ADDON_PATH)

    def _validate_settings(self, settings: MitmSettings, *, require_binaries: bool = True) -> Tuple[str, str]:
        if settings.listen_host != "127.0.0.1":
            raise MitmManagerError(
                400,
                "MITM_INVALID_HOST",
                "Слушатель MITM-прокси разрешён только на локальном интерфейсе 127.0.0.1.",
            )
        for label, port in (("прокси", settings.proxy_port), ("веб-интерфейса mitmweb", settings.web_port)):
            if not isinstance(port, int) or port < 1024 or port > 65535 or port == 8000:
                raise MitmManagerError(
                    400,
                    "MITM_INVALID_PORT",
                    f"Недопустимый порт {label} ({port}): укажите порт 1024–65535, отличный от 8000.",
                )
        if settings.proxy_port == settings.web_port:
            raise MitmManagerError(
                400,
                "MITM_INVALID_PORT",
                "Порт прокси и порт веб-интерфейса mitmweb не должны совпадать.",
            )

        parsed_hyena = urlparse(settings.hyena_url.strip())
        if parsed_hyena.scheme not in ("http", "https") or parsed_hyena.hostname not in ("127.0.0.1", "localhost"):
            raise MitmManagerError(
                400,
                "MITM_INVALID_HYENA_URL",
                "Адрес коллектора Hyena должен указывать на локальный интерфейс 127.0.0.1.",
            )

        if not settings.role or not settings.role.strip():
            raise MitmManagerError(400, "MITM_INVALID_ROLE", "Укажите роль для записываемых событий.")

        mitmweb_bin = self._resolve_mitmweb_bin(settings.mitmweb_bin)
        addon_path = self._resolve_addon_path(settings.addon_path)
        if require_binaries:
            if not (os.path.isfile(mitmweb_bin) and os.access(mitmweb_bin, os.X_OK)):
                raise MitmManagerError(
                    400,
                    "MITM_BIN_NOT_FOUND",
                    f"Не найден исполняемый файл mitmweb ({mitmweb_bin}). Проверьте путь к venv mitm-проекта.",
                )
            if not os.path.isfile(addon_path):
                raise MitmManagerError(
                    400,
                    "MITM_ADDON_NOT_FOUND",
                    f"Не найден скрипт аддона ({addon_path}).",
                )
        return mitmweb_bin, addon_path

    def _schedule_reap(self, proc: asyncio.subprocess.Process) -> None:
        async def _reap() -> None:
            try:
                await proc.wait()
            except Exception:
                pass

        task = asyncio.create_task(_reap())
        self._reaper_tasks.add(task)
        task.add_done_callback(self._reaper_tasks.discard)

    # ---------------- Проверка и установка доверия CA в ~/.pki/nssdb ----------------

    def _run_certutil_sync(self, args: List[str]) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(
                [self.certutil_bin, "-d", f"sql:{self.nssdb_dir}", *args],
                capture_output=True,
                text=True,
                timeout=8.0,
                check=False,
            )
        except FileNotFoundError:
            raise MitmManagerError(
                503,
                "CERTUTIL_NOT_FOUND",
                "Утилита certutil не найдена в системе (пакет libnss3-tools / nss-tools).",
            ) from None
        except subprocess.TimeoutExpired:
            raise MitmManagerError(
                503,
                "CERTUTIL_TIMEOUT",
                "Превышено время ожидания ответа от certutil.",
            ) from None

    def _is_ca_trusted_sync(self) -> bool:
        if not self.nssdb_dir.is_dir():
            return False
        try:
            res = subprocess.run(
                [self.certutil_bin, "-d", f"sql:{self.nssdb_dir}", "-L", "-n", "mitmproxy"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False
        if res.returncode != 0:
            return False
        # Проверим также флаг доверия 'C' в общем списке сертификатов
        try:
            lst = subprocess.run(
                [self.certutil_bin, "-d", f"sql:{self.nssdb_dir}", "-L"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if lst.returncode == 0:
                for line in lst.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("mitmproxy "):
                        attrs = stripped[len("mitmproxy") :].strip()
                        return "C" in attrs.split(",", 1)[0]
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
        return True

    def _trust_ca_sync(self) -> Dict[str, Any]:
        if self._is_ca_trusted_sync():
            return {"ca_trusted": True, "already_trusted": True}

        if not self.ca_cert_path.is_file():
            raise MitmManagerError(
                400,
                "CA_CERT_NOT_FOUND",
                f"Файл сертификата {self.ca_cert_path} ещё не создан. Сначала запустите прокси mitmweb.",
            )

        self.nssdb_dir.mkdir(parents=True, exist_ok=True)
        if not (self.nssdb_dir / "cert9.db").exists() and not (self.nssdb_dir / "cert8.db").exists():
            init_res = self._run_certutil_sync(["-N", "--empty-password"])
            if init_res.returncode != 0:
                raise MitmManagerError(
                    503,
                    "NSSDB_INIT_FAILED",
                    "Не удалось инициализировать пользовательское хранилище сертификатов ~/.pki/nssdb.",
                )

        # Если запись с именем mitmproxy была без флага C — удалим перед добавлением
        self._run_certutil_sync(["-D", "-n", "mitmproxy"])

        add_res = self._run_certutil_sync(
            ["-A", "-t", "C,,", "-n", "mitmproxy", "-i", str(self.ca_cert_path)]
        )
        if add_res.returncode != 0 or not self._is_ca_trusted_sync():
            raise MitmManagerError(
                503,
                "CA_TRUST_FAILED",
                "Не удалось добавить сертификат mitmproxy в доверенные (~/.pki/nssdb).",
            )
        return {"ca_trusted": True, "already_trusted": False}

    def _untrust_ca_sync(self) -> Dict[str, Any]:
        if not self.nssdb_dir.is_dir():
            return {"ca_trusted": False, "already_untrusted": True}

        check = self._run_certutil_sync(["-L", "-n", "mitmproxy"])
        if check.returncode != 0:
            return {"ca_trusted": False, "already_untrusted": True}

        # На случай нескольких одноимённых записей в NSS DB удаляем до чистого состояния
        for _ in range(4):
            del_res = self._run_certutil_sync(["-D", "-n", "mitmproxy"])
            if del_res.returncode != 0:
                break
            recheck = self._run_certutil_sync(["-L", "-n", "mitmproxy"])
            if recheck.returncode != 0:
                break

        trusted_after = self._is_ca_trusted_sync()
        if trusted_after:
            raise MitmManagerError(
                503,
                "CA_UNTRUST_FAILED",
                "Не удалось отозвать доверие сертификату mitmproxy из ~/.pki/nssdb.",
            )
        return {"ca_trusted": False, "already_untrusted": False}

    async def trust_ca(self) -> Dict[str, Any]:
        return await asyncio.to_thread(self._trust_ca_sync)

    async def untrust_ca(self) -> Dict[str, Any]:
        return await asyncio.to_thread(self._untrust_ca_sync)

    # ---------------- Поиск, остановка и запуск SberBrowser ----------------

    def _scan_browser_processes_sync(self, browser_bin: str) -> Tuple[List[Tuple[int, str]], List[int]]:
        """
        Возвращает:
          - main_procs: список (pid, args) главных процессов браузера пользователя (без --type=...)
          - all_pids: все PID процессов этого браузера пользователя
        Учитывает, что /usr/bin/sberbrowser-browser запускает /opt/sberbrowser/sberbrowser/sberbrowser.
        """
        candidates: Set[str] = set()
        if browser_bin:
            candidates.add(browser_bin)
            try:
                candidates.add(os.path.realpath(browser_bin))
            except OSError:
                pass
        is_sber = "sberbrowser" in (browser_bin or "").lower()

        try:
            res = subprocess.run(
                ["ps", "-u", str(os.getuid()), "-o", "pid=,ppid=,args="],
                capture_output=True,
                text=True,
                timeout=4.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return [], []

        if res.returncode != 0:
            return [], []

        my_pid = os.getpid()
        matched_rows: Dict[int, Tuple[int, str]] = {}
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            pid = int(parts[0])
            ppid = int(parts[1])
            args = parts[2]
            if pid == my_pid:
                continue
            if "crashpad" in args:
                continue

            # Проверяем только токены команды до флагов (--...), чтобы не цеплять пути логов
            head_tokens: List[str] = []
            for tok in args.split():
                if tok.startswith("-"):
                    break
                head_tokens.append(tok)
            if not head_tokens:
                continue

            matched = False
            for tok in head_tokens:
                if tok in candidates:
                    matched = True
                    break
                try:
                    if os.path.isabs(tok) and os.path.realpath(tok) in candidates:
                        matched = True
                        break
                except OSError:
                    pass
                if is_sber and ("/sberbrowser" in tok or os.path.basename(tok).startswith("sberbrowser")):
                    matched = True
                    break

            if matched:
                matched_rows[pid] = (ppid, args)

        all_pids = sorted(matched_rows.keys())
        main_procs: List[Tuple[int, str]] = []
        for pid, (ppid, args) in matched_rows.items():
            if "--type=" in args:
                continue
            if ppid in matched_rows:
                continue
            main_procs.append((pid, args))
        return main_procs, all_pids

    def _browser_status_sync(self, browser_bin: str, proxy_port: int) -> Dict[str, Any]:
        main_procs, _ = self._scan_browser_processes_sync(browser_bin)
        proxy_markers = (
            f"--proxy-server=http://127.0.0.1:{proxy_port}",
            f"--proxy-server=127.0.0.1:{proxy_port}",
        )
        for pid, args in main_procs:
            if any(m in args for m in proxy_markers) and self._is_pid_alive_sync(pid):
                self._browser_pid = pid
                return {
                    "running_via_proxy": True,
                    "pid": pid,
                    "session_running": True,
                }

        if self._browser_pid and self._is_pid_alive_sync(self._browser_pid):
            # Если PID сохранён менеджером, проверим, что он всё ещё среди процессов браузера с прокси
            for pid, args in main_procs:
                if pid == self._browser_pid and any(m in args for m in proxy_markers):
                    return {
                        "running_via_proxy": True,
                        "pid": pid,
                        "session_running": True,
                    }

        return {
            "running_via_proxy": False,
            "pid": None,
            "session_running": bool(main_procs),
        }

    def _stop_browser_sync(self, browser_bin: str, timeout_s: float = 5.0) -> None:
        main_procs, all_pids = self._scan_browser_processes_sync(browser_bin)
        target_main_pids = [pid for pid, _ in main_procs]
        if not target_main_pids and self._browser_pid and self._is_pid_alive_sync(self._browser_pid):
            target_main_pids = [self._browser_pid]
        if not target_main_pids and not all_pids:
            self._browser_pid = None
            return

        for pid in target_main_pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            _, remaining = self._scan_browser_processes_sync(browser_bin)
            if not remaining and not (self._browser_pid and self._is_pid_alive_sync(self._browser_pid)):
                self._browser_pid = None
                return
            time.sleep(0.15)

        _, remaining = self._scan_browser_processes_sync(browser_bin)
        kill_set = set(remaining)
        if self._browser_pid and self._is_pid_alive_sync(self._browser_pid):
            kill_set.add(self._browser_pid)
        for pid in kill_set:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.25)
        self._browser_pid = None

    # ---------------- Lifecycle mitmweb и публичные методы ----------------

    def _mitm_state_sync(self) -> Tuple[bool, Optional[int], int]:
        if self._pid is None:
            self._restore_from_pid_file_sync()
        pid = self._pid
        alive = self._is_pid_alive_sync(pid)
        port_open = self._is_port_listening_sync("127.0.0.1", self._settings.proxy_port)
        running = bool(alive and port_open)
        if not alive and pid is not None:
            self._pid = None
            self._started_at = None
            self._remove_pid_file_sync()
        uptime_s = int(max(0.0, time.time() - self._started_at)) if (running and self._started_at) else 0
        return running, (pid if running else None), uptime_s

    def _status_sync(self) -> Dict[str, Any]:
        running, active_pid, uptime_s = self._mitm_state_sync()
        ca_trusted = self._is_ca_trusted_sync()
        browser_info = self._browser_status_sync(self._settings.browser.bin, self._settings.proxy_port)
        log_path = self._mitm_log_path(self._settings.proxy_port)
        return {
            "mitmweb": {
                "running": running,
                "pid": active_pid,
                "proxy_port": self._settings.proxy_port,
                "web_port": self._settings.web_port,
                "listen_host": "127.0.0.1",
                "uptime_s": uptime_s,
                "web_url": f"http://127.0.0.1:{self._settings.web_port}",
                "role": self._settings.role,
                "forward_hosts": list(self._settings.forward_hosts),
                "ssl_insecure": self._settings.ssl_insecure,
                "open_url": self._settings.browser.open_url or "",
                "log_path": str(log_path),
            },
            "ca_trusted": ca_trusted,
            "browser": browser_info,
            "buffer": self.collector.public_status(),
        }

    async def status(self) -> Dict[str, Any]:
        return await asyncio.to_thread(self._status_sync)

    def _terminate_pid_sync(self, pid: int, proxy_port: int, web_port: int, timeout_s: float = 10.0) -> None:
        if self._is_pid_alive_sync(pid):
            try:
                os.killpg(pid, signal.SIGTERM)
            except OSError:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            alive = self._is_pid_alive_sync(pid)
            p_busy = self._is_port_listening_sync("127.0.0.1", proxy_port)
            w_busy = self._is_port_listening_sync("127.0.0.1", web_port)
            if not alive and not p_busy and not w_busy:
                return
            time.sleep(0.15)

        if self._is_pid_alive_sync(pid):
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            if (
                not self._is_pid_alive_sync(pid)
                and not self._is_port_listening_sync("127.0.0.1", proxy_port)
                and not self._is_port_listening_sync("127.0.0.1", web_port)
            ):
                return
            time.sleep(0.1)

    async def start(self, req: MitmStartRequest) -> Dict[str, Any]:
        async with self._get_lock():
            settings = MitmSettings.model_validate(req.model_dump(exclude={"launch_browser", "confirm_browser_restart"}))
            mitmweb_bin, addon_path = self._validate_settings(settings, require_binaries=True)

            if req.launch_browser:
                b_bin = settings.browser.bin.strip()
                if not b_bin or not (os.path.isfile(b_bin) and os.access(b_bin, os.X_OK)):
                    raise MitmManagerError(
                        400,
                        "BROWSER_BIN_NOT_FOUND",
                        f"Исполняемый файл браузера не найден ({b_bin or 'не задан'}).",
                    )
                main_procs, _ = await asyncio.to_thread(self._scan_browser_processes_sync, b_bin)
                if main_procs and not req.confirm_browser_restart:
                    raise MitmManagerError(
                        409,
                        "BROWSER_RESTART_REQUIRED",
                        "Сбербраузер уже запущен. Подтвердите перезапуск текущего сеанса (вкладки будут восстановлены), чтобы применить флаги прокси.",
                    )

            running, active_pid, _ = await asyncio.to_thread(self._mitm_state_sync)
            if running:
                if not req.launch_browser:
                    raise MitmManagerError(
                        409,
                        "MITM_ALREADY_RUNNING",
                        f"Прокси mitmweb уже запущен (PID {active_pid}, порт {self._settings.proxy_port}). Остановите его перед повторным запуском.",
                    )
                if (
                    settings.proxy_port != self._settings.proxy_port
                    or settings.web_port != self._settings.web_port
                ):
                    raise MitmManagerError(
                        409,
                        "MITM_ALREADY_RUNNING",
                        f"Прокси mitmweb уже работает на портах {self._settings.proxy_port}/{self._settings.web_port}. Остановите его перед сменой портов.",
                    )
                # Прокси уже запущен на целевом порту — переходим сразу к шагу запуска браузера
                self._settings.browser = settings.browser
            else:
                # Убеждаемся, что порты не заняты сторонним процессом
                for p_label, p_num in (("прокси", settings.proxy_port), ("mitmweb UI", settings.web_port)):
                    busy = await asyncio.to_thread(self._is_port_listening_sync, "127.0.0.1", p_num)
                    if busy:
                        raise MitmManagerError(
                            409,
                            "MITM_PORT_IN_USE",
                            f"Порт {p_num} ({p_label}) на 127.0.0.1 уже занят другим процессом.",
                        )

                cmd: List[str] = [
                    mitmweb_bin,
                    "--listen-host",
                    "127.0.0.1",
                    "--listen-port",
                    str(settings.proxy_port),
                    "--web-host",
                    "127.0.0.1",
                    "--web-port",
                    str(settings.web_port),
                    "--set",
                    "web_open_browser=false",
                ]
                if settings.ssl_insecure:
                    cmd.append("--ssl-insecure")
                cmd.extend(["-s", addon_path])

                env = os.environ.copy()
                env["HYENA_URL"] = settings.hyena_url.strip()
                env["HYENA_ROLE"] = settings.role.strip()
                env["HYENA_FORWARD_HOSTS"] = ",".join(
                    h.strip() for h in settings.forward_hosts if h and h.strip()
                )

                log_path = self._mitm_log_path(settings.proxy_port)
                log_path.parent.mkdir(parents=True, exist_ok=True)
                log_fh = open(log_path, "wb")
                try:
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=log_fh,
                        stderr=subprocess.STDOUT,
                        env=env,
                        start_new_session=True,
                    )
                except OSError as exc:
                    raise MitmManagerError(
                        503,
                        "MITM_START_FAILED",
                        f"Не удалось запустить процесс mitmweb ({type(exc).__name__}).",
                    ) from None
                finally:
                    log_fh.close()

                self._mitm_proc = proc
                self._schedule_reap(proc)

                # Ожидаем открытия порта прокси (до startup_timeout_s = 15 с)
                deadline = time.monotonic() + self.startup_timeout_s
                started_ok = False
                while time.monotonic() < deadline:
                    if proc.returncode is not None:
                        break
                    p_ready = await asyncio.to_thread(
                        self._is_port_listening_sync, "127.0.0.1", settings.proxy_port
                    )
                    if p_ready and proc.returncode is None:
                        started_ok = True
                        break
                    await asyncio.sleep(0.15)

                if not started_ok:
                    if proc.returncode is None:
                        await asyncio.to_thread(
                            self._terminate_pid_sync,
                            proc.pid,
                            settings.proxy_port,
                            settings.web_port,
                            2.0,
                        )
                    self._mitm_proc = None
                    tail = await asyncio.to_thread(self._read_log_tail_sync, log_path)
                    raise MitmManagerError(
                        503,
                        "MITM_START_FAILED",
                        "Не удалось запустить mitmweb: порт прокси не открылся вовремя.",
                        log_tail=tail,
                    )

                self._settings = settings
                self._pid = proc.pid
                self._started_at = time.time()
                await asyncio.to_thread(self._write_pid_file_sync)

            if req.launch_browser:
                await self._launch_browser_unlocked(self._settings, req.confirm_browser_restart)

            return await asyncio.to_thread(self._status_sync)

    async def _launch_browser_unlocked(self, settings: MitmSettings, confirm_restart: bool) -> None:
        ca_ok = await asyncio.to_thread(self._is_ca_trusted_sync)
        if not ca_ok:
            # На первом запуске mitmweb сертификат в ~/.mitmproxy генерируется в течение 1–2 с
            ca_deadline = time.monotonic() + 3.0
            while not self.ca_cert_path.is_file() and time.monotonic() < ca_deadline:
                await asyncio.sleep(0.15)
            await asyncio.to_thread(self._trust_ca_sync)

        b_cfg = settings.browser
        b_bin = b_cfg.bin.strip()
        main_procs, _ = await asyncio.to_thread(self._scan_browser_processes_sync, b_bin)
        if main_procs:
            if not confirm_restart:
                raise MitmManagerError(
                    409,
                    "BROWSER_RESTART_REQUIRED",
                    "Сбербраузер уже запущен. Подтвердите перезапуск текущего сеанса (вкладки восстановятся).",
                )
            await asyncio.to_thread(self._stop_browser_sync, b_bin, 5.0)

        b_cmd: List[str] = [
            b_bin,
            f"--password-store={(b_cfg.password_store or 'basic').strip()}",
            f"--proxy-server=http://127.0.0.1:{settings.proxy_port}",
        ]
        if b_cfg.restore_last_session:
            b_cmd.append("--restore-last-session")
        if b_cfg.open_url and b_cfg.open_url.strip():
            b_cmd.append(b_cfg.open_url.strip())

        b_log = self._browser_log_path()
        b_log.parent.mkdir(parents=True, exist_ok=True)
        b_fh = open(b_log, "ab")
        try:
            b_proc = await asyncio.create_subprocess_exec(
                *b_cmd,
                stdin=subprocess.DEVNULL,
                stdout=b_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except OSError as exc:
            raise MitmManagerError(
                503,
                "BROWSER_START_FAILED",
                f"Не удалось запустить браузер ({type(exc).__name__}).",
            ) from None
        finally:
            b_fh.close()

        self._browser_proc = b_proc
        self._browser_pid = b_proc.pid
        self._schedule_reap(b_proc)
        await asyncio.sleep(0.2)
        await asyncio.to_thread(self._write_pid_file_sync)

    async def stop(self, stop_browser: bool = False) -> Dict[str, Any]:
        async with self._get_lock():
            if self._pid is None:
                await asyncio.to_thread(self._restore_from_pid_file_sync)
            pid = self._pid
            p_port = self._settings.proxy_port
            w_port = self._settings.web_port

            if pid is not None:
                await asyncio.to_thread(self._terminate_pid_sync, pid, p_port, w_port, 10.0)
            if self._mitm_proc is not None:
                try:
                    await asyncio.wait_for(self._mitm_proc.wait(), timeout=1.0)
                except Exception:
                    pass
                self._mitm_proc = None

            self._pid = None
            self._started_at = None
            await asyncio.to_thread(self._remove_pid_file_sync)

            if stop_browser:
                await asyncio.to_thread(self._stop_browser_sync, self._settings.browser.bin, 5.0)
                if self._browser_proc is not None:
                    try:
                        await asyncio.wait_for(self._browser_proc.wait(), timeout=1.0)
                    except Exception:
                        pass
                    self._browser_proc = None

            return await asyncio.to_thread(self._status_sync)
