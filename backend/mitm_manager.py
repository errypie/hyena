"""
Lifecycle-менеджер forward-MITM (`mitmweb` + пользовательское хранилище CA + браузер).

Не импортирует `mitmproxy` внутрь процесса Hyena — вызывает бинарник `mitmweb` как подпроцесс.
Все пути (`mitmweb`, аддон, браузер, профиль, CA, `nssdb`, `certutil`) настраиваются из Web UI и сохраняются локально.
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

_SECRET_LOG_RE = re.compile(
    r"(?i)((?:cookie|authorization|token|secret|password|session|sid|jwt)[^=\n:]{0,20}[=:]\s*)([^\s;&\"',]+)"
)
_URL_QUERY_RE = re.compile(r"(https?://[^\s\"'<>?]+)\?[^\s\"'<>]+")
_MITMWEB_TOKEN_URL_RE = re.compile(
    r"https?://(?:127\.0\.0\.1|localhost)(?::\d+)?/?\?[^\s\"'<>]*?\btoken=([A-Za-z0-9._~-]+)",
    re.IGNORECASE,
)


def _expand_user_path(raw: Optional[str]) -> str:
    if not raw or not str(raw).strip():
        return ""
    return os.path.expanduser(os.path.expandvars(str(raw).strip()))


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
    open_url: Optional[str] = None
    user_data_dir: Optional[str] = None  # пусто = стандартный профиль пользователя


class MitmSettings(BaseModel):
    proxy_port: int = 8880  # >=1024, != порт Hyena
    web_port: int = 8881
    listen_host: str = "127.0.0.1"  # ЖЁСТКО localhost (hardening): из UI не редактируется, только показ
    ssl_insecure: bool = True
    forward_hosts: List[str] = Field(default_factory=lambda: ["kalita-ift.delta.sbrf.ru"])  # пусто = все хосты
    role: str = "admin"
    hyena_url: str = "http://127.0.0.1:8000"
    mitmweb_bin: Optional[str] = None  # путь к бинарнику mitmweb (или каталогу mitm/venv)
    addon_path: Optional[str] = None  # путь к аддону (авто: <hyena>/mitm_addon/hyena_forward_bridge.py)
    confdir: Optional[str] = None  # опционально: --set confdir=... (по умолчанию ~/.mitmproxy)
    ca_cert_path: Optional[str] = None  # путь к mitmproxy-ca-cert.pem (по умолчанию ~/.mitmproxy/mitmproxy-ca-cert.pem)
    nssdb_dir: Optional[str] = None  # путь к NSS DB (по умолчанию ~/.pki/nssdb)
    certutil_bin: Optional[str] = None  # путь к certutil (по умолчанию certutil из PATH)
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


class MitmCaRequest(BaseModel):
    ca_cert_path: Optional[str] = None
    nssdb_dir: Optional[str] = None
    certutil_bin: Optional[str] = None


class MitmManager:
    """Управление подпроцессами mitmweb, пользовательским NSS CA и браузером."""

    def __init__(
        self,
        collector: LiveTrafficCollector,
        *,
        pid_file: Path = DEFAULT_PID_FILE,
        log_dir: Path = DEFAULT_LOG_DIR,
        settings_file: Optional[Path] = None,
        nssdb_dir: Optional[Path] = None,
        ca_cert_path: Optional[Path] = None,
        certutil_bin: str = "certutil",
        startup_timeout_s: float = 15.0,
    ) -> None:
        self.collector = collector
        self.pid_file = Path(pid_file)
        self.log_dir = Path(log_dir)
        self.settings_file = Path(settings_file) if settings_file is not None else None
        self._default_nssdb_dir = Path(nssdb_dir) if nssdb_dir is not None else (Path.home() / ".pki" / "nssdb")
        self._default_ca_cert_path = (
            Path(ca_cert_path)
            if ca_cert_path is not None
            else (Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem")
        )
        self._default_certutil_bin = certutil_bin
        self.startup_timeout_s = startup_timeout_s

        self._lock: Optional[asyncio.Lock] = None
        self._lock_loop: Optional[asyncio.AbstractEventLoop] = None
        self._settings = MitmSettings()
        self._pid: Optional[int] = None
        self._started_at: Optional[float] = None
        self._web_token: Optional[str] = None
        self._browser_pid: Optional[int] = None
        self._mitm_proc: Optional[asyncio.subprocess.Process] = None
        self._browser_proc: Optional[asyncio.subprocess.Process] = None
        self._reaper_tasks: Set[asyncio.Task] = set()

        self._load_saved_settings_sync()
        self._restore_from_pid_file_sync()

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    # ---------------- Загрузка/сохранение пользовательских путей и настроек ----------------

    def _load_saved_settings_sync(self) -> None:
        if not self.settings_file or not self.settings_file.is_file():
            return
        try:
            raw = json.loads(self.settings_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                raw["listen_host"] = "127.0.0.1"
                self._settings = MitmSettings.model_validate(raw)
        except Exception:
            pass

    def _save_settings_sync(self, settings: Optional[MitmSettings] = None) -> None:
        if not self.settings_file:
            return
        target = settings or self._settings
        try:
            self.settings_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.settings_file.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps(target.model_dump(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            tmp.replace(self.settings_file)
        except OSError:
            pass

    # ---------------- Разрешение всех пользовательских путей ----------------

    def _resolve_mitmweb_bin(self, explicit_bin: Optional[str]) -> str:
        raw = _expand_user_path(explicit_bin) or _expand_user_path(os.environ.get("HYENA_MITMWEB_BIN"))
        if raw:
            p = Path(raw)
            if p.is_dir():
                # Если пользователь указал каталог проекта или venv вместо самого бинарника
                for sub in (p / "mitmweb", p / "bin" / "mitmweb", p / "venv" / "bin" / "mitmweb", p / ".venv" / "bin" / "mitmweb"):
                    if sub.is_file() and os.access(str(sub), os.X_OK):
                        return str(sub)
                return str(p / "venv" / "bin" / "mitmweb")
            if os.path.sep not in raw:
                found_in_path = shutil.which(raw)
                if found_in_path:
                    return found_in_path
            return raw

        candidates = [
            Path.home() / "mitm" / "venv" / "bin" / "mitmweb",
            Path.home() / "mitm" / ".venv" / "bin" / "mitmweb",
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
        raw = _expand_user_path(explicit_addon)
        if raw:
            p = Path(raw)
            if p.is_dir():
                for name in ("hyena_forward_bridge.py", "hyena_bridge.py"):
                    cand = p / name
                    if cand.is_file():
                        return str(cand)
            return raw
        return str(DEFAULT_ADDON_PATH)

    @staticmethod
    def _resolve_browser_bin(explicit_browser: Optional[str]) -> str:
        raw = _expand_user_path(explicit_browser)
        if raw:
            if os.path.sep not in raw:
                found = shutil.which(raw)
                if found:
                    return found
            return raw
        for cand in ("/usr/bin/sberbrowser-browser", "/usr/bin/sberbrowser-browser-stable"):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        return "/usr/bin/sberbrowser-browser"

    @staticmethod
    def _resolve_confdir(explicit_confdir: Optional[str]) -> Optional[Path]:
        raw = _expand_user_path(explicit_confdir)
        return Path(raw) if raw else None

    def _resolve_ca_cert_path(self, settings: Optional[MitmSettings] = None) -> Path:
        st = settings or self._settings
        raw = _expand_user_path(st.ca_cert_path)
        if raw:
            p = Path(raw)
            if p.is_dir():
                return p / "mitmproxy-ca-cert.pem"
            return p
        conf = self._resolve_confdir(st.confdir)
        if conf is not None:
            return conf / "mitmproxy-ca-cert.pem"
        return self._default_ca_cert_path

    def _resolve_nssdb_dir(self, settings: Optional[MitmSettings] = None) -> Path:
        st = settings or self._settings
        raw = _expand_user_path(st.nssdb_dir)
        if raw:
            if raw.startswith("sql:"):
                raw = raw[4:]
            return Path(raw)
        return self._default_nssdb_dir

    def _resolve_certutil_bin(self, settings: Optional[MitmSettings] = None) -> str:
        st = settings or self._settings
        raw = _expand_user_path(st.certutil_bin) or self._default_certutil_bin
        if os.path.sep not in raw:
            return shutil.which(raw) or raw
        return raw

    def _inspect_paths_sync(self, settings: Optional[MitmSettings] = None) -> Dict[str, Any]:
        st = settings or self._settings
        m_bin = self._resolve_mitmweb_bin(st.mitmweb_bin)
        a_path = self._resolve_addon_path(st.addon_path)
        b_bin = self._resolve_browser_bin(st.browser.bin)
        ca_path = self._resolve_ca_cert_path(st)
        nss_dir = self._resolve_nssdb_dir(st)
        cu_bin = self._resolve_certutil_bin(st)
        cu_exists = bool(
            (os.path.isfile(cu_bin) and os.access(cu_bin, os.X_OK))
            or (os.path.sep not in cu_bin and shutil.which(cu_bin))
        )
        return {
            "mitmweb_bin": {
                "resolved": m_bin,
                "exists": bool(os.path.isfile(m_bin) and os.access(m_bin, os.X_OK)),
            },
            "addon_path": {
                "resolved": a_path,
                "exists": os.path.isfile(a_path),
            },
            "browser_bin": {
                "resolved": b_bin,
                "exists": bool(os.path.isfile(b_bin) and os.access(b_bin, os.X_OK)),
            },
            "ca_cert_path": {
                "resolved": str(ca_path),
                "exists": ca_path.is_file(),
            },
            "nssdb_dir": {
                "resolved": str(nss_dir),
                "exists": nss_dir.is_dir(),
            },
            "certutil_bin": {
                "resolved": cu_bin,
                "exists": cu_exists,
            },
        }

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

    def _extract_web_token_sync(self, log_path: Path) -> Optional[str]:
        """Извлекает одноразовый токен веб-интерфейса mitmweb из его стартового лога."""
        try:
            if not log_path.is_file():
                return None
            # Стартовая строка 'Web server listening at http://127.0.0.1:8881/?token=...' пишется в начало лога
            with open(log_path, "rb") as fh:
                head = fh.read(32_768).decode("utf-8", errors="replace")
            match = _MITMWEB_TOKEN_URL_RE.search(head)
            if match:
                return match.group(1)
        except OSError:
            pass
        return None

    def _build_web_url(self, web_port: int, token: Optional[str]) -> str:
        if token:
            return f"http://127.0.0.1:{web_port}/?token={token}"
        return f"http://127.0.0.1:{web_port}/"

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
            "web_token": self._web_token,
            "browser_pid": self._browser_pid,
            "settings": self._settings.model_dump(),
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
            if pid > 0 and self._is_pid_alive_sync(pid):
                self._pid = pid
                self._started_at = float(parsed.get("started_at") or time.time())
                tok = parsed.get("web_token")
                self._web_token = str(tok).strip() if isinstance(tok, str) and tok.strip() else None
                b_pid = parsed.get("browser_pid")
                self._browser_pid = int(b_pid) if isinstance(b_pid, int) and b_pid > 0 else None
                if isinstance(parsed.get("settings"), dict):
                    saved_st = dict(parsed["settings"])
                    saved_st["listen_host"] = "127.0.0.1"
                    self._settings = MitmSettings.model_validate(saved_st)
                else:
                    self._settings.proxy_port = int(parsed.get("proxy_port") or self._settings.proxy_port)
                    self._settings.web_port = int(parsed.get("web_port") or self._settings.web_port)
                    self._settings.listen_host = "127.0.0.1"
            else:
                self._remove_pid_file_sync()
        except Exception:
            pass

    def _validate_settings(self, settings: MitmSettings, *, require_binaries: bool = True) -> Tuple[str, str]:
        if settings.listen_host != "127.0.0.1":
            raise MitmManagerError(
                400,
                "MITM_INVALID_HOST",
                "Слушатель MITM-прокси разрешён только на локальном интерфейсе 127.0.0.1.",
            )

        parsed_hyena = urlparse(settings.hyena_url.strip())
        if parsed_hyena.scheme not in ("http", "https") or parsed_hyena.hostname not in ("127.0.0.1", "localhost"):
            raise MitmManagerError(
                400,
                "MITM_INVALID_HYENA_URL",
                "Адрес коллектора Hyena должен указывать на локальный интерфейс 127.0.0.1.",
            )
        hyena_port = parsed_hyena.port or (443 if parsed_hyena.scheme == "https" else 80)

        for label, port in (("прокси", settings.proxy_port), ("веб-интерфейса mitmweb", settings.web_port)):
            if not isinstance(port, int) or port < 1024 or port > 65535 or port == hyena_port:
                raise MitmManagerError(
                    400,
                    "MITM_INVALID_PORT",
                    f"Недопустимый порт {label} ({port}): укажите порт 1024–65535, отличный от порта Hyena ({hyena_port}).",
                )
        if settings.proxy_port == settings.web_port:
            raise MitmManagerError(
                400,
                "MITM_INVALID_PORT",
                "Порт прокси и порт веб-интерфейса mitmweb не должны совпадать.",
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
                    f"Исполняемый файл mitmweb не найден по пути: {mitmweb_bin}. Укажите ваш путь к mitmweb в форме.",
                )
            if not os.path.isfile(addon_path):
                raise MitmManagerError(
                    400,
                    "MITM_ADDON_NOT_FOUND",
                    f"Скрипт аддона не найден по пути: {addon_path}. Укажите корректный путь к аддону в форме.",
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

    # ---------------- Проверка и установка доверия CA в NSS DB ----------------

    def _apply_ca_overrides(self, req: Optional[MitmCaRequest]) -> None:
        if req is None:
            return
        changed = False
        if req.ca_cert_path is not None:
            self._settings.ca_cert_path = req.ca_cert_path.strip() or None
            changed = True
        if req.nssdb_dir is not None:
            self._settings.nssdb_dir = req.nssdb_dir.strip() or None
            changed = True
        if req.certutil_bin is not None:
            self._settings.certutil_bin = req.certutil_bin.strip() or None
            changed = True
        if changed:
            self._save_settings_sync(self._settings)

    def _run_certutil_sync(self, args: List[str], settings: Optional[MitmSettings] = None) -> subprocess.CompletedProcess:
        cu_bin = self._resolve_certutil_bin(settings)
        nss_dir = self._resolve_nssdb_dir(settings)
        try:
            return subprocess.run(
                [cu_bin, "-d", f"sql:{nss_dir}", *args],
                capture_output=True,
                text=True,
                timeout=8.0,
                check=False,
            )
        except FileNotFoundError:
            raise MitmManagerError(
                503,
                "CERTUTIL_NOT_FOUND",
                f"Утилита certutil не найдена ({cu_bin}). Укажите путь к certutil или установите libnss3-tools.",
            ) from None
        except subprocess.TimeoutExpired:
            raise MitmManagerError(
                503,
                "CERTUTIL_TIMEOUT",
                "Превышено время ожидания ответа от certutil.",
            ) from None

    def _is_ca_trusted_sync(self, settings: Optional[MitmSettings] = None) -> bool:
        nss_dir = self._resolve_nssdb_dir(settings)
        if not nss_dir.is_dir():
            return False
        cu_bin = self._resolve_certutil_bin(settings)
        try:
            res = subprocess.run(
                [cu_bin, "-d", f"sql:{nss_dir}", "-L", "-n", "mitmproxy"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False
        if res.returncode != 0:
            return False
        try:
            lst = subprocess.run(
                [cu_bin, "-d", f"sql:{nss_dir}", "-L"],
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

    def _trust_ca_sync(self, settings: Optional[MitmSettings] = None) -> Dict[str, Any]:
        st = settings or self._settings
        if self._is_ca_trusted_sync(st):
            return {"ca_trusted": True, "already_trusted": True}

        ca_path = self._resolve_ca_cert_path(st)
        if not ca_path.is_file():
            raise MitmManagerError(
                400,
                "CA_CERT_NOT_FOUND",
                f"Файл сертификата {ca_path} не найден. Запустите mitmweb для генерации CA или укажите верный путь к PEM-файлу.",
            )

        nss_dir = self._resolve_nssdb_dir(st)
        nss_dir.mkdir(parents=True, exist_ok=True)
        if not (nss_dir / "cert9.db").exists() and not (nss_dir / "cert8.db").exists():
            init_res = self._run_certutil_sync(["-N", "--empty-password"], st)
            if init_res.returncode != 0:
                raise MitmManagerError(
                    503,
                    "NSSDB_INIT_FAILED",
                    f"Не удалось инициализировать хранилище сертификатов {nss_dir}.",
                )

        self._run_certutil_sync(["-D", "-n", "mitmproxy"], st)
        add_res = self._run_certutil_sync(
            ["-A", "-t", "C,,", "-n", "mitmproxy", "-i", str(ca_path)],
            st,
        )
        if add_res.returncode != 0 or not self._is_ca_trusted_sync(st):
            raise MitmManagerError(
                503,
                "CA_TRUST_FAILED",
                f"Не удалось добавить сертификат {ca_path} в доверенные ({nss_dir}).",
            )
        return {"ca_trusted": True, "already_trusted": False}

    def _untrust_ca_sync(self, settings: Optional[MitmSettings] = None) -> Dict[str, Any]:
        st = settings or self._settings
        nss_dir = self._resolve_nssdb_dir(st)
        if not nss_dir.is_dir():
            return {"ca_trusted": False, "already_untrusted": True}

        check = self._run_certutil_sync(["-L", "-n", "mitmproxy"], st)
        if check.returncode != 0:
            return {"ca_trusted": False, "already_untrusted": True}

        for _ in range(4):
            del_res = self._run_certutil_sync(["-D", "-n", "mitmproxy"], st)
            if del_res.returncode != 0:
                break
            recheck = self._run_certutil_sync(["-L", "-n", "mitmproxy"], st)
            if recheck.returncode != 0:
                break

        if self._is_ca_trusted_sync(st):
            raise MitmManagerError(
                503,
                "CA_UNTRUST_FAILED",
                f"Не удалось отозвать доверие сертификату mitmproxy из {nss_dir}.",
            )
        return {"ca_trusted": False, "already_untrusted": False}

    async def trust_ca(self, req: Optional[MitmCaRequest] = None) -> Dict[str, Any]:
        async with self._get_lock():
            await asyncio.to_thread(self._apply_ca_overrides, req)
            return await asyncio.to_thread(self._trust_ca_sync, self._settings)

    async def untrust_ca(self, req: Optional[MitmCaRequest] = None) -> Dict[str, Any]:
        async with self._get_lock():
            await asyncio.to_thread(self._apply_ca_overrides, req)
            return await asyncio.to_thread(self._untrust_ca_sync, self._settings)

    async def save_settings(self, settings: MitmSettings) -> Dict[str, Any]:
        async with self._get_lock():
            self._validate_settings(settings, require_binaries=False)
            running, _, _ = await asyncio.to_thread(self._mitm_state_sync)
            if running:
                # Пока прокси работает, сохраняем пути к браузеру/CA/NSS, не сбивая активные порты живого процесса
                self._settings.ca_cert_path = settings.ca_cert_path
                self._settings.nssdb_dir = settings.nssdb_dir
                self._settings.certutil_bin = settings.certutil_bin
                self._settings.confdir = settings.confdir
                self._settings.mitmweb_bin = settings.mitmweb_bin
                self._settings.addon_path = settings.addon_path
                self._settings.browser = settings.browser
                await asyncio.to_thread(self._save_settings_sync, settings)
                st_out = await asyncio.to_thread(self._status_sync)
                st_out["paths_check"] = await asyncio.to_thread(self._inspect_paths_sync, settings)
                st_out["settings"] = settings.model_dump()
                return st_out
            self._settings = settings
            await asyncio.to_thread(self._save_settings_sync, settings)
            return await asyncio.to_thread(self._status_sync)

    # ---------------- Поиск, остановка и запуск браузера ----------------

    def _scan_browser_processes_sync(self, browser_bin: str) -> Tuple[List[Tuple[int, str]], List[int]]:
        resolved_bin = self._resolve_browser_bin(browser_bin)
        candidates: Set[str] = set()
        for raw_b in (browser_bin, resolved_bin):
            if raw_b:
                candidates.add(raw_b)
                try:
                    candidates.add(os.path.realpath(raw_b))
                except OSError:
                    pass
        is_sber = "sberbrowser" in (resolved_bin or "").lower()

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
            if pid == my_pid or "crashpad" in args:
                continue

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
            if "--type=" in args or ppid in matched_rows:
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
            self._web_token = None
            self._remove_pid_file_sync()
        uptime_s = int(max(0.0, time.time() - self._started_at)) if (running and self._started_at) else 0
        return running, (pid if running else None), uptime_s

    def _status_sync(self) -> Dict[str, Any]:
        running, active_pid, uptime_s = self._mitm_state_sync()
        ca_trusted = self._is_ca_trusted_sync(self._settings)
        browser_info = self._browser_status_sync(self._settings.browser.bin, self._settings.proxy_port)
        log_path = self._mitm_log_path(self._settings.proxy_port)
        if running and not self._web_token:
            detected = self._extract_web_token_sync(log_path)
            if detected:
                self._web_token = detected
                self._write_pid_file_sync()
        active_token = self._web_token if running else None
        return {
            "mitmweb": {
                "running": running,
                "pid": active_pid,
                "proxy_port": self._settings.proxy_port,
                "web_port": self._settings.web_port,
                "listen_host": "127.0.0.1",
                "uptime_s": uptime_s,
                "web_token_present": bool(active_token),
                "web_url": self._build_web_url(self._settings.web_port, active_token),
                "role": self._settings.role,
                "forward_hosts": list(self._settings.forward_hosts),
                "ssl_insecure": self._settings.ssl_insecure,
                "open_url": self._settings.browser.open_url or "",
                "log_path": str(log_path),
            },
            "ca_trusted": ca_trusted,
            "browser": browser_info,
            "settings": self._settings.model_dump(),
            "paths_check": self._inspect_paths_sync(self._settings),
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
            settings = MitmSettings.model_validate(
                req.model_dump(exclude={"launch_browser", "confirm_browser_restart"})
            )
            mitmweb_bin, addon_path = self._validate_settings(settings, require_binaries=True)

            if req.launch_browser:
                b_bin = self._resolve_browser_bin(settings.browser.bin)
                if not b_bin or not (os.path.isfile(b_bin) and os.access(b_bin, os.X_OK)):
                    raise MitmManagerError(
                        400,
                        "BROWSER_BIN_NOT_FOUND",
                        f"Исполняемый файл браузера не найден по пути: {b_bin or 'не задан'}. Укажите верный путь в форме.",
                    )
                main_procs, _ = await asyncio.to_thread(self._scan_browser_processes_sync, b_bin)
                if main_procs and not req.confirm_browser_restart:
                    raise MitmManagerError(
                        409,
                        "BROWSER_RESTART_REQUIRED",
                        "Браузер уже запущен. Подтвердите перезапуск текущего сеанса (вкладки будут восстановлены), чтобы применить флаги прокси.",
                    )

            await asyncio.to_thread(self._save_settings_sync, settings)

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
                self._settings.browser = settings.browser
                self._settings.ca_cert_path = settings.ca_cert_path
                self._settings.nssdb_dir = settings.nssdb_dir
                self._settings.certutil_bin = settings.certutil_bin
                self._settings.confdir = settings.confdir
            else:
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
                conf_dir = self._resolve_confdir(settings.confdir)
                if conf_dir is not None:
                    cmd.extend(["--set", f"confdir={conf_dir}"])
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
                self._web_token = None
                # Дождёмся сброса буфера stdout mitmweb со строкой '?token=...' (обычно <100 мс)
                tok_deadline = time.monotonic() + 1.2
                while time.monotonic() < tok_deadline:
                    tok = await asyncio.to_thread(self._extract_web_token_sync, log_path)
                    if tok:
                        self._web_token = tok
                        break
                    if not await asyncio.to_thread(
                        self._is_port_listening_sync, "127.0.0.1", settings.web_port
                    ):
                        await asyncio.sleep(0.08)
                        continue
                    await asyncio.sleep(0.08)
                    tok = await asyncio.to_thread(self._extract_web_token_sync, log_path)
                    if tok:
                        self._web_token = tok
                    break
                await asyncio.to_thread(self._write_pid_file_sync)

            if req.launch_browser:
                await self._launch_browser_unlocked(self._settings, req.confirm_browser_restart)

            return await asyncio.to_thread(self._status_sync)

    async def _launch_browser_unlocked(self, settings: MitmSettings, confirm_restart: bool) -> None:
        ca_ok = await asyncio.to_thread(self._is_ca_trusted_sync, settings)
        if not ca_ok:
            ca_path = self._resolve_ca_cert_path(settings)
            ca_deadline = time.monotonic() + 3.0
            while not ca_path.is_file() and time.monotonic() < ca_deadline:
                await asyncio.sleep(0.15)
            await asyncio.to_thread(self._trust_ca_sync, settings)

        b_cfg = settings.browser
        b_bin = self._resolve_browser_bin(b_cfg.bin)
        main_procs, _ = await asyncio.to_thread(self._scan_browser_processes_sync, b_bin)
        if main_procs:
            if not confirm_restart:
                raise MitmManagerError(
                    409,
                    "BROWSER_RESTART_REQUIRED",
                    "Браузер уже запущен. Подтвердите перезапуск текущего сеанса (вкладки восстановятся).",
                )
            await asyncio.to_thread(self._stop_browser_sync, b_bin, 5.0)

        b_cmd: List[str] = [
            b_bin,
            f"--password-store={(b_cfg.password_store or 'basic').strip()}",
            f"--proxy-server=http://127.0.0.1:{settings.proxy_port}",
        ]
        custom_profile = _expand_user_path(b_cfg.user_data_dir)
        if custom_profile:
            b_cmd.append(f"--user-data-dir={custom_profile}")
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
            self._web_token = None
            await asyncio.to_thread(self._remove_pid_file_sync)

            if stop_browser:
                await asyncio.to_thread(
                    self._stop_browser_sync,
                    self._resolve_browser_bin(self._settings.browser.bin),
                    5.0,
                )
                if self._browser_proc is not None:
                    try:
                        await asyncio.wait_for(self._browser_proc.wait(), timeout=1.0)
                    except Exception:
                        pass
                    self._browser_proc = None

            return await asyncio.to_thread(self._status_sync)
