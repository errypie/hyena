import React, { useEffect, useState } from 'react';
import { Dialog, Empty, Icon, when } from './ui';
import { deleteCollectorRoleAuth, readJson, setCollectorRoleAuth } from './requests';

function formatUptime(seconds) {
  const s = Number(seconds) || 0;
  if (s < 60) return `${s} с`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return `${m} мин ${rem} с`;
  const h = Math.floor(m / 60);
  return `${h} ч ${m % 60} мин`;
}

async function callMitmApi(url, options, fallback) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    const detail = typeof data?.detail === 'string' ? data.detail : fallback;
    const codePart = data?.code ? ` [${res.status} · ${data.code}]` : ` [HTTP ${res.status}]`;
    const err = new Error(`${detail}${codePart}`);
    err.status = res.status;
    err.code = data?.code || '';
    err.logTail = data?.log_tail || '';
    throw err;
  }
  return data;
}

function PathHint({ info, pendingLabel }) {
  if (!info?.resolved) return null;
  return (
    <span className={'meta mono ' + (info.exists ? 'ok' : 'warn')}>
      {info.exists ? '✓ Найден: ' : `✕ ${pendingLabel || 'Не найден'}: `}
      {info.resolved}
    </span>
  );
}

export function Collector({ onStarted, knownGroups = [] }) {
  const [mitmStatus, setMitmStatus] = useState(null);
  const [hydrated, setHydrated] = useState(false);

  const [proxyPort, setProxyPort] = useState('8880');
  const [webPort, setWebPort] = useState('8881');
  const [forwardHosts, setForwardHosts] = useState('kalita-ift.delta.sbrf.ru');
  const [role, setRole] = useState('admin');
  const [sslInsecure, setSslInsecure] = useState(true);
  const [openUrl, setOpenUrl] = useState('https://kalita-ift.delta.sbrf.ru/');

  // Пользовательские пути (сохраняются на бэкенде в data/mitm_settings.json)
  const [mitmwebBin, setMitmwebBin] = useState('');
  const [addonPath, setAddonPath] = useState('');
  const [browserBin, setBrowserBin] = useState('/usr/bin/sberbrowser-browser');
  const [passwordStore, setPasswordStore] = useState('basic');
  const [userDataDir, setUserDataDir] = useState('');
  const [confdir, setConfdir] = useState('');
  const [caCertPath, setCaCertPath] = useState('');
  const [nssdbDir, setNssdbDir] = useState('');
  const [certutilBin, setCertutilBin] = useState('');
  const [hyenaUrl, setHyenaUrl] = useState('http://127.0.0.1:8000');

  const [targetName, setTargetName] = useState('Kalita IFT — MITM');
  const [groupName, setGroupName] = useState('');
  const [copiedWebUrl, setCopiedWebUrl] = useState(false);
  const [fuzzingEnabled, setFuzzingEnabled] = useState(true);
  const [checkIdor, setCheckIdor] = useState(true);
  const [reuseDomainEndpoints, setReuseDomainEndpoints] = useState(true);
  const [crawlEnabled, setCrawlEnabled] = useState(false);
  const [includeUnauth, setIncludeUnauth] = useState(true);

  // Дополнительные куки и заголовки других учёток прямо для запуска из MITM-буфера
  const [roleDrafts, setRoleDrafts] = useState({
    admin: { cookies: '', headers: '' },
    user: { cookies: '', headers: '' },
    user_b: { cookies: '', headers: '' },
  });
  const [savingRole, setSavingRole] = useState('');
  const [stopBrowserToo, setStopBrowserToo] = useState(false);
  const [restoreLastSession, setRestoreLastSession] = useState(true);

  const [busyAction, setBusyAction] = useState('');
  const [confirmRestartOpen, setConfirmRestartOpen] = useState(false);
  const [message, setMessage] = useState('');
  const [errorState, setErrorState] = useState(null);
  const [startingScan, setStartingScan] = useState(false);

  function applySavedSettings(st) {
    if (!st) return;
    if (st.proxy_port) setProxyPort(String(st.proxy_port));
    if (st.web_port) setWebPort(String(st.web_port));
    if (Array.isArray(st.forward_hosts)) setForwardHosts(st.forward_hosts.join(', '));
    if (st.role) setRole(st.role);
    if (typeof st.ssl_insecure === 'boolean') setSslInsecure(st.ssl_insecure);
    if (st.hyena_url) setHyenaUrl(st.hyena_url);

    setMitmwebBin(st.mitmweb_bin || '');
    setAddonPath(st.addon_path || '');
    setConfdir(st.confdir || '');
    setCaCertPath(st.ca_cert_path || '');
    setNssdbDir(st.nssdb_dir || '');
    setCertutilBin(st.certutil_bin || '');

    if (st.browser) {
      if (st.browser.bin) setBrowserBin(st.browser.bin);
      if (st.browser.password_store) setPasswordStore(st.browser.password_store);
      if (typeof st.browser.restore_last_session === 'boolean') {
        setRestoreLastSession(st.browser.restore_last_session);
      }
      if (st.browser.open_url !== undefined && st.browser.open_url !== null) {
        setOpenUrl(st.browser.open_url);
      }
      setUserDataDir(st.browser.user_data_dir || '');
    }
  }

  async function loadStatus() {
    try {
      const res = await fetch('/api/mitm/status');
      if (!res.ok) return;
      const data = await res.json();
      setMitmStatus(data);
      if (!hydrated && data?.settings) {
        applySavedSettings(data.settings);
        setHydrated(true);
      }
    } catch {
      // Игнорируем кратковременные сетевые сбои при фоновом опросе.
    }
  }

  useEffect(() => {
    loadStatus();
    const timer = setInterval(loadStatus, 2500);
    return () => clearInterval(timer);
  }, [hydrated]);

  function buildSettingsPayload(extra = {}) {
    const hosts = forwardHosts
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      proxy_port: Number(proxyPort) || 8880,
      web_port: Number(webPort) || 8881,
      listen_host: '127.0.0.1',
      ssl_insecure: Boolean(sslInsecure),
      forward_hosts: hosts,
      role: role.trim() || 'admin',
      hyena_url: hyenaUrl.trim() || 'http://127.0.0.1:8000',
      mitmweb_bin: mitmwebBin.trim() || null,
      addon_path: addonPath.trim() || null,
      confdir: confdir.trim() || null,
      ca_cert_path: caCertPath.trim() || null,
      nssdb_dir: nssdbDir.trim() || null,
      certutil_bin: certutilBin.trim() || null,
      browser: {
        bin: browserBin.trim() || '/usr/bin/sberbrowser-browser',
        password_store: passwordStore.trim() || 'basic',
        restore_last_session: Boolean(restoreLastSession),
        open_url: openUrl.trim() || null,
        user_data_dir: userDataDir.trim() || null,
      },
      ...extra,
    };
  }

  function buildCaPayload() {
    return {
      ca_cert_path: caCertPath.trim() || null,
      nssdb_dir: nssdbDir.trim() || null,
      certutil_bin: certutilBin.trim() || null,
    };
  }

  function resetFeedback() {
    setMessage('');
    setErrorState(null);
  }

  function recordError(err, fallback) {
    setErrorState({
      text: err?.message || fallback,
      logTail: err?.logTail || '',
    });
  }

  async function handleSavePaths() {
    resetFeedback();
    setBusyAction('save');
    try {
      const data = await callMitmApi(
        '/api/mitm/settings',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildSettingsPayload()),
        },
        'Не удалось сохранить пути и настройки'
      );
      setMitmStatus(data);
      setMessage('Пути и настройки сохранены (data/mitm_settings.json) и проверены.');
    } catch (e) {
      recordError(e, 'Ошибка сохранения настроек');
    } finally {
      setBusyAction('');
    }
  }

  async function handleStartProxy() {
    resetFeedback();
    setBusyAction('start');
    try {
      const data = await callMitmApi(
        '/api/mitm/start',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildSettingsPayload({ launch_browser: false })),
        },
        'Не удалось запустить MITM-прокси'
      );
      setMitmStatus(data);
      setMessage(`Прокси mitmweb запущен на 127.0.0.1:${data.mitmweb?.proxy_port} (PID ${data.mitmweb?.pid}).`);
    } catch (e) {
      recordError(e, 'Ошибка запуска прокси');
    } finally {
      setBusyAction('');
    }
  }

  async function handleStopProxy() {
    resetFeedback();
    setBusyAction('stop');
    try {
      const data = await callMitmApi(
        '/api/mitm/stop',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ stop_browser: stopBrowserToo }),
        },
        'Не удалось остановить MITM-прокси'
      );
      setMitmStatus(data);
      setMessage(stopBrowserToo ? 'Прокси mitmweb и браузер остановлены.' : 'Прокси mitmweb остановлен, порты освобождены.');
    } catch (e) {
      recordError(e, 'Ошибка остановки прокси');
    } finally {
      setBusyAction('');
    }
  }

  async function handleTrustCa() {
    resetFeedback();
    setBusyAction('trust');
    try {
      await callMitmApi(
        '/api/mitm/trust-ca',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildCaPayload()),
        },
        'Не удалось установить доверие CA'
      );
      await loadStatus();
      setMessage('Сертификат mitmproxy добавлен в доверенные хранилища браузера.');
    } catch (e) {
      recordError(e, 'Ошибка установки доверия CA');
    } finally {
      setBusyAction('');
    }
  }

  async function handleUntrustCa() {
    resetFeedback();
    setBusyAction('untrust');
    try {
      await callMitmApi(
        '/api/mitm/untrust-ca',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(buildCaPayload()),
        },
        'Не удалось отозвать доверие CA'
      );
      await loadStatus();
      setMessage('Доверие сертификату mitmproxy отозвано.');
    } catch (e) {
      recordError(e, 'Ошибка отзыва доверия CA');
    } finally {
      setBusyAction('');
    }
  }

  async function handleConfirmLaunchBrowser() {
    setConfirmRestartOpen(false);
    resetFeedback();
    setBusyAction('browser');
    try {
      const data = await callMitmApi(
        '/api/mitm/start',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(
            buildSettingsPayload({
              launch_browser: true,
              confirm_browser_restart: true,
            })
          ),
        },
        'Не удалось запустить браузер через прокси'
      );
      setMitmStatus(data);
      setMessage(
        `Браузер запущен через 127.0.0.1:${data.mitmweb?.proxy_port}` +
          (data.browser?.pid ? ` (PID ${data.browser.pid}).` : '.')
      );
    } catch (e) {
      recordError(e, 'Ошибка запуска браузера через прокси');
    } finally {
      setBusyAction('');
    }
  }

  function parseExtraHeaders(rawText) {
    const out = {};
    for (const line of (rawText || '').split('\n')) {
      const idx = line.indexOf(':');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k && v) out[k] = v;
      }
    }
    return out;
  }

  function updateRoleDraft(rName, field, val) {
    setRoleDrafts((prev) => ({
      ...prev,
      [rName]: { ...(prev[rName] || { cookies: '', headers: '' }), [field]: val },
    }));
  }

  async function handleSaveRoleToBuffer(rName, privLevel) {
    resetFeedback();
    const draft = roleDrafts[rName] || {};
    const cookies = (draft.cookies || '').trim();
    const headers = parseExtraHeaders(draft.headers);
    if (!cookies && Object.keys(headers).length === 0) {
      recordError(new Error(`Вставьте Cookie или заголовки для роли «${rName}»`), 'Пустые данные роли');
      return;
    }
    setSavingRole(rName);
    try {
      await setCollectorRoleAuth({
        name: rName,
        privilege_level: privLevel,
        cookies,
        headers,
      });
      updateRoleDraft(rName, 'cookies', '');
      updateRoleDraft(rName, 'headers', '');
      await loadStatus();
      setMessage(`Куки/заголовки для роли «${rName}» добавлены в живой буфер.`);
    } catch (e) {
      recordError(e, `Не удалось сохранить роль ${rName}`);
    } finally {
      setSavingRole('');
    }
  }

  async function handleRemoveRoleFromBuffer(rName) {
    resetFeedback();
    setSavingRole(rName);
    try {
      await deleteCollectorRoleAuth(rName);
      await loadStatus();
      setMessage(`Сессия роли «${rName}» удалена из буфера.`);
    } catch (e) {
      recordError(e, `Не удалось удалить роль ${rName}`);
    } finally {
      setSavingRole('');
    }
  }

  function buildExtraRolesForStart() {
    const levels = { admin: 100, user: 10, user_b: 10 };
    const list = [];
    for (const [rName, draft] of Object.entries(roleDrafts)) {
      const cookies = (draft?.cookies || '').trim();
      const headers = parseExtraHeaders(draft?.headers || '');
      if (cookies || Object.keys(headers).length > 0) {
        list.push({
          name: rName,
          privilege_level: levels[rName] ?? 10,
          cookies,
          headers,
        });
      }
    }
    return list;
  }

  async function handleClearBuffer() {
    resetFeedback();
    await fetch('/api/collector/clear', { method: 'POST' });
    await loadStatus();
  }

  async function handleStartFromBuffer() {
    resetFeedback();
    setStartingScan(true);
    try {
      const buf = mitmStatus?.buffer;
      const firstHost = forwardHosts
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)[0];
      let fallbackUrl = '';
      if (openUrl.trim().startsWith('http')) {
        try {
          fallbackUrl = new URL(openUrl.trim()).origin;
        } catch {
          fallbackUrl = '';
        }
      }
      if (!fallbackUrl && firstHost) {
        fallbackUrl = `https://${firstHost}`;
      }
      const baseUrl = buf?.inferred_base_url || fallbackUrl;
      const extraRoles = buildExtraRolesForStart();

      const res = await fetch('/api/collector/start-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_name: targetName.trim() || firstHost || 'MITM Scan',
          group_name: groupName.trim(),
          base_url: baseUrl,
          crawl_enabled: crawlEnabled,
          fuzzing_enabled: fuzzingEnabled,
          check_idor: checkIdor,
          reuse_domain_endpoints: reuseDomainEndpoints,
          include_unauth: includeUnauth,
          extra_roles: extraRoles,
          llm_provider: 'auto',
        }),
      });
      const data = await readJson(res, 'Не удалось запустить скан из буфера');
      onStarted(data.scan_id);
    } catch (e) {
      recordError(e, 'Не удалось запустить скан');
    } finally {
      setStartingScan(false);
    }
  }

  const mw = mitmStatus?.mitmweb;
  const br = mitmStatus?.browser;
  const caTrusted = Boolean(mitmStatus?.ca_trusted);
  const pathsCheck = mitmStatus?.paths_check || {};
  const buffer = mitmStatus?.buffer;
  const roleEntries = Object.entries(buffer?.roles || {});
  const activeWebPort = mw?.web_port || Number(webPort) || 8881;
  const mitmWebUrl = mw?.web_url || `http://127.0.0.1:${activeWebPort}/`;
  const hasWebToken = Boolean(mw?.web_token_present);

  function handleCopyWebUrl() {
    navigator.clipboard?.writeText(mitmWebUrl);
    setCopiedWebUrl(true);
    setTimeout(() => setCopiedWebUrl(false), 1600);
  }

  return <>
    <header className="page-head">
      <div>
        <h1>Сбор трафика</h1>
        <p>Управление локальным forward-MITM (mitmweb и браузер) для сбора карты API и сессий SSO</p>
      </div>
      {(buffer?.unique_endpoints > 0 || reuseDomainEndpoints) && (
        <button className="btn primary" disabled={startingScan} onClick={handleStartFromBuffer}>
          <Icon name="spark" />
          {startingScan
            ? 'Запуск…'
            : buffer?.unique_endpoints > 0
            ? `Запустить RBAC + IDOR (${buffer.unique_endpoints} API)`
            : 'Запустить по накопленным API домена'}
        </button>
      )}
    </header>

    <div className="stack">
      <section className="card detail-block stack">
        <div className="split" style={{ flexWrap: 'wrap', gap: 10 }}>
          <h3 style={{ margin: 0 }}>MITM-прокси</h3>
          <div className="actions">
            <span className={'pill ' + (mw?.running ? 'pill-ok' : 'pill-muted')}>
              {mw?.running
                ? `mitmweb активен · PID ${mw.pid} · ${formatUptime(mw.uptime_s)}`
                : 'mitmweb остановлен'}
            </span>
            <span className={'pill ' + (caTrusted ? 'pill-ok' : 'pill-warn')}>
              {caTrusted ? 'CA в доверенных' : 'CA не доверен'}
            </span>
            <span className={'pill ' + (br?.running_via_proxy ? 'pill-ok' : 'pill-muted')}>
              {br?.running_via_proxy
                ? `Браузер через прокси · PID ${br.pid}`
                : br?.session_running
                ? 'Браузер запущен без прокси'
                : 'Браузер не запущен'}
            </span>
          </div>
        </div>

        <div className="form-grid">
          <label className="field">Интерфейс прослушивания (зафиксирован)
            <input value="127.0.0.1" readOnly disabled aria-readonly="true" className="mono" />
          </label>
          <label className="field">Роль для записи в буфер
            <select value={role} onChange={(e) => setRole(e.target.value)} style={{ maxWidth: 'none' }}>
              <option value="admin">admin (Администратор)</option>
              <option value="user">user (Пользователь А)</option>
              <option value="user_b">user_b (Пользователь Б · IDOR)</option>
            </select>
          </label>
          <label className="field">Порт forward-прокси (proxy_port)
            <input
              type="number"
              min="1024"
              max="65535"
              value={proxyPort}
              onChange={(e) => setProxyPort(e.target.value)}
            />
          </label>
          <label className="field">Порт UI mitmweb (web_port)
            <input
              type="number"
              min="1024"
              max="65535"
              value={webPort}
              onChange={(e) => setWebPort(e.target.value)}
            />
          </label>
          <label className="field">Фильтр целевых хостов (через запятую; пусто — все хосты)
            <input
              value={forwardHosts}
              onChange={(e) => setForwardHosts(e.target.value)}
              placeholder="kalita-ift.delta.sbrf.ru"
              spellCheck={false}
            />
          </label>
          <label className="field">Открываемый URL при старте браузера (open_url)
            <input
              value={openUrl}
              onChange={(e) => setOpenUrl(e.target.value)}
              placeholder="https://kalita-ift.delta.sbrf.ru/"
              spellCheck={false}
            />
          </label>
        </div>

        <div className="stack" style={{ gap: 12, paddingTop: 6, borderTop: '1px solid var(--line)' }}>
          <div className="split" style={{ flexWrap: 'wrap', gap: 10 }}>
            <strong style={{ fontSize: 14 }}>Пути к бинарникам, сертификатам и профилю (поддерживаются ~ и $HOME)</strong>
            <button
              className="btn small"
              disabled={Boolean(busyAction)}
              onClick={handleSavePaths}
            >
              {busyAction === 'save' ? 'Проверка…' : 'Сохранить и проверить пути'}
            </button>
          </div>

          <div className="form-grid">
            <label className="field">Путь к mitmweb (бинарник или папка проекта/venv)
              <input
                value={mitmwebBin}
                onChange={(e) => setMitmwebBin(e.target.value)}
                placeholder="~/mitm/venv/bin/mitmweb (пусто — автопоиск)"
                spellCheck={false}
                className="mono"
              />
              <PathHint info={pathsCheck.mitmweb_bin} />
            </label>

            <label className="field">Путь к браузеру (browser.bin)
              <input
                value={browserBin}
                onChange={(e) => setBrowserBin(e.target.value)}
                placeholder="/usr/bin/sberbrowser-browser"
                spellCheck={false}
                className="mono"
              />
              <PathHint info={pathsCheck.browser_bin} />
            </label>

            <label className="field">Путь к аддону-мосту (addon_path)
              <input
                value={addonPath}
                onChange={(e) => setAddonPath(e.target.value)}
                placeholder="Пусто — встроенный mitm_addon/hyena_forward_bridge.py"
                spellCheck={false}
                className="mono"
              />
              <PathHint info={pathsCheck.addon_path} />
            </label>

            <label className="field">Сертификат CA mitmproxy (ca_cert_path)
              <input
                value={caCertPath}
                onChange={(e) => setCaCertPath(e.target.value)}
                placeholder="~/.mitmproxy/mitmproxy-ca-cert.pem"
                spellCheck={false}
                className="mono"
              />
              <PathHint info={pathsCheck.ca_cert_path} pendingLabel="Создастся при первом старте mitmweb" />
            </label>

            <label className="field">Хранилище сертификатов браузера NSS (nssdb_dir)
              <input
                value={nssdbDir}
                onChange={(e) => setNssdbDir(e.target.value)}
                placeholder="~/.pki/nssdb"
                spellCheck={false}
                className="mono"
              />
              <PathHint info={pathsCheck.nssdb_dir} pendingLabel="Будет инициализировано" />
            </label>

            <label className="field">Утилита certutil (certutil_bin)
              <input
                value={certutilBin}
                onChange={(e) => setCertutilBin(e.target.value)}
                placeholder="certutil (из PATH или полный путь)"
                spellCheck={false}
                className="mono"
              />
              <PathHint info={pathsCheck.certutil_bin} />
            </label>
          </div>

          <details>
            <summary className="meta">Дополнительные параметры (каталог confdir mitmproxy, профиль браузера, порт Hyena)</summary>
            <div className="form-grid" style={{ marginTop: 10 }}>
              <label className="field">Каталог confdir для mitmweb (--set confdir=...)
                <input
                  value={confdir}
                  onChange={(e) => setConfdir(e.target.value)}
                  placeholder="Пусто — стандартный ~/.mitmproxy"
                  spellCheck={false}
                  className="mono"
                />
              </label>
              <label className="field">Профиль браузера (--user-data-dir, опционально)
                <input
                  value={userDataDir}
                  onChange={(e) => setUserDataDir(e.target.value)}
                  placeholder="Пусто — основной профиль пользователя (~/.config/sberbrowser)"
                  spellCheck={false}
                  className="mono"
                />
              </label>
              <label className="field">Хранилище паролей браузера (--password-store)
                <input
                  value={passwordStore}
                  onChange={(e) => setPasswordStore(e.target.value)}
                  placeholder="basic"
                  spellCheck={false}
                  className="mono"
                />
              </label>
              <label className="field">Локальный URL коллектора Hyena (HYENA_URL)
                <input
                  value={hyenaUrl}
                  onChange={(e) => setHyenaUrl(e.target.value)}
                  placeholder="http://127.0.0.1:8000"
                  spellCheck={false}
                  className="mono"
                />
              </label>
            </div>
          </details>
        </div>

        <div className="split" style={{ flexWrap: 'wrap', gap: 14 }}>
          <label className="check">
            <input
              type="checkbox"
              checked={sslInsecure}
              onChange={(e) => setSslInsecure(e.target.checked)}
            />
            Не проверять сертификаты стенда (--ssl-insecure)
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={restoreLastSession}
              onChange={(e) => setRestoreLastSession(e.target.checked)}
            />
            Восстанавливать вкладки (--restore-last-session)
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={stopBrowserToo}
              onChange={(e) => setStopBrowserToo(e.target.checked)}
            />
            При остановке прокси закрывать и браузер
          </label>
        </div>

        <div className="actions" style={{ gap: 10 }}>
          <button
            className="btn primary small"
            disabled={Boolean(busyAction)}
            onClick={handleStartProxy}
          >
            {busyAction === 'start' ? 'Запуск прокси…' : 'Запустить прокси'}
          </button>

          <button
            className="btn small"
            disabled={Boolean(busyAction)}
            onClick={() => setConfirmRestartOpen(true)}
          >
            {busyAction === 'browser' ? 'Перезапуск браузера…' : 'Запустить браузер через прокси'}
          </button>

          <button
            className="btn small danger"
            disabled={Boolean(busyAction) || (!mw?.running && !(stopBrowserToo && br?.session_running))}
            onClick={handleStopProxy}
          >
            {busyAction === 'stop' ? 'Остановка…' : 'Остановить'}
          </button>

          <button
            className="btn small"
            disabled={Boolean(busyAction) || caTrusted}
            onClick={handleTrustCa}
          >
            {busyAction === 'trust' ? 'Установка CA…' : 'Доверие CA'}
          </button>

          <button
            className="btn small"
            disabled={Boolean(busyAction) || !caTrusted}
            onClick={handleUntrustCa}
          >
            {busyAction === 'untrust' ? 'Отзыв…' : 'Отозвать'}
          </button>

          {mw?.running && (
            <>
              <a className="btn small" href={mitmWebUrl} target="_blank" rel="noreferrer">
                {hasWebToken
                  ? `Открыть UI mitmweb (:${activeWebPort} · с токеном)`
                  : `Открыть UI mitmweb (:${activeWebPort})`}
              </a>
              <button className="btn small" type="button" onClick={handleCopyWebUrl}>
                <Icon name="copy" size={16} />
                {copiedWebUrl ? 'Ссылка скопирована' : 'Копировать ссылку UI'}
              </button>
            </>
          )}
        </div>

        <dl className="pair-list meta" style={{ marginTop: 4 }}>
          <dt>Прокси / UI</dt>
          <dd className="mono">
            127.0.0.1:{mw?.proxy_port || proxyPort} · UI{' '}
            <a href={mitmWebUrl} target="_blank" rel="noreferrer" className="info">
              {hasWebToken ? `http://127.0.0.1:${activeWebPort}/?token=…` : `http://127.0.0.1:${activeWebPort}/`}
            </a>
            {mw?.running ? ` · PID ${mw.pid} · аптайм ${formatUptime(mw.uptime_s)}` : ' · остановлен'}
          </dd>
          <dt>Браузер</dt>
          <dd className="mono">
            {br?.running_via_proxy
              ? `Через прокси · PID ${br.pid}`
              : br?.session_running
              ? 'Запущен обычный сеанс без прокси (требуется перезапуск через кнопку выше)'
              : 'Не запущен'}
          </dd>
          <dt>Счётчики буфера</dt>
          <dd className="mono">
            событий: {buffer?.total_events ?? 0} · эндпоинтов: {buffer?.unique_endpoints ?? 0} · хостов:{' '}
            {buffer?.observed_hosts?.length ?? 0}
            {buffer?.observed_hosts?.length > 0 ? ` (${buffer.observed_hosts.join(', ')})` : ''}
          </dd>
        </dl>

        {message && <p className="ok" role="status">{message}</p>}
        {errorState && (
          <div role="alert">
            <p className="danger">{errorState.text}</p>
            {errorState.logTail && <pre>{errorState.logTail}</pre>}
          </div>
        )}
      </section>

      <section className="card detail-block stack">
        <div className="split" style={{ flexWrap: 'wrap', gap: 12 }}>
          <h3 style={{ margin: 0 }}>Буфер собранного трафика и роли для сравнения</h3>
          <div className="actions">
            {buffer?.total_events > 0 && (
              <button className="btn small danger" onClick={handleClearBuffer}>Очистить буфер</button>
            )}
          </div>
        </div>

        <div className="form-grid">
          <label className="field">Название будущего скана
            <input
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              placeholder="Kalita IFT — MITM"
            />
          </label>
          <label className="field">Группа скана (опционально)
            <input
              list="hyena-collector-groups"
              value={groupName}
              onChange={(e) => setGroupName(e.target.value)}
              placeholder="Например: Kalita IFT · Релиз 2.4"
            />
            <datalist id="hyena-collector-groups">
              {knownGroups.map((g) => (
                <option key={g.name} value={g.name} />
              ))}
            </datalist>
          </label>
          <label className="field">Определённый базовый адрес стенда
            <input
              value={buffer?.inferred_base_url || 'Определяется автоматически по трафику / open_url'}
              readOnly
              disabled
              className="mono"
            />
          </label>
        </div>

        <div className="form-grid">
          <label className="check">
            <input
              type="checkbox"
              checked={reuseDomainEndpoints}
              onChange={(e) => setReuseDomainEndpoints(e.target.checked)}
            />
            Объединить с ранее найденными API этого домена из прошлых сканов (без дублей)
          </label>
          <label className="check">
            <input type="checkbox" checked={checkIdor} onChange={(e) => setCheckIdor(e.target.checked)} />
            Проверять горизонтальный IDOR (чужие ID объектов)
          </label>
          <label className="check">
            <input type="checkbox" checked={fuzzingEnabled} onChange={(e) => setFuzzingEnabled(e.target.checked)} />
            Дофаззить скрытые пути и директории
          </label>
          <label className="check">
            <input type="checkbox" checked={crawlEnabled} onChange={(e) => setCrawlEnabled(e.target.checked)} />
            Дополнительно обойти HTML/JS краулером
          </label>
          <label className="check">
            <input type="checkbox" checked={includeUnauth} onChange={(e) => setIncludeUnauth(e.target.checked)} />
            Проверить доступ без авторизации (гость unauth)
          </label>
        </div>

        <div className="stack" style={{ gap: 12, paddingTop: 8, borderTop: '1px solid var(--line)' }}>
          <div>
            <strong style={{ fontSize: 14 }}>Учётные записи (Cookie и заголовки ролей для RBAC / IDOR)</strong>
            <span className="meta">
              Одна роль захватывается автоматически из MITM-браузера, а для второй/третьей учётки можно просто вставить{' '}
              <code>Cookie</code> из DevTools прямо здесь (не перезапуская MITM под другим пользователем):
            </span>
          </div>

          <div className="responses">
            {[
              ['admin', 'Администратор', 100, 'Вставьте Cookie админа (если MITM запущен под обычным юзером)'],
              ['user', 'Пользователь А (обычная роль)', 10, 'Вставьте Cookie обычного пользователя из DevTools (можно с префиксом Cookie: ...)'],
              ['user_b', 'Пользователь Б (для горизонтального IDOR · опционально)', 10, 'Вставьте Cookie второго пользователя для проверки доступа к чужим объектам'],
            ].map(([rKey, rTitle, rLvl, placeholder]) => {
              const captured = buffer?.roles?.[rKey];
              const draft = roleDrafts[rKey] || { cookies: '', headers: '' };
              return (
                <article key={rKey} className="card role-card" style={{ background: 'var(--bg)' }}>
                  <div className="split" style={{ marginBottom: 8 }}>
                    <div>
                      <strong>{rTitle}</strong>{' '}
                      <span className="mono muted" style={{ fontSize: 12 }}>({rKey} · {rLvl})</span>
                    </div>
                    <div className="actions">
                      {captured ? (
                        <>
                          <span className="pill pill-ok">
                            В буфере · {captured.events_count} запр. · кук: {captured.cookies_count}
                          </span>
                          <button
                            type="button"
                            className="btn small danger"
                            disabled={savingRole === rKey}
                            onClick={() => handleRemoveRoleFromBuffer(rKey)}
                          >
                            Очистить роль
                          </button>
                        </>
                      ) : (
                        <span className="pill pill-muted">Не задана</span>
                      )}
                    </div>
                  </div>

                  {captured?.masked_cookies && (
                    <p className="mono meta" style={{ marginBottom: 8 }}>{captured.masked_cookies}</p>
                  )}
                  {captured?.header_names?.length > 0 && (
                    <p className="meta" style={{ marginBottom: 8 }}>Заголовки в буфере: {captured.header_names.join(', ')}</p>
                  )}

                  {captured ? (
                    <details>
                      <summary className="meta">Заменить / обновить Cookie или заголовки роли «{rKey}» вручную</summary>
                      <div className="form-grid" style={{ marginTop: 8 }}>
                        <label className="field">Новые Cookie для {rKey}
                          <textarea
                            value={draft.cookies}
                            onChange={(e) => updateRoleDraft(rKey, 'cookies', e.target.value)}
                            placeholder={placeholder}
                            spellCheck={false}
                          />
                        </label>
                        <label className="field">Доп. заголовки (Authorization, X-CSRF-Token — по одному на строку)
                          <textarea
                            value={draft.headers}
                            onChange={(e) => updateRoleDraft(rKey, 'headers', e.target.value)}
                            placeholder="Authorization: Bearer ..."
                            spellCheck={false}
                          />
                        </label>
                      </div>
                      <div className="actions" style={{ marginTop: 8 }}>
                        <button
                          type="button"
                          className="btn small"
                          disabled={savingRole === rKey}
                          onClick={() => handleSaveRoleToBuffer(rKey, rLvl)}
                        >
                          {savingRole === rKey ? 'Сохранение…' : `Обновить «${rKey}» в буфере`}
                        </button>
                      </div>
                    </details>
                  ) : (
                    <>
                      <div className="form-grid">
                        <label className="field">Cookie для {rKey}
                          <textarea
                            value={draft.cookies}
                            onChange={(e) => updateRoleDraft(rKey, 'cookies', e.target.value)}
                            placeholder={placeholder}
                            spellCheck={false}
                          />
                        </label>
                        <label className="field">Доп. заголовки (опционально, по одному на строку)
                          <textarea
                            value={draft.headers}
                            onChange={(e) => updateRoleDraft(rKey, 'headers', e.target.value)}
                            placeholder="Authorization: Bearer ..."
                            spellCheck={false}
                          />
                        </label>
                      </div>
                      <div className="actions" style={{ marginTop: 8 }}>
                        <button
                          type="button"
                          className="btn small"
                          disabled={savingRole === rKey || (!draft.cookies.trim() && !draft.headers.trim())}
                          onClick={() => handleSaveRoleToBuffer(rKey, rLvl)}
                        >
                          {savingRole === rKey ? 'Сохранение…' : `Сохранить «${rKey}» в буфер`}
                        </button>
                        <span className="meta">
                          (либо просто оставьте текст в поле — он автоматически подхватится при нажатии «Запустить RBAC + IDOR»)
                        </span>
                      </div>
                    </>
                  )}
                </article>
              );
            })}

            {roleEntries
              .filter(([rname]) => !['admin', 'user', 'user_b'].includes(rname))
              .map(([rname, rinfo]) => (
                <article key={rname} className="card detail-block" style={{ background: 'var(--bg)' }}>
                  <div className="split">
                    <strong>{rname}</strong>
                    <div className="actions">
                      <span className="pill pill-ok">{rinfo.events_count} запр. · кук: {rinfo.cookies_count}</span>
                      <button
                        type="button"
                        className="btn small danger"
                        onClick={() => handleRemoveRoleFromBuffer(rname)}
                      >
                        Очистить
                      </button>
                    </div>
                  </div>
                  {rinfo.masked_cookies && <p className="mono meta">{rinfo.masked_cookies}</p>}
                </article>
              ))}
          </div>
        </div>

        {!buffer || buffer.unique_endpoints === 0 ? (
          <Empty icon="code" title="Живой буфер маршрутов пока пуст">
            <p>
              Запустите прокси и браузер выше, чтобы перехватить новые маршруты (либо запустите проверку сразу по накопленным ранее API домена).
            </p>
          </Empty>
        ) : (
          <>
            <p className="meta">
              Событий в живом буфере: <strong>{buffer.total_events}</strong> · Уникальных маршрутов:{' '}
              <strong>{buffer.unique_endpoints}</strong> · JS-подсказок: <strong>{buffer.js_hints_count}</strong> ·
              Обновлено: {when(buffer.updated_at)}
            </p>
            <details>
              <summary>Последние захваченные маршруты ({buffer.recent_endpoints?.length || 0})</summary>
              <pre>
                {(buffer.recent_endpoints || [])
                  .map((e) => `${e.method.padEnd(6)} ${e.normalized_path.padEnd(38)} [${e.roles.join(', ')}]`)
                  .join('\n')}
              </pre>
            </details>
          </>
        )}
      </section>
    </div>

    {confirmRestartOpen && (
      <Dialog title="Перезапуск браузера через прокси" onClose={() => setConfirmRestartOpen(false)}>
        <div className="dialog-content stack">
          <p>Текущий сеанс браузера будет перезапущен; вкладки восстановятся.</p>
          <p className="meta">
            Сбербраузер делегирует запуск нового окна уже открытому процессу, поэтому для применения{' '}
            <code>--proxy-server=http://127.0.0.1:{proxyPort || 8880}</code> текущий сеанс мягко завершается и
            запускается заново.
          </p>
          <div className="actions" style={{ justifyContent: 'flex-end' }}>
            <button className="btn" onClick={() => setConfirmRestartOpen(false)}>Отмена</button>
            <button className="btn primary" onClick={handleConfirmLaunchBrowser}>
              Перезапустить через прокси
            </button>
          </div>
        </div>
      </Dialog>
    )}
  </>;
}
