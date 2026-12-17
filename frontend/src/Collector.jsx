import React, { useEffect, useState } from 'react';
import { Dialog, Empty, Icon, when } from './ui';
import { readJson } from './requests';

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

export function Collector({ onStarted }) {
  const [mitmStatus, setMitmStatus] = useState(null);
  const [hydrated, setHydrated] = useState(false);

  const [proxyPort, setProxyPort] = useState('8880');
  const [webPort, setWebPort] = useState('8881');
  const [forwardHosts, setForwardHosts] = useState('kalita-ift.delta.sbrf.ru');
  const [role, setRole] = useState('admin');
  const [sslInsecure, setSslInsecure] = useState(true);
  const [openUrl, setOpenUrl] = useState('https://kalita-ift.delta.sbrf.ru/');

  const [targetName, setTargetName] = useState('Kalita IFT — MITM');
  const [fuzzingEnabled, setFuzzingEnabled] = useState(true);
  const [checkIdor, setCheckIdor] = useState(true);
  const [stopBrowserToo, setStopBrowserToo] = useState(false);

  const [busyAction, setBusyAction] = useState('');
  const [confirmRestartOpen, setConfirmRestartOpen] = useState(false);
  const [message, setMessage] = useState('');
  const [errorState, setErrorState] = useState(null);
  const [startingScan, setStartingScan] = useState(false);

  async function loadStatus() {
    try {
      const res = await fetch('/api/mitm/status');
      if (!res.ok) return;
      const data = await res.json();
      setMitmStatus(data);
      if (!hydrated && data?.mitmweb?.running) {
        setProxyPort(String(data.mitmweb.proxy_port || 8880));
        setWebPort(String(data.mitmweb.web_port || 8881));
        if (Array.isArray(data.mitmweb.forward_hosts)) {
          setForwardHosts(data.mitmweb.forward_hosts.join(', '));
        }
        if (data.mitmweb.role) setRole(data.mitmweb.role);
        if (typeof data.mitmweb.ssl_insecure === 'boolean') setSslInsecure(data.mitmweb.ssl_insecure);
        if (data.mitmweb.open_url) setOpenUrl(data.mitmweb.open_url);
        setHydrated(true);
      }
    } catch {
      // Фоновый опрос не должен затирать экран при кратковременной ошибке сети.
    }
  }

  useEffect(() => {
    loadStatus();
    const timer = setInterval(loadStatus, 2500);
    return () => clearInterval(timer);
  }, []);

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
      browser: {
        bin: '/usr/bin/sberbrowser-browser',
        password_store: 'basic',
        restore_last_session: true,
        open_url: openUrl.trim() || null,
      },
      ...extra,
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
      await callMitmApi('/api/mitm/trust-ca', { method: 'POST' }, 'Не удалось установить доверие CA');
      await loadStatus();
      setMessage('Сертификат mitmproxy добавлен в доверенные (~/.pki/nssdb).');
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
      await callMitmApi('/api/mitm/untrust-ca', { method: 'POST' }, 'Не удалось отозвать доверие CA');
      await loadStatus();
      setMessage('Доверие сертификату mitmproxy отозвано из ~/.pki/nssdb.');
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
        'Не удалось запустить Сбербраузер через прокси'
      );
      setMitmStatus(data);
      setMessage(
        `Сбербраузер запущен через 127.0.0.1:${data.mitmweb?.proxy_port}` +
          (data.browser?.pid ? ` (PID ${data.browser.pid}).` : '.')
      );
    } catch (e) {
      recordError(e, 'Ошибка запуска браузера через прокси');
    } finally {
      setBusyAction('');
    }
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
      const fallbackUrl = openUrl.trim().startsWith('http')
        ? new URL(openUrl.trim()).origin
        : firstHost
        ? `https://${firstHost}`
        : '';
      const baseUrl = buf?.inferred_base_url || fallbackUrl;

      const res = await fetch('/api/collector/start-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_name: targetName.trim() || firstHost || 'MITM Scan',
          base_url: baseUrl,
          crawl_enabled: false,
          fuzzing_enabled: fuzzingEnabled,
          check_idor: checkIdor,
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
  const buffer = mitmStatus?.buffer;
  const roleEntries = Object.entries(buffer?.roles || {});
  const activeWebPort = mw?.web_port || Number(webPort) || 8881;
  const mitmWebUrl = `http://127.0.0.1:${activeWebPort}`;

  return <>
    <header className="page-head">
      <div>
        <h1>Сбор трафика</h1>
        <p>Управление локальным forward-MITM (mitmweb и Сбербраузер) для сбора карты API и сессий SSO</p>
      </div>
      {buffer?.unique_endpoints > 0 && (
        <button className="btn primary" disabled={startingScan} onClick={handleStartFromBuffer}>
          <Icon name="spark" />
          {startingScan ? 'Запуск…' : `Запустить RBAC + IDOR (${buffer.unique_endpoints} API)`}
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
              checked={stopBrowserToo}
              onChange={(e) => setStopBrowserToo(e.target.checked)}
            />
            При остановке прокси закрывать и Сбербраузер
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
            <a className="btn small" href={mitmWebUrl} target="_blank" rel="noreferrer">
              Открыть UI mitmweb ({mitmWebUrl})
            </a>
          )}
        </div>

        <dl className="pair-list meta" style={{ marginTop: 4 }}>
          <dt>Прокси / UI</dt>
          <dd className="mono">
            127.0.0.1:{mw?.proxy_port || proxyPort} · UI{' '}
            <a href={mitmWebUrl} target="_blank" rel="noreferrer" className="info">
              {mitmWebUrl}
            </a>
            {mw?.running ? ` · PID ${mw.pid} · аптайм ${formatUptime(mw.uptime_s)}` : ' · остановлен'}
          </dd>
          <dt>Браузер</dt>
          <dd className="mono">
            {br?.running_via_proxy
              ? `Сбербраузер через прокси · PID ${br.pid}`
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
            {errorState.logTail && (
              <pre>{errorState.logTail}</pre>
            )}
          </div>
        )}
      </section>

      <section className="card detail-block stack">
        <div className="split" style={{ flexWrap: 'wrap', gap: 12 }}>
          <h3 style={{ margin: 0 }}>Буфер собранного трафика</h3>
          <div className="actions">
            <label className="check">
              <input type="checkbox" checked={checkIdor} onChange={(e) => setCheckIdor(e.target.checked)} />
              Проверять горизонтальный IDOR
            </label>
            <label className="check">
              <input type="checkbox" checked={fuzzingEnabled} onChange={(e) => setFuzzingEnabled(e.target.checked)} />
              Дофаззить скрытые пути
            </label>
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
          <label className="field">Определённый базовый адрес стенда
            <input
              value={buffer?.inferred_base_url || 'Определяется автоматически по трафику'}
              readOnly
              disabled
              className="mono"
            />
          </label>
        </div>

        {!buffer || buffer.unique_endpoints === 0 ? (
          <Empty icon="code" title="Буфер пока пуст">
            <p>
              Нажмите «Запустить прокси», затем «Запустить браузер через прокси» и откройте разделы целевого стенда.
            </p>
          </Empty>
        ) : (
          <>
            <p className="meta">
              Событий принято: <strong>{buffer.total_events}</strong> · Уникальных маршрутов:{' '}
              <strong>{buffer.unique_endpoints}</strong> · JS-подсказок: <strong>{buffer.js_hints_count}</strong> ·
              Обновлено: {when(buffer.updated_at)}
            </p>
            <div className="responses">
              {roleEntries.map(([rname, rinfo]) => (
                <article key={rname} className="card detail-block" style={{ background: 'var(--bg)' }}>
                  <div className="split">
                    <strong>{rname}</strong>
                    <span className="pill pill-ok">{rinfo.events_count} запр. · кук: {rinfo.cookies_count}</span>
                  </div>
                  {rinfo.masked_cookies && <p className="mono meta">{rinfo.masked_cookies}</p>}
                  {rinfo.header_names?.length > 0 && (
                    <p className="meta">Заголовки: {rinfo.header_names.join(', ')}</p>
                  )}
                </article>
              ))}
            </div>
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
            запускается заново с <code>--restore-last-session</code> и доверенным сертификатом из{' '}
            <code>~/.pki/nssdb</code>.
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
