import React, { useEffect, useState } from 'react';
import { Empty, Icon, when } from './ui';
import { readJson } from './requests';

function navigationLabel(source, reason) {
  if (source === 'direct_login') return 'Возможный вход через SSO · Переход на сайт вне Hyena';
  if (source === 'document') return 'Ответ на запрос страницы без HTTP-перехода';
  return `${source} · ${reason || 'В пределах стенда'}`;
}

function ProxyNavigation({ events }) {
  const recent = (events || []).filter(event => event?.source);
  if (!recent.length) return null;
  const last = recent[recent.length - 1];
  return (
    <div>
      <h3>Переходы через прокси</h3>
      <ol style={{ paddingLeft: 22 }}>
        {recent.map(({ role, status_code, source, blocked_reason }, index) => (
          <li key={index} className={blocked_reason ? 'warn' : 'muted'}>
            <span className="mono">{role} · HTTP {status_code}</span>
            {' · '}{navigationLabel(source, blocked_reason)}
          </li>
        ))}
      </ol>
      {last.source === 'direct_login' && (
        <p className="meta" role="status">
          Браузер открывает главную страницу стенда напрямую по HTTPS.
          Вход и дальнейшая работа в этой вкладке проходят вне Hyena.
        </p>
      )}
      {last.blocked_reason && (
        <p className="meta" role="status">
          Переход остановлен. Сверьте протокол, имя хоста и порт с основным адресом стенда.
          Прокси не переносит сессию на другой адрес.
        </p>
      )}
      {last.source === 'document' && last.status_code === 200 && (
        <p className="meta">
          Если адрес изменился после загрузки страницы, проверьте инициатор перехода в Network.
          Переход мог запустить скрипт страницы.
        </p>
      )}
    </div>
  );
}

export function Collector({ onStarted }) {
  const [status, setStatus] = useState(null);
  const [proxyStatus, setProxyStatus] = useState(null);
  const [domainInput, setDomainInput] = useState('https://staging.internal.local');
  const [targetName, setTargetName] = useState('Live Proxy Scan');
  const [fuzzingEnabled, setFuzzingEnabled] = useState(true);
  const [checkIdor, setCheckIdor] = useState(true);
  const [copied, setCopied] = useState(false);
  const [proxyBusy, setProxyBusy] = useState(false);
  const [recordingRole, setRecordingRole] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [starting, setStarting] = useState(false);

  async function loadStatus() {
    try {
      const [sRes, pRes] = await Promise.all([
        fetch('/api/collector/status'),
        fetch('/api/collector/proxy/status'),
      ]);
      if (sRes.ok) {
        const data = await sRes.json();
        setStatus(data);
        if (data.inferred_base_url) {
          setDomainInput((prev) =>
            prev === 'https://staging.internal.local' ? data.inferred_base_url : prev
          );
        }
      }
      if (pRes.ok) {
        const pData = await pRes.json();
        setProxyStatus(pData);
        if (pData.running && pData.target_origin) {
          setDomainInput((prev) =>
            prev === 'https://staging.internal.local' ? pData.target_origin : prev
          );
        }
      }
    } catch {
      // ignore poll failure
    }
  }

  useEffect(() => {
    loadStatus();
    const timer = setInterval(loadStatus, 2500);
    return () => clearInterval(timer);
  }, []);

  const cleanHost = domainInput.replace(/^https?:\/\//i, '').replace(/\/.*$/, '').trim() || 'target.com';
  const normalizedTargetUrl = domainInput.trim().startsWith('http')
    ? domainInput.trim().replace(/\/+$/, '')
    : `https://${cleanHost}`;

  const mitmCommand = [
    `HYENA_HOSTS="${cleanHost}:8081"`,
    `HYENA_ROLE_PORTS="8081:admin,8082:user,8083:user_b"`,
    `mitmdump \\`,
    `  --mode reverse:https://${cleanHost}@8081 \\`,
    `  --mode reverse:https://${cleanHost}@8082 \\`,
    `  --mode reverse:https://${cleanHost}@8083 \\`,
    `  --ssl-insecure \\`,
    `  -s mitm_addon/hyena_reverse_bridge.py`,
  ].join('\n');

  function copyCmd() {
    navigator.clipboard?.writeText(mitmCommand);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  }

  async function handleToggleBuiltinProxy() {
    setError('');
    setMessage('');
    setProxyBusy(true);
    try {
      if (proxyStatus?.running) {
        const res = await fetch('/api/collector/proxy/stop', { method: 'POST' });
        await readJson(res, 'Не удалось остановить прокси');
        setMessage('Встроенный Reverse-Proxy остановлен.');
      } else {
        const res = await fetch('/api/collector/proxy/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_url: normalizedTargetUrl,
            admin_port: 8081,
            user_port: 8082,
            user_b_port: 8083,
          }),
        });
        await readJson(res, 'Не удалось запустить встроенный прокси (проверьте, свободны ли порты 8081–8083)');
        setMessage('Встроенный Reverse-Proxy запущен! Просто откройте ссылки ниже в своём обычном браузере.');
      }
      await loadStatus();
    } catch (e) {
      setError(e.message || 'Ошибка управления встроенным прокси');
    } finally {
      setProxyBusy(false);
    }
  }

  async function handleClear() {
    setError('');
    setMessage('');
    await fetch('/api/collector/clear', { method: 'POST' });
    await loadStatus();
  }

  async function handleBrowserRecord(role) {
    setError('');
    setMessage(`Открыто изолированное окно браузера для «${role}». Авторизуйтесь, покликайте по разделам и закройте окно.`);
    setRecordingRole(role);
    try {
      const res = await fetch('/api/collector/browser-record', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_url: normalizedTargetUrl, role, max_seconds: 300 }),
      });
      const data = await readJson(res, 'Не удалось запустить браузер для записи');
      setMessage(`Записано для «${role}»: ${data.ingested_events} запросов${data.cookies_captured ? ', куки сохранены в память' : ''}.`);
      await loadStatus();
    } catch (e) {
      setError(e.message || 'Ошибка записи сессии');
      setMessage('');
    } finally {
      setRecordingRole('');
    }
  }

  async function handleStartFromBuffer() {
    setError('');
    setStarting(true);
    try {
      const baseUrl = status?.inferred_base_url || proxyStatus?.target_origin || normalizedTargetUrl;
      const res = await fetch('/api/collector/start-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_name: targetName || cleanHost,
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
      setError(e.message || 'Не удалось запустить скан');
    } finally {
      setStarting(false);
    }
  }

  const rolesObj = status?.roles || {};
  const roleEntries = Object.entries(rolesObj);

  return <>
    <header className="page-head">
      <div>
        <h1>Сбор трафика</h1>
        <p>Просматривайте события и переходы на тестовом стенде.</p>
      </div>
      {status?.unique_endpoints > 0 && (
        <button className="btn primary" disabled={starting} onClick={handleStartFromBuffer}>
          <Icon name="spark" />{starting ? 'Запуск…' : `Запустить RBAC + IDOR (${status.unique_endpoints} API)`}
        </button>
      )}
    </header>

    <div className="stack">
      <section className="card detail-block stack">
        <div className="split">
          <h3>Способ 1 (Рекомендуется): Встроенный в Hyena Reverse-Proxy в 1 клик</h3>
          <button
            className={'btn small ' + (proxyStatus?.running ? 'danger' : 'primary')}
            disabled={proxyBusy}
            onClick={handleToggleBuiltinProxy}
          >
            {proxyBusy
              ? 'Подождите…'
              : proxyStatus?.running
              ? 'Остановить Reverse-Proxy'
              : 'Включить Reverse-Proxy (8081–8083)'}
          </button>
        </div>
        <p className="meta">
          Укажите основной адрес стенда с протоколом и портом. При переходе на внешний сервис
          входа браузер может открыть сайт напрямую. В этой вкладке сбор трафика прекратится.
        </p>

        <div className="form-grid">
          <label className="field">Адрес целевого стенда
            <input
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="https://staging.company.local"
            />
          </label>
          <label className="field">Название будущего скана
            <input
              value={targetName}
              onChange={(e) => setTargetName(e.target.value)}
              placeholder="Live Proxy Scan"
            />
          </label>
        </div>

        {proxyStatus?.running && (
          <div className="actions" style={{ flexWrap: 'wrap', gap: 10 }}>
            <span className="pill pill-ok">Проксирует → {proxyStatus.target_origin}</span>
            <a className="btn small" href="http://localhost:8081" target="_blank" rel="noreferrer">
              Открыть localhost:8081 (admin)
            </a>
            <a className="btn small" href="http://localhost:8082" target="_blank" rel="noreferrer">
              Открыть localhost:8082 (user)
            </a>
            <a className="btn small" href="http://localhost:8083" target="_blank" rel="noreferrer">
              Открыть localhost:8083 (user_b · IDOR)
            </a>
          </div>
        )}

        {proxyStatus?.running && <ProxyNavigation events={proxyStatus.recent_redirects} />}

        <details>
          <summary>Альтернативы: внешний mitmdump или отдельное окно Playwright-браузера</summary>
          <div className="stack" style={{ marginTop: 10 }}>
            <div className="split">
              <span className="meta">Команда для внешнего <code>mitmdump</code> (если нужен multi-host SSO):</span>
              <button className="btn small" onClick={copyCmd}>
                <Icon name="copy" size={16} />{copied ? 'Скопировано' : 'Копировать команду'}
              </button>
            </div>
            <pre>{mitmCommand}</pre>

            <div className="split" style={{ flexWrap: 'wrap', gap: 8 }}>
              <span className="meta">Изолированное окно SberBrowser (<code>launchPersistentContext</code>):</span>
              <div className="actions">
                {[['admin', 'Записать admin'], ['user', 'Записать user'], ['user_b', 'Записать user_b']].map(([r, label]) => (
                  <button key={r} className="btn small" disabled={Boolean(recordingRole)} onClick={() => handleBrowserRecord(r)}>
                    {recordingRole === r ? `Запись ${r}…` : label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </details>

        {message && <p className="ok">{message}</p>}
        {error && <p className="danger" role="alert">{error}</p>}
      </section>

      <section className="card detail-block stack">
        <div className="split">
          <h3>2. Живой буфер собранного трафика</h3>
          <div className="actions">
            <label className="check">
              <input type="checkbox" checked={checkIdor} onChange={(e) => setCheckIdor(e.target.checked)} />
              Проверять горизонтальный IDOR
            </label>
            <label className="check">
              <input type="checkbox" checked={fuzzingEnabled} onChange={(e) => setFuzzingEnabled(e.target.checked)} />
              Дофаззить скрытые пути
            </label>
            {status?.total_events > 0 && (
              <button className="btn small danger" onClick={handleClear}>Очистить буфер</button>
            )}
          </div>
        </div>

        {!status || status.unique_endpoints === 0 ? (
          <Empty icon="code" title="Буфер пока пуст">
            <p>Нажмите «Включить Reverse-Proxy (8081–8083)» выше и откройте <code>http://localhost:8081</code> в своём обычном браузере.</p>
          </Empty>
        ) : (
          <>
            <p className="meta">
              Событий принято: <strong>{status.total_events}</strong> · Уникальных маршрутов: <strong>{status.unique_endpoints}</strong> ·
              JS-подсказок: <strong>{status.js_hints_count}</strong> · Обновлено: {when(status.updated_at)}
            </p>
            <div className="responses">
              {roleEntries.map(([rname, rinfo]) => (
                <article key={rname} className="card detail-block">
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
              <summary>Последние захваченные маршруты ({status.recent_endpoints?.length || 0})</summary>
              <pre>
                {(status.recent_endpoints || [])
                  .map((e) => `${e.method.padEnd(6)} ${e.normalized_path.padEnd(38)} [${e.roles.join(', ')}]`)
                  .join('\n')}
              </pre>
            </details>
          </>
        )}
      </section>
    </div>
  </>;
}
