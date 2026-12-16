import React, { useEffect, useState } from 'react';
import { Empty, Icon, when } from './ui';
import { readJson } from './requests';

export function Collector({ onStarted }) {
  const [status, setStatus] = useState(null);
  const [domainInput, setDomainInput] = useState('staging.internal.local');
  const [targetName, setTargetName] = useState('Live Proxy Scan');
  const [fuzzingEnabled, setFuzzingEnabled] = useState(true);
  const [checkIdor, setCheckIdor] = useState(true);
  const [copied, setCopied] = useState(false);
  const [recordingRole, setRecordingRole] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [starting, setStarting] = useState(false);

  async function loadStatus() {
    try {
      const res = await fetch('/api/collector/status');
      if (res.ok) {
        const data = await res.json();
        setStatus(data);
        if (data.inferred_base_url) {
          try {
            const u = new URL(data.inferred_base_url);
            setDomainInput((prev) => (prev === 'staging.internal.local' ? u.host : prev));
          } catch {
            // ignore
          }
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

  async function handleClear() {
    setError('');
    setMessage('');
    await fetch('/api/collector/clear', { method: 'POST' });
    await loadStatus();
  }

  async function handleBrowserRecord(role) {
    setError('');
    setMessage(`Открыто окно браузера для роли «${role}». Авторизуйтесь, покликайте по разделам и закройте окно браузера.`);
    setRecordingRole(role);
    try {
      const url = domainInput.startsWith('http') ? domainInput : `https://${cleanHost}`;
      const res = await fetch('/api/collector/browser-record', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_url: url, role, max_seconds: 300 }),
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
      const baseUrl = status?.inferred_base_url || (domainInput.startsWith('http') ? domainInput : `https://${cleanHost}`);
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
        <h1>Сбор трафика (Reverse mitmproxy и Браузер)</h1>
        <p>Захват реальных API, кук и ID объектов без настройки прокси и сертификатов в браузере</p>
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
          <h3>1. Reverse-прокси mitmproxy (на базе вашего rewrite.py)</h3>
          <button className="btn small" onClick={copyCmd}>
            <Icon name="copy" size={16} />{copied ? 'Скопировано' : 'Копировать команду'}
          </button>
        </div>
        <p className="meta">
          Аддон переписывает ссылки и куки на <code>http://localhost:8081..8083</code> (прокси и CA в браузере не нужны!),
          а в Hyena в фоне передаёт восстановленные <code>https://{cleanHost}/...</code> запросы, тела и живые сессии отдельно по ролям:
          <strong> :8081 → admin</strong>, <strong>:8082 → user</strong>, <strong>:8083 → user_b (для IDOR)</strong>.
        </p>
        <div className="form-grid">
          <label className="field">Домен целевого стенда
            <input value={domainInput} onChange={(e) => setDomainInput(e.target.value)} placeholder="staging.company.local" />
          </label>
          <label className="field">Название будущего скана
            <input value={targetName} onChange={(e) => setTargetName(e.target.value)} placeholder="Live Proxy Scan" />
          </label>
        </div>
        <pre>{mitmCommand}</pre>

        <div className="split" style={{ flexWrap: 'wrap', gap: 8 }}>
          <span className="meta">Либо откройте видимое окно SberBrowser напрямую для ручного входа (SSO/2FA):</span>
          <div className="actions">
            {[['admin', 'Записать admin'], ['user', 'Записать user'], ['user_b', 'Записать user_b (IDOR)']].map(([r, label]) => (
              <button key={r} className="btn small" disabled={Boolean(recordingRole)} onClick={() => handleBrowserRecord(r)}>
                {recordingRole === r ? `Запись ${r}…` : label}
              </button>
            ))}
          </div>
        </div>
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
            <p>Запустите команду <code>mitmdump</code> выше и откройте <code>http://localhost:8081</code> (admin), <code>:8082</code> (user) и <code>:8083</code> (user_b).</p>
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
