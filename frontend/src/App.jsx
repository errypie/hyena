import React, { useEffect, useMemo, useState } from 'react';

const VERDICT_META = {
  VULNERABLE_BFLA: { label: 'BFLA / Admin Leak', cls: 'pill-danger' },
  VULNERABLE_UNAUTH: { label: 'Unauth Exposure', cls: 'pill-danger' },
  POTENTIAL_IDOR: { label: 'Potential IDOR', cls: 'pill-danger' },
  SUSPICIOUS_REVIEW: { label: 'Review', cls: 'pill-warn' },
  OK_PROTECTED: { label: 'Protected', cls: 'pill-ok' },
  OK_PUBLIC: { label: 'Public OK', cls: 'pill-info' },
};

const HUMAN_META = {
  confirmed_bug: { label: 'Подтверждён баг', cls: 'pill-danger' },
  expected_ok: { label: 'Ожидаемый доступ', cls: 'pill-ok' },
  false_positive: { label: 'False Positive', cls: 'pill-muted' },
  ignore: { label: 'Игнор', cls: 'pill-muted' },
};

function statusPillClass(code, err) {
  if (err || !code) return 'pill-muted';
  if (code >= 200 && code < 300) return 'pill-ok';
  if (code === 401 || code === 403) return 'pill-info';
  if (code === 405 || code === 400 || code === 422) return 'pill-warn';
  if (code >= 500) return 'pill-danger';
  return 'pill-muted';
}

export default function App() {
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [matrix, setMatrix] = useState(null);
  const [selectedRowId, setSelectedRowId] = useState(null);

  const [filterMode, setFilterMode] = useState('all');
  const [searchText, setSearchText] = useState('');
  const [showLogs, setShowLogs] = useState(false);

  const [showNewModal, setShowNewModal] = useState(false);
  const [configYaml, setConfigYaml] = useState('');
  const [exampleYaml, setExampleYaml] = useState('');
  const [launchError, setLaunchError] = useState('');
  const [launching, setLaunching] = useState(false);

  const [decisionNote, setDecisionNote] = useState('');
  const [copiedKey, setCopiedKey] = useState('');
  const [llmStatus, setLlmStatus] = useState(null);

  async function probeLlm() {
    try {
      const res = await fetch('/api/llm/probe');
      if (res.ok) setLlmStatus(await res.json());
    } catch {
      setLlmStatus({ ready: false });
    }
  }

  async function fetchScans() {
    const res = await fetch('/api/scans');
    const data = await res.json();
    setScans(data.scans || []);
    if (!selectedScanId && data.scans && data.scans.length > 0) {
      setSelectedScanId(data.scans[0].id);
    }
  }

  async function fetchMatrix(scanId) {
    if (!scanId) return;
    const res = await fetch(`/api/scans/${scanId}/matrix`);
    if (res.ok) {
      const data = await res.json();
      setMatrix(data);
    }
  }

  async function loadDefaultConfig() {
    const res = await fetch('/api/config/default');
    if (res.ok) {
      const data = await res.json();
      setConfigYaml(data.yaml || '');
      setExampleYaml(data.example_yaml || '');
    }
  }

  useEffect(() => {
    fetchScans();
    loadDefaultConfig();
    probeLlm();
  }, []);

  useEffect(() => {
    if (!selectedScanId) return;
    fetchMatrix(selectedScanId);
    const interval = setInterval(() => {
      fetchScans();
      fetchMatrix(selectedScanId);
    }, 2500);
    return () => clearInterval(interval);
  }, [selectedScanId]);

  const rows = matrix?.rows || [];
  const roles = matrix?.roles || [];
  const scan = matrix?.scan;

  const stats = useMemo(() => {
    let anomalies = 0;
    let review = 0;
    let safe = 0;
    let triaged = 0;
    for (const r of rows) {
      const v = r.assessment?.verdict;
      if (v === 'VULNERABLE_BFLA' || v === 'VULNERABLE_UNAUTH' || v === 'POTENTIAL_IDOR') anomalies++;
      else if (v === 'SUSPICIOUS_REVIEW') review++;
      else safe++;
      if (r.human_decision) triaged++;
    }
    return { total: rows.length, anomalies, review, safe, triaged };
  }, [rows]);

  const filteredRows = useMemo(() => {
    return rows.filter((r) => {
      const v = r.assessment?.verdict || '';
      if (filterMode === 'anomalies' && !['VULNERABLE_BFLA', 'VULNERABLE_UNAUTH', 'POTENTIAL_IDOR'].includes(v)) {
        return false;
      }
      if (filterMode === 'review' && v !== 'SUSPICIOUS_REVIEW') {
        return false;
      }
      if (filterMode === 'ok' && !['OK_PROTECTED', 'OK_PUBLIC'].includes(v)) {
        return false;
      }
      if (filterMode === 'untriaged' && r.human_decision) {
        return false;
      }
      if (searchText.trim()) {
        const q = searchText.trim().toLowerCase();
        const hay = `${r.method} ${r.normalized_path} ${r.discovery_source} ${(r.tags || []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rows, filterMode, searchText]);

  const selectedRow = useMemo(
    () => rows.find((r) => r.id === selectedRowId) || null,
    [rows, selectedRowId]
  );

  useEffect(() => {
    if (selectedRow) {
      setDecisionNote(selectedRow.human_decision?.note || '');
    }
  }, [selectedRow?.id]);

  async function handleStartScan() {
    setLaunchError('');
    setLaunching(true);
    try {
      const res = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ config_yaml: configYaml }),
      });
      const data = await res.json();
      if (!res.ok) {
        setLaunchError(data.detail || 'Ошибка запуска сканирования');
      } else {
        setShowNewModal(false);
        await fetchScans();
        setSelectedScanId(data.scan_id);
        setSelectedRowId(null);
      }
    } catch (e) {
      setLaunchError(String(e));
    } finally {
      setLaunching(false);
    }
  }

  async function handleSaveDecision(decision) {
    if (!selectedRow || !selectedScanId) return;
    await fetch(`/api/scans/${selectedScanId}/decisions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        method: selectedRow.method,
        normalized_path: selectedRow.normalized_path,
        decision,
        expected_min_role: selectedRow.assessment?.expected_min_role || null,
        note: decisionNote,
      }),
    });
    await fetchMatrix(selectedScanId);
  }

  function copyCurl(key, text) {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1500);
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <h1>Hyena</h1>
          <span>MVP Stage 1</span>
        </div>

        <div
          style={{
            padding: '8px 10px',
            borderRadius: 8,
            background: 'var(--panel-alt)',
            border: '1px solid var(--border)',
            fontSize: 11,
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ color: 'var(--muted)' }}>gigacode (:8765)</span>
            <span className={`pill ${llmStatus?.ready ? 'pill-ok' : 'pill-warn'}`}>
              {llmStatus === null ? '...' : llmStatus.ready ? 'online' : 'offline'}
            </span>
          </div>
          {llmStatus?.ready && (
            <div className="subtext" style={{ marginTop: 4 }}>
              fast: {llmStatus.fast_model}
              <br />
              diff: {llmStatus.reasoning_model}
            </div>
          )}
        </div>

        <button className="btn btn-primary" onClick={() => setShowNewModal(true)}>
          + Новый фоновый скан
        </button>

        <div className="scan-list">
          {scans.length === 0 && (
            <div className="subtext" style={{ padding: '12px 4px' }}>
              Сканов пока нет. Нажмите «Новый фоновый скан», чтобы построить карту API и сравнить права ролей.
            </div>
          )}
          {scans.map((s) => (
            <div
              key={s.id}
              className={`scan-item ${s.id === selectedScanId ? 'active' : ''}`}
              onClick={() => {
                setSelectedScanId(s.id);
                setSelectedRowId(null);
              }}
            >
              <div className="scan-item-top">
                <span className="scan-name">{s.target_name}</span>
                <span
                  className={`pill ${
                    s.status === 'completed'
                      ? 'pill-ok'
                      : s.status === 'failed'
                      ? 'pill-danger'
                      : 'pill-info'
                  }`}
                >
                  {s.status === 'running' ? `${s.progress}%` : s.status}
                </span>
              </div>
              <div className="scan-meta">
                <span>{s.stats?.total_endpoints ?? 0} API</span>
                <span style={{ color: (s.stats?.anomalies_found || 0) > 0 ? '#fca5a5' : undefined }}>
                  {s.stats?.anomalies_found ?? 0} аномалий
                </span>
              </div>
            </div>
          ))}
        </div>
      </aside>

      <main className="main">
        {!scan ? (
          <div style={{ maxWidth: 640, marginTop: 40 }}>
            <h2>Карта API и матрица разграничения прав (Admin vs User)</h2>
            <p style={{ color: 'var(--muted)' }}>
              Запустите сканирование тестового стенда: система соберёт эндпоинты (краулинг HTML/JS, OpenAPI, контекстный фаззинг),
              проиграет их под разными учётками и подсветит места, где у обычного пользователя или гостя есть доступ к админским функциям.
            </p>
            <button className="btn btn-primary" onClick={() => setShowNewModal(true)}>
              Запустить первый скан
            </button>
          </div>
        ) : (
          <>
            <div className="header-bar">
              <div>
                <h2>{scan.target_name}</h2>
                <div className="subtext">
                  {scan.base_url} • scan_id={scan.id} • фаза: {scan.phase}
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn btn-sm" onClick={() => setShowLogs((v) => !v)}>
                  {showLogs ? 'Скрыть логи' : `Логи (${scan.logs?.length || 0})`}
                </button>
                <a
                  className="btn btn-sm"
                  href={`/api/scans/${scan.id}/export?format=markdown`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: 'none' }}
                >
                  Экспорт Markdown
                </a>
                <a
                  className="btn btn-sm"
                  href={`/api/scans/${scan.id}/export?format=json`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: 'none' }}
                >
                  JSON
                </a>
              </div>
            </div>

            {scan.status !== 'completed' && (
              <div className="progress-wrap">
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 13 }}>
                  <span>
                    Статус: <strong>{scan.status}</strong> ({scan.phase})
                  </span>
                  <span>{scan.progress}%</span>
                </div>
                <div className="progress-bar-bg">
                  <div className="progress-bar-fill" style={{ width: `${scan.progress}%` }} />
                </div>
                {scan.error && <div style={{ color: '#fca5a5', marginTop: 8 }}>{scan.error}</div>}
              </div>
            )}

            <div className="kpi-grid">
              <div className="kpi-card">
                <div className="kpi-label">Всего в карте API</div>
                <div className="kpi-value">{stats.total}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Аномалии (BFLA / Unauth)</div>
                <div className="kpi-value" style={{ color: stats.anomalies > 0 ? '#fca5a5' : '#6ee7b7' }}>
                  {stats.anomalies}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Требует уточнения</div>
                <div className="kpi-value" style={{ color: '#fcd34d' }}>
                  {stats.review}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Защищено / Public OK</div>
                <div className="kpi-value" style={{ color: '#6ee7b7' }}>
                  {stats.safe}
                </div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Проверено человеком</div>
                <div className="kpi-value" style={{ color: '#7dd3fc' }}>
                  {stats.triaged} / {stats.total}
                </div>
              </div>
            </div>

            <div className="toolbar">
              {[
                ['all', `Все (${stats.total})`],
                ['anomalies', `Аномалии (${stats.anomalies})`],
                ['review', `На ревью (${stats.review})`],
                ['ok', `OK (${stats.safe})`],
                ['untriaged', 'Не разобрано'],
              ].map(([id, label]) => (
                <button
                  key={id}
                  className={`btn btn-sm ${filterMode === id ? 'btn-primary' : ''}`}
                  onClick={() => setFilterMode(id)}
                >
                  {label}
                </button>
              ))}
              <input
                className="input"
                style={{ marginLeft: 'auto', minWidth: 240 }}
                placeholder="Поиск по пути, методу, тегам..."
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
              />
            </div>

            <div className="table-card">
              <table>
                <thead>
                  <tr>
                    <th style={{ width: 70 }}>Метод</th>
                    <th>Эндпоинт / Источник</th>
                    {roles.map((r) => (
                      <th key={r.name}>
                        {r.name} <span style={{ opacity: 0.6 }}>({r.privilege_level})</span>
                      </th>
                    ))}
                    <th>Вердикт AI</th>
                    <th>Триаж аналитика</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredRows.map((row) => {
                    const a = row.assessment;
                    const vm = VERDICT_META[a?.verdict] || { label: a?.verdict || 'pending', cls: 'pill-muted' };
                    const hm = row.human_decision ? HUMAN_META[row.human_decision.decision] : null;
                    return (
                      <tr
                        key={row.id}
                        className={row.id === selectedRowId ? 'selected' : ''}
                        onClick={() => setSelectedRowId(row.id === selectedRowId ? null : row.id)}
                      >
                        <td>
                          <span className="pill pill-muted mono">{row.method}</span>
                        </td>
                        <td>
                          <div className="mono" style={{ fontWeight: 600 }}>
                            {row.normalized_path}
                          </div>
                          <div className="tag-row">
                            <span className="mini-tag">src: {row.discovery_source}</span>
                            {(row.tags || []).slice(0, 4).map((t) => (
                              <span key={t} className="mini-tag">
                                {t}
                              </span>
                            ))}
                          </div>
                        </td>
                        {roles.map((r) => {
                          const rr = row.responses?.[r.name];
                          if (!rr) return <td key={r.name} className="subtext">—</td>;
                          return (
                            <td key={r.name}>
                              <span className={`pill ${statusPillClass(rr.status_code, rr.error)}`}>
                                {rr.error ? 'SKIP/ERR' : `${rr.status_code}`}
                              </span>
                              {!rr.error && (
                                <div className="subtext">{rr.body_size} B</div>
                              )}
                            </td>
                          );
                        })}
                        <td>
                          <span className={`pill ${vm.cls}`}>{vm.label}</span>
                          {a && (
                            <div className="subtext">
                              {Math.round((a.confidence || 0) * 100)}% • {a.analyzed_by}
                            </div>
                          )}
                        </td>
                        <td>
                          {hm ? (
                            <span className={`pill ${hm.cls}`}>{hm.label}</span>
                          ) : (
                            <span className="subtext">ожидает</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                  {filteredRows.length === 0 && (
                    <tr>
                      <td colSpan={4 + roles.length} style={{ textAlign: 'center', color: 'var(--muted)', padding: 24 }}>
                        Нет эндпоинтов по текущему фильтру
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {selectedRow && (
              <div className="detail-panel">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <div>
                    <span className="pill pill-info mono" style={{ marginRight: 8 }}>
                      {selectedRow.method}
                    </span>
                    <span className="mono" style={{ fontSize: 15, fontWeight: 700 }}>
                      {selectedRow.sample_url}
                    </span>
                  </div>
                  <button className="btn btn-sm" onClick={() => setSelectedRowId(null)}>
                    Закрыть
                  </button>
                </div>

                {selectedRow.assessment && (
                  <div style={{ marginTop: 12, padding: 12, borderRadius: 8, background: 'var(--panel-alt)', border: '1px solid var(--border)' }}>
                    <div>
                      <strong>Анализ ({selectedRow.assessment.analyzed_by}):</strong>{' '}
                      {selectedRow.assessment.llm_explanation}
                    </div>
                    {selectedRow.assessment.llm_evidence && (
                      <div className="subtext" style={{ marginTop: 6 }}>
                        Evidence: {selectedRow.assessment.llm_evidence}
                      </div>
                    )}
                    {selectedRow.assessment.validator_notes && (
                      <div style={{ marginTop: 8, color: '#fcd34d', fontSize: 12 }}>
                        <strong>Adversarial Validator ({selectedRow.assessment.validator_status}):</strong>{' '}
                        {selectedRow.assessment.validator_notes}
                      </div>
                    )}
                  </div>
                )}

                <div style={{ marginTop: 14, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <input
                    className="input"
                    style={{ flex: 1, minWidth: 240 }}
                    placeholder="Комментарий аналитика (сохранится в baseline политики)..."
                    value={decisionNote}
                    onChange={(e) => setDecisionNote(e.target.value)}
                  />
                  <button className="btn btn-danger btn-sm" onClick={() => handleSaveDecision('confirmed_bug')}>
                    Подтвердить баг
                  </button>
                  <button className="btn btn-ok btn-sm" onClick={() => handleSaveDecision('expected_ok')}>
                    Ожидаемый доступ (OK)
                  </button>
                  <button className="btn btn-warn btn-sm" onClick={() => handleSaveDecision('false_positive')}>
                    False Positive
                  </button>
                </div>

                <div className="diff-grid">
                  {roles.map((r) => {
                    const rr = selectedRow.responses?.[r.name];
                    if (!rr) return null;
                    return (
                      <div key={r.name} className="resp-box">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <strong>
                            {r.name} <span className="subtext">(lvl {r.privilege_level})</span>
                          </strong>
                          <span className={`pill ${statusPillClass(rr.status_code, rr.error)}`}>
                            {rr.error ? 'ERR' : `HTTP ${rr.status_code} • ${rr.body_size} B • ${rr.elapsed_ms}ms`}
                          </span>
                        </div>
                        {rr.error ? (
                          <div className="code-block" style={{ color: '#fca5a5' }}>{rr.error}</div>
                        ) : (
                          <>
                            {rr.redirect_location && (
                              <div className="subtext">Location: {rr.redirect_location}</div>
                            )}
                            {rr.json_schema_summary && (
                              <div className="subtext">JSON schema: {rr.json_schema_summary}</div>
                            )}
                            <div className="code-block">{rr.body_preview || '(пустое тело ответа)'}</div>
                          </>
                        )}
                        {rr.curl_command && (
                          <button
                            className="btn btn-sm"
                            onClick={() => copyCurl(r.name, rr.curl_command)}
                          >
                            {copiedKey === r.name ? 'Скопировано!' : `Копировать curl (${r.name})`}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {showLogs && (
              <div className="logs-box">
                {(scan.logs || []).map((l, idx) => (
                  <div key={idx} className={`log-line ${l.level}`}>
                    [{l.created_at?.slice(11, 19)}] [{l.level}] {l.message}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </main>

      {showNewModal && (
        <div className="modal-backdrop" onClick={() => setShowNewModal(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h3 style={{ margin: 0 }}>Запуск нового фонового сканирования (YAML)</h3>
              <div style={{ display: 'flex', gap: 8 }}>
                {exampleYaml && (
                  <button className="btn btn-sm" onClick={() => setConfigYaml(exampleYaml)}>
                    Шаблон для стенда (TLS + gigacode)
                  </button>
                )}
                <button className="btn btn-sm" onClick={() => setShowNewModal(false)}>
                  ✕
                </button>
              </div>
            </div>
            <div className="subtext">
              Укажите base_url, сертификаты (TLS/mTLS), куки/заголовки ролей (admin, user, unauth) и ваш внутренний OpenAI-compatible API.
            </div>
            <textarea
              className="yaml-editor"
              value={configYaml}
              onChange={(e) => setConfigYaml(e.target.value)}
              spellCheck={false}
            />
            {launchError && <div style={{ color: '#fca5a5', fontSize: 12 }}>{launchError}</div>}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button className="btn" onClick={() => setShowNewModal(false)}>
                Отмена
              </button>
              <button className="btn btn-primary" disabled={launching} onClick={handleStartScan}>
                {launching ? 'Запускаем...' : 'Запустить в фоне'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
