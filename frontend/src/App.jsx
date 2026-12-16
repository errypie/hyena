import React, { useEffect, useMemo, useState } from 'react';

import { Workspace, History, Journal, Welcome } from './Workspace';
import { Collector } from './Collector';
import { Matrix, RowDetails } from './Matrix';
import ScanDialog from './ScanDialog';
import { Empty, Icon } from './ui';
import { historyPage, isActive, readJson } from './requests';

function currentPage() {
  const route = window.location.hash.slice(1);
  return ['collector', 'history', 'log'].includes(route) ? route : 'map';
}

function parseHeadersInput(raw) {
  const out = {};
  for (const line of (raw || '').split('\n')) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k && v) out[k] = v;
    }
  }
  return out;
}

export default function App() {
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [matrix, setMatrix] = useState(null);
  const [selectedRowId, setSelectedRowId] = useState(null);

  const [filterMode, setFilterMode] = useState('all');
  const [searchText, setSearchText] = useState('');
  const [page, setPage] = useState(currentPage);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [matrixError, setMatrixError] = useState('');
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const navigate = () => {
      setPage(currentPage());
      setSelectedRowId(null);
      setShowNewModal(false);
      window.scrollTo(0, 0);
    };
    window.addEventListener('hashchange', navigate);
    return () => window.removeEventListener('hashchange', navigate);
  }, []);

  function selectScan(id, showMap = true) {
    setSelectedScanId(id);
    setSelectedRowId(null);
    setFilterMode('all');
    setSearchText('');
    setMatrixError('');
    if (id === selectedScanId) setMatrixRevision(n => n + 1);
    if (showMap) window.location.hash = 'map';
    window.scrollTo(0, 0);
  }

  const [showNewModal, setShowNewModal] = useState(false);
  const [modalTab, setModalTab] = useState('form'); // 'form' | 'yaml'
  const [configYaml, setConfigYaml] = useState('');
  const [exampleYaml, setExampleYaml] = useState('');
  const [launchError, setLaunchError] = useState('');
  const [launching, setLaunching] = useState(false);

  const [formState, setFormState] = useState({
    targetName: 'Staging Portal',
    baseUrl: '',
    allowedHosts: '',
    seedPaths: '/, /admin, /dashboard',
    openapiUrls: '',
    verifySsl: false,
    caCertPath: '',
    clientCertPath: '',
    clientKeyPath: '',
    adminCookie: '',
    adminHeaders: '',
    userCookie: '',
    userHeaders: '',
    user_bCookie: '',
    user_bHeaders: '',
    includeUnauth: true,
    checkIdor: true,
    useCollector: false,
    usePlaywrightSpa: false,
    chainApiResponses: true,
    parseJsChunks: true,
    fuzzingEnabled: true,
    recursiveDepth: 2,
    llmEnabled: true,
    llmProvider: 'auto',
    qwenServeUrl: 'http://127.0.0.1:4170',
    alwaysAnalyze: true,
    llmBaseUrl: 'http://127.0.0.1:8765/proxy/v1',
    llmApiKey: 'local',
    allowMutating: false,
    rps: 30,
  });

  // Uploaded HAR files per role (roleName -> { filename, rawJson, summary })
  const [harFiles, setHarFiles] = useState({});

  const [decisionNote, setDecisionNote] = useState('');
  const [copiedKey, setCopiedKey] = useState('');
  const [llmStatus, setLlmStatus] = useState(null);
  const [databaseStatus, setDatabaseStatus] = useState(null);
  const [matrixRevision, setMatrixRevision] = useState(0);
  const [recentRevision, setRecentRevision] = useState(0);

  async function probeLlm() {
    setLlmStatus(null);
    setDatabaseStatus(null);
    fetch('/api/health').then(res => res.json()).then(data => setDatabaseStatus(data.database === 'ok'))
      .catch(() => setDatabaseStatus(false));
    try {
      const res = await fetch('/api/llm/probe');
      setLlmStatus(res.ok ? await res.json() : { ready: false });
    } catch {
      setLlmStatus({ ready: false });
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
    loadDefaultConfig().catch(() => setConfigYaml(''));
    probeLlm();
  }, []);

  // Schedule the next poll only after the previous request has settled.
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let timer;
    async function recent() {
      try {
        const { scans: items } = await historyPage(signal, 6);
        if (signal.aborted) return;
        setScans(items);
        setSelectedScanId(id => id || items[0]?.id || null);
        setLoadError('');
        if (items.some(isActive)) timer = setTimeout(recent, 2500);
      } catch (e) {
        if (!signal.aborted) setLoadError(e.message || 'Не удалось загрузить список сканов');
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    recent();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [retry, recentRevision]);

  const viewingHistory = page === 'history';
  useEffect(() => {
    if (!selectedScanId || viewingHistory) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer;
    async function load() {
      try {
        const res = await fetch('/api/scans/' + selectedScanId + '/matrix', { signal });
        const data = await readJson(res, 'Не удалось загрузить карту API');
        if (signal.aborted) return;
        if (data.scan?.id !== selectedScanId) throw new Error('Не удалось загрузить карту API');
        setMatrix(data);
        setMatrixError('');
        if (isActive(data.scan)) timer = setTimeout(load, 2500);
      } catch (e) {
        if (!signal.aborted) setMatrixError(e.message || 'Не удалось загрузить карту API');
      }
    }
    load();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [selectedScanId, retry, matrixRevision, viewingHistory]);

  const scan = matrix?.scan?.id === selectedScanId ? matrix.scan : null;
  const rows = scan ? matrix.rows : [];
  const roles = scan ? matrix.roles : [];

  const stats = useMemo(() => {
    let anomalies = 0;
    let review = 0;
    let safe = 0;
    let triaged = 0;
    let incomplete = 0;
    let jsonOnly = 0;
    for (const r of rows) {
      if (r.human_decision) triaged++;
      const hasJson = Object.values(r.responses || {}).some(
        (rr) => (rr.content_type || '').toLowerCase().includes('json') || Boolean(rr.json_schema_summary)
      );
      if (hasJson) jsonOnly++;
      if (r.result_code) { incomplete++; continue; }
      const v = r.assessment?.verdict;
      if (v === 'VULNERABLE_BFLA' || v === 'VULNERABLE_UNAUTH' || v === 'POTENTIAL_IDOR') anomalies++;
      else if (v === 'SUSPICIOUS_REVIEW' || v === 'SESSION_EXPIRED') review++;
      else if (v === 'OK_PROTECTED' || v === 'OK_PUBLIC' || v === 'OK_NOT_FOUND') safe++;
    }
    return { total: rows.length, anomalies, review, safe, triaged, incomplete, jsonOnly };
  }, [rows]);

  const filteredRows = useMemo(() => {
    const running = isActive(scan);
    const list = rows.filter((r) => {
      const v = r.result_code ? '' : r.assessment?.verdict || '';
      if (filterMode === 'json') {
        const hasJson = Object.values(r.responses || {}).some(
          (rr) => (rr.content_type || '').toLowerCase().includes('json') || Boolean(rr.json_schema_summary)
        );
        if (!hasJson) return false;
      }
      if (filterMode === 'anomalies' && !['VULNERABLE_BFLA', 'VULNERABLE_UNAUTH', 'POTENTIAL_IDOR'].includes(v)) {
        return false;
      }
      if (filterMode === 'review' && !['SUSPICIOUS_REVIEW', 'SESSION_EXPIRED'].includes(v)) {
        return false;
      }
      if (filterMode === 'ok' && !['OK_PROTECTED', 'OK_PUBLIC', 'OK_NOT_FOUND'].includes(v)) {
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
    if (running) {
      // Show already-checked rows with responses at the top while scan is still in progress!
      return [...list].sort((a, b) => {
        const aReady = Object.keys(a.responses || {}).length > 0 ? 1 : 0;
        const bReady = Object.keys(b.responses || {}).length > 0 ? 1 : 0;
        return bReady - aReady;
      });
    }
    return list;
  }, [rows, filterMode, searchText, scan]);

  const selectedRow = useMemo(
    () => rows.find((r) => r.id === selectedRowId) || null,
    [rows, selectedRowId]
  );

  useEffect(() => {
    if (selectedRow) {
      setDecisionNote(selectedRow.human_decision?.note || '');
    }
  }, [selectedRow?.id]);

  function updateForm(key, val) {
    setFormState((prev) => ({ ...prev, [key]: val }));
  }

  async function handleHarUpload(roleName, event) {
    const file = event.target.files?.[0];
    if (!file) return;
    setLaunchError('');
    try {
      const text = await file.text();
      const allowedList = formState.allowedHosts
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch('/api/har/inspect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          har_json: text,
          role_name: roleName,
          allowed_hosts: allowedList.length > 0 ? allowedList : null,
        }),
      });
      const info = await res.json();
      if (!res.ok) {
        setLaunchError(info.detail || 'Ошибка чтения HAR');
        return;
      }
      setHarFiles((prev) => ({
        ...prev,
        [roleName]: { filename: file.name, rawJson: text, summary: info },
      }));

      // Auto-fill Base URL, Cookies, and Auth headers from HAR!
      setFormState((prev) => {
        const next = { ...prev };
        if (!next.baseUrl && info.inferred_base_url) {
          next.baseUrl = info.inferred_base_url;
        }
        if (roleName === 'admin' && !next.adminCookie && info.cookie_string) {
          next.adminCookie = info.cookie_string;
        }
        if (roleName === 'user' && !next.userCookie && info.cookie_string) {
          next.userCookie = info.cookie_string;
        }
        if (roleName === 'user_b' && !next.user_bCookie && info.cookie_string) {
          next.user_bCookie = info.cookie_string;
        }
        const hdrLines = Object.entries(info.extracted_headers || {})
          .map(([k, v]) => `${k}: ${v}`)
          .join('\n');
        if (roleName === 'admin' && !next.adminHeaders && hdrLines) {
          next.adminHeaders = hdrLines;
        }
        if (roleName === 'user' && !next.userHeaders && hdrLines) {
          next.userHeaders = hdrLines;
        }
        if (roleName === 'user_b' && !next.user_bHeaders && hdrLines) {
          next.user_bHeaders = hdrLines;
        }
        return next;
      });
    } catch (err) {
      setLaunchError(`Не удалось прочитать HAR: ${err}`);
    } finally {
      event.target.value = '';
    }
  }

  function buildConfigFromForm() {
    const baseUrl = formState.baseUrl.trim();
    if (!baseUrl) {
      throw new Error('Укажите Base URL стенда (или загрузите .har — URL подставится сам)');
    }
    const allowedHosts = formState.allowedHosts
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const seedPaths = formState.seedPaths
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const openapiUrls = formState.openapiUrls
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const roleList = [
      {
        name: 'admin',
        privilege_level: 100,
        description: 'Администратор',
        cookies: formState.adminCookie,
        headers: parseHeadersInput(formState.adminHeaders),
        extract_auth_from_har: true,
      },
      {
        name: 'user',
        privilege_level: 10,
        description: 'Пользователь А',
        cookies: formState.userCookie,
        headers: parseHeadersInput(formState.userHeaders),
        extract_auth_from_har: true,
      },
    ];
    if (formState.user_bCookie.trim() || formState.user_bHeaders.trim() || harFiles.user_b) {
      roleList.push({
        name: 'user_b',
        privilege_level: 10,
        description: 'Пользователь Б (IDOR)',
        cookies: formState.user_bCookie,
        headers: parseHeadersInput(formState.user_bHeaders),
        extract_auth_from_har: true,
      });
    }
    if (formState.includeUnauth) {
      roleList.push({
        name: 'unauth',
        privilege_level: 0,
        description: 'Гость без авторизации',
        cookies: {},
        headers: {},
      });
    }

    return {
      target: {
        name: formState.targetName.trim() || baseUrl,
        base_url: baseUrl,
        allowed_hosts: allowedHosts,
        seed_paths: seedPaths.length > 0 ? seedPaths : ['/'],
        openapi_urls: openapiUrls,
      },
      tls: {
        verify_ssl: formState.verifySsl,
        ca_cert_path: formState.caCertPath.trim() || null,
        client_cert_path: formState.clientCertPath.trim() || null,
        client_key_path: formState.clientKeyPath.trim() || null,
      },
      roles: roleList,
      crawl: {
        enabled: true,
        max_pages_per_role: 80,
        max_depth: 4,
        parse_js_bundles: true,
        parse_js_chunks: formState.parseJsChunks,
        max_js_files: 60,
        discover_openapi: true,
        chain_api_responses: formState.chainApiResponses,
        use_playwright_spa: formState.usePlaywrightSpa,
        playwright_max_pages: 30,
        playwright_click_navigation: true,
        playwright_max_clicks_per_page: 24,
      },
      fuzzing: {
        enabled: formState.fuzzingEnabled,
        use_llm_wordlist: formState.llmEnabled,
        llm_wordlist_size: 100,
        recursive_depth: Number(formState.recursiveDepth) || 2,
        use_ffuf_if_available: true,
        probe_405_methods: true,
      },
      replay: {
        allow_mutating_methods: formState.allowMutating,
        check_idor: formState.checkIdor,
        blocked_path_keywords: ['logout', 'signout', 'logoff', 'log-out', 'sign-out', 'kill-session', 'revoke-session', 'delete-account', 'reset-db'],
        requests_per_second: Number(formState.rps) || 15,
        concurrency: 8,
        timeout_seconds: 15.0,
      },
      llm: {
        enabled: formState.llmEnabled,
        provider: formState.llmProvider || 'auto',
        qwen_serve_url: formState.qwenServeUrl.trim() || 'http://127.0.0.1:4170',
        base_url: formState.llmBaseUrl.trim() || 'http://127.0.0.1:8765/proxy/v1',
        api_key: formState.llmApiKey.trim() || 'local',
        fast_model: 'auto',
        reasoning_model: 'auto',
        fallback_to_gigacode_v1: true,
        always_analyze: formState.alwaysAnalyze,
        llm_concurrency: 4,
        max_body_chars_for_llm: 3500,
        enable_adversarial_validator: true,
        min_alert_confidence: 0.75,
        timeout_seconds: 120.0,
        verify_ssl: false,
      },
    };
  }

  async function handleStartScan() {
    setLaunchError('');
    setLaunching(true);
    try {
      const harPayload = {};
      for (const [roleName, item] of Object.entries(harFiles)) {
        if (item?.rawJson) harPayload[roleName] = item.rawJson;
      }

      const body =
        modalTab === 'form'
          ? { config: buildConfigFromForm(), har_uploads: harPayload, use_collector: Boolean(formState.useCollector) }
          : { config_yaml: configYaml, har_uploads: harPayload, use_collector: Boolean(formState.useCollector) };

      const res = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        setLaunchError(data.detail || 'Ошибка запуска сканирования');
      } else {
        setShowNewModal(false);
        setRecentRevision(n => n + 1);
        selectScan(data.scan_id);
      }
    } catch (e) {
      setLaunchError(e.message || String(e));
    } finally {
      setLaunching(false);
    }
  }

  async function handleSaveDecision(decision) {
    if (!selectedRow || !selectedScanId) return;
    const res = await fetch(`/api/scans/${selectedScanId}/decisions`, {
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
    const result = await readJson(res, 'Не удалось сохранить решение');
    if (result.status !== 'saved') throw new Error('Сервер не подтвердил сохранение');
    setMatrixRevision(n => n + 1);
  }

  function copyCurl(key, text) {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1500);
  }

  function openNew() {
    setLaunchError('');
    setShowNewModal(true);
  }

  const error = loadError || (page !== 'history' && matrixError);
  const unavailable = error && (!scans.length || (page !== 'history' && !scan));
  const refresh = <button className="btn small" onClick={() => setRetry(n => n + 1)}>
    <Icon name="refresh" size={16} />Повторить
  </button>;

  return (
    <Workspace page={page} scans={scans} selectedId={selectedScanId} onSelect={selectScan}
      status={llmStatus} database={databaseStatus} probe={probeLlm}>
      {error && !unavailable && <div role="alert" className="card notice split">
        <span>{error}. Показаны последние доступные данные.</span>{refresh}
      </div>}
      {unavailable && page !== 'collector' ? <Empty title={error} icon="pulse"><p>Проверьте соединение с сервером Hyena.</p>{refresh}</Empty>
        : page === 'collector' ? <Collector onStarted={(sid) => { setRecentRevision(n => n + 1); selectScan(sid); }} />
        : loading || (page !== 'history' && selectedScanId && !scan) ?
          <div className="card skeleton" role="status" aria-label="Загрузка" />
        : page === 'history' ? <History onSelect={selectScan} onNew={openNew} />
        : page === 'log' ? <Journal scans={scans} scan={scan} onSelect={id => selectScan(id, false)} />
        : !scan ? <Welcome onNew={openNew} />
        : <Matrix key={scan.id} onRefresh={() => setMatrixRevision(n => n + 1)} scan={scan} stats={stats} roles={roles} filteredRows={filteredRows}
            filterMode={filterMode} setFilterMode={setFilterMode} searchText={searchText} setSearchText={setSearchText}
            onSelect={setSelectedRowId} onNew={openNew} />}
      {selectedRow && <RowDetails key={selectedRow.id} row={selectedRow} roles={roles} active={isActive(scan)} onClose={() => setSelectedRowId(null)}
        decisionNote={decisionNote} setDecisionNote={setDecisionNote} handleSaveDecision={handleSaveDecision}
        copiedKey={copiedKey} copyCurl={copyCurl} />}
      {showNewModal && <ScanDialog tab={modalTab} onTab={setModalTab} onClose={() => setShowNewModal(false)}
        configYaml={configYaml} setConfigYaml={setConfigYaml} exampleYaml={exampleYaml} formState={formState}
        updateForm={updateForm} harFiles={harFiles} handleHarUpload={handleHarUpload} launchError={launchError}
        launching={launching} onStart={handleStartScan} />}
    </Workspace>
  );
}
