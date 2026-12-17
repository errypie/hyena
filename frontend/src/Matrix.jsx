import React, { useState } from 'react';
import { Dialog, Empty, Icon, NewScanButton, Progress, ScanStatus, Search, when } from './ui';
import { GroupAssignDialog, Guide } from './Workspace';
import { deleteScanById, isActive, readJson } from './requests';

const VERDICT_META = {
  VULNERABLE_BFLA: { label: 'Права администратора · BFLA', cls: 'pill-danger' },
  VULNERABLE_UNAUTH: { label: 'Доступ без входа', cls: 'pill-danger' },
  POTENTIAL_IDOR: { label: 'Возможный IDOR', cls: 'pill-danger' },
  SUSPICIOUS_REVIEW: { label: 'Требует проверки', cls: 'pill-warn' },
  SESSION_EXPIRED: { label: 'Сессия не принята · 401', cls: 'pill-warn' },
  OK_PROTECTED: { label: 'Защищено', cls: 'pill-ok' },
  OK_PUBLIC: { label: 'Публичный доступ', cls: 'pill-info' },
  OK_NOT_FOUND: { label: 'Не найдено · 404', cls: 'pill-muted' },
};

const HUMAN_META = {
  confirmed_bug: { label: 'Подтверждён баг', cls: 'pill-danger' },
  expected_ok: { label: 'Ожидаемый доступ', cls: 'pill-ok' },
  false_positive: { label: 'Ложное срабатывание', cls: 'pill-muted' },
  ignore: { label: 'Пропущено', cls: 'pill-muted' },
};

function assessmentSource(source) {
  if (source === 'heuristic') return 'Оценка по правилам';
  if (source?.startsWith('llm+validator:')) return 'Проверка валидатором · ' + source.slice(14);
  if (source?.startsWith('llm:')) return 'Оценка модели · ' + source.slice(4);
  return source || 'Источник неизвестен';
}

function statusPillClass(code, err) {
  if (err || !code) return 'pill-muted';
  if (code >= 200 && code < 300) return 'pill-ok';
  if (code === 401 || code === 403) return 'pill-info';
  if (code === 405 || code === 400 || code === 422) return 'pill-warn';
  if (code >= 500) return 'pill-danger';
  return 'pill-muted';
}

function Summary({ stats }) {
  const part = stats.total ? Math.round(stats.triaged * 100 / stats.total) : 0;
  return <section className="metrics" aria-label="Сводка">
    {[
      ['Всего маршрутов', stats.total, ''],
      ['Аномалии', stats.anomalies, stats.anomalies ? 'danger' : ''],
      ['На проверке', stats.review, stats.review ? 'warn' : ''],
      ['Без замечаний', stats.safe, 'ok'],
    ].map(([label, count, color]) => <div key={label} className="card metric">
      <span>{label}</span><strong className={color}>{count}</strong>
    </div>)}
    <div className="card metric manual">
      <div><span>Проверено вручную</span><strong>{stats.triaged} <small>/ {stats.total}</small></strong></div>
      <svg viewBox="0 0 48 48" width="48" height="48" aria-hidden="true">
        <circle cx="24" cy="24" r="20" />
        <circle cx="24" cy="24" r="20" pathLength="100" strokeDasharray={part + ' 100'} />
      </svg>
    </div>
  </section>;
}

function Method({ method }) {
  const tone = { GET: 'info', POST: 'ok', PUT: 'warn', PATCH: 'purple', DELETE: 'danger' }[method] || 'muted';
  return <span className={'method mono ' + tone}>{method}</span>;
}

function ResponseCode({ response, active }) {
  if (!response) return <span className="muted">{active ? 'В очереди…' : '—'}</span>;
  const { status_code: code, effective_status: eff, error } = response;
  const hasOverride = eff && code && eff !== code;
  return <span className="inline" style={{ flexWrap: 'wrap', gap: 4 }}>
    <span className={'mono http ' + statusPillClass(code, error)}>{error || !code ? 'Нет ответа' : 'HTTP ' + code}</span>
    {hasOverride && <span className={'mono http ' + statusPillClass(eff, false)} title="Реальный код по оценке анализа">AI→{eff}</span>}
  </span>;
}

function Verdict({ assessment, incomplete, active, hasResponses }) {
  if (active && !hasResponses) return <span className="pill pill-muted">Ожидает проверки…</span>;
  if (incomplete) return <span className="pill pill-warn">Недостаточно данных</span>;
  const vm = VERDICT_META[assessment?.verdict] || { label: assessment?.verdict || 'Нет оценки', cls: 'pill-muted' };
  return <>
    <span className={'pill ' + vm.cls}>{vm.label}</span>
    {assessment && <div className="meta">
      {assessmentSource(assessment.analyzed_by)}
      {Number.isFinite(assessment.confidence) && <div>Уверенность {Math.round(assessment.confidence * 100)}%</div>}
    </div>}
  </>;
}

function MatrixRow({ row, roles, active, onSelect }) {
  const decision = HUMAN_META[row.human_decision?.decision];
  const hasResponses = Object.keys(row.responses || {}).length > 0;
  return <tr onClick={() => onSelect(row.id)}>
    <td className="route">
      <button onClick={e => { e.stopPropagation(); onSelect(row.id); }} aria-haspopup="dialog">
        <Method method={row.method} /><span className="mono">{row.normalized_path}</span>
      </button>
      <span className="meta">{[row.discovery_source, ...(row.tags || []).slice(0, 4)].filter(Boolean).join(' · ')}</span>
    </td>
    {roles.map(r => {
      const response = row.responses?.[r.name];
      return <td key={r.name} className="role">
        <span className="mobile-label">{r.name} ({r.privilege_level})</span>
        <ResponseCode response={response} active={active} />
        {response && !response.error && <span className="meta">{response.body_size} Б</span>}
      </td>;
    })}
    <td><span className="mobile-label">Оценка</span><Verdict assessment={row.assessment} incomplete={row.result_code} active={active} hasResponses={hasResponses} /></td>
    <td><span className="mobile-label">Решение</span>
      {decision ? <span className={'pill ' + decision.cls}>{decision.label}</span> : <span className="muted">Не разобрано</span>}
    </td>
    <td className="arrow"><Icon name="right" size={16} /></td>
  </tr>;
}

function CancelButton({ scan, onRefresh }) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  async function cancel() {
    if (!window.confirm('Остановить задачу? Уже сохранённые результаты останутся в истории.')) return;
    setPending(true);
    setError('');
    try {
      const response = await fetch('/api/scans/' + scan.id + '/cancel', { method: 'POST' });
      await readJson(response, 'Не удалось отменить задачу');
      onRefresh();
    } catch (e) {
      setError(e.message);
      setPending(false);
    }
  }
  return <div className="actions">
    {error && <span role="alert" className="danger">{error}</span>}
    <button className="btn small danger" onClick={cancel} disabled={pending}>{pending ? 'Остановка…' : 'Отменить задачу'}</button>
  </div>;
}

export function Matrix({ scan, onRefresh, stats, roles, filteredRows, filterMode, setFilterMode, searchText, setSearchText,
  onSelect, onNew, knownGroups = [], onMetaChanged, onDeleted }) {
  const [guide, setGuide] = useState(false);
  const [groupDialogOpen, setGroupDialogOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteErr, setDeleteErr] = useState('');

  async function handleDeleteCurrent() {
    if (!window.confirm(`Удалить скан «${scan.target_name}» безвозвратно?`)) return;
    setDeleting(true);
    setDeleteErr('');
    try {
      await deleteScanById(scan.id);
      onDeleted?.(scan.id);
    } catch (e) {
      setDeleteErr(e.message || 'Не удалось удалить скан');
      setDeleting(false);
    }
  }

  return <>
    <header className="page-head project-head">
      <h1>{scan.target_name}</h1>
      <p className="target-meta">
        <ScanStatus scan={scan} />
        <button
          type="button"
          className={'btn small ' + (scan.group_name ? 'pill-info' : 'muted')}
          style={{ minHeight: 28, padding: '0 10px', fontSize: 12 }}
          onClick={() => setGroupDialogOpen(true)}
          title="Назначить или переименовать группу скана"
        >
          <Icon name="folder" size={14} />
          {scan.group_name || '+ В группу'}
        </button>
        <span>{scan.base_url}</span>
        <time>{when(scan.created_at)}</time>
      </p>
      <NewScanButton onClick={onNew} />
    </header>
    {deleteErr && <p className="danger" role="alert" style={{ marginBottom: 12 }}>{deleteErr}</p>}
    {scan.status !== 'completed' && <section className="card run-status">
      {isActive(scan) && <>
        <div className="split"><span>{scan.phase} · {scan.progress}%</span><CancelButton scan={scan} onRefresh={onRefresh} /></div>
        <Progress value={scan.progress} />
      </>}
      {scan.error && <p className={scan.status === 'failed' ? 'danger' : 'warn'}>{scan.error} {scan.error_code && '(' + scan.error_code + ')'}</p>}
      {scan.warnings?.includes('DATA_CORRUPTED') && <p className="warn">Повреждённые поля пропущены (DATA_CORRUPTED).</p>}
    </section>}
    <Summary stats={stats} />
    {stats.incomplete > 0 && <p className="meta incomplete-note">Маршрутов без достоверной оценки — {stats.incomplete}. Они не входят в счётчики автоматических оценок.</p>}
    <div className="split map-head">
      <div className="inline"><h2>Карта API</h2>
        <button className="icon-btn" onClick={() => setGuide(true)} aria-label="Как читать карту"><Icon name="help" size={18} /></button>
      </div>
      <div className="inline" style={{ flexWrap: 'wrap' }}>
        {!isActive(scan) && <button className="icon-btn" onClick={onRefresh} aria-label="Обновить карту"><Icon name="refresh" size={16} /></button>}
        {['markdown', 'json'].map(format => <a key={format} className="btn small" href={'/api/scans/' + scan.id + '/export?format=' + format} target="_blank" rel="noreferrer">
          <Icon name="download" size={16} />{format === 'json' ? 'JSON' : 'Markdown'}
        </a>)}
        <button type="button" className="btn small danger" disabled={deleting} onClick={handleDeleteCurrent}>
          <Icon name="trash" size={15} />{deleting ? 'Удаление…' : 'Удалить скан'}
        </button>
      </div>
    </div>
    {guide && <Dialog title="Как читать карту" onClose={() => setGuide(false)}><div className="dialog-content"><Guide /></div></Dialog>}
    {groupDialogOpen && (
      <GroupAssignDialog
        scan={scan}
        knownGroups={knownGroups}
        onClose={() => setGroupDialogOpen(false)}
        onSaved={() => { onRefresh(); onMetaChanged?.(); }}
      />
    )}
    <div className="toolbar">
      <div className="chips" role="group" aria-label="Фильтр по оценке">
        {[
          ['all', 'Все', stats.total],
          ['json', 'Только JSON API', stats.jsonOnly || 0],
          ['anomalies', 'Аномалии', stats.anomalies],
          ['review', 'На проверке', stats.review],
          ['ok', 'Без замечаний', stats.safe],
          ['untriaged', 'Не разобрано', stats.total - stats.triaged],
        ].map(([id, label, count]) => <button key={id} aria-pressed={filterMode === id} onClick={() => setFilterMode(id)}>
          {label}<span>{count}</span>
        </button>)}
      </div>
      <Search label="Путь, метод или тег" value={searchText} onChange={setSearchText} />
    </div>
    {filteredRows.length ? <div className="card table-card">
      <table aria-label="Карта API по ролям">
        <thead><tr><th>Метод и маршрут</th>
          {roles.map(r => <th key={r.name}>{r.name} <span>({r.privilege_level})</span></th>)}
          <th>Оценка</th><th>Решение</th><th aria-hidden="true" />
        </tr></thead>
        <tbody>{filteredRows.map(row => <MatrixRow key={row.id} row={row} roles={roles} active={isActive(scan)} onSelect={onSelect} />)}</tbody>
      </table>
    </div> : stats.total ? <Empty icon="search" title="По этим условиям ничего не найдено">
      <button className="btn" onClick={() => { setFilterMode('all'); setSearchText(''); }}>Сбросить фильтры</button>
    </Empty> : <Empty icon="map" title="В карте пока нет маршрутов" />}
    <p className="scan-id mono">ID {scan.id} · {scan.phase}</p>
  </>;
}

function formatHeadersBlock(headers) {
  if (!headers || typeof headers !== 'object') return '';
  return Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n');
}

function RoleTranscriptCard({ role, rr, row, active, copiedKey, copyCurl }) {
  const [view, setView] = useState('both'); // 'both' | 'request' | 'response'
  const reqHeadersText = formatHeadersBlock(rr?.request_headers);
  const respHeadersText = formatHeadersBlock(rr?.headers);
  return <article className="card detail-block">
    <div className="split">
      <strong>{role.name} <span className="muted">({role.privilege_level})</span></strong>
      <ResponseCode response={rr} active={active} />
    </div>
    {rr?.effective_meaning && <p className="meta">Оценка ответа: <strong>{rr.effective_meaning}</strong></p>}
    {!rr ? <p className="muted">{active ? 'Маршрут в очереди на реплей ролей — запрос и ответ появятся автоматически.' : 'Ответ для этой роли не сохранён.'}</p>
      : <>
        <div className="segments" style={{ marginTop: 4 }} role="group" aria-label={'Режим просмотра ' + role.name}>
          {[['both', 'Запрос + Ответ'], ['request', 'Запрос'], ['response', 'Ответ']].map(([id, label]) => (
            <button key={id} aria-pressed={view === id} onClick={() => setView(id)}>{label}</button>
          ))}
        </div>

        {(view === 'both' || view === 'request') && <div className="stack" style={{ gap: 6 }}>
          <p className="meta"><strong>Запрос ({role.name})</strong></p>
          <pre>{[
            `${rr.request_method || row.method} ${rr.request_url || row.sample_url || row.normalized_path}`,
            reqHeadersText,
            rr.request_body ? '\n' + rr.request_body : '',
          ].filter(Boolean).join('\n')}</pre>
        </div>}

        {(view === 'both' || view === 'response') && <div className="stack" style={{ gap: 6 }}>
          <p className="meta"><strong>Ответ ({role.name})</strong> · {[
            rr.content_type,
            Number.isFinite(rr.body_size) && rr.body_size + ' Б',
            Number.isFinite(rr.elapsed_ms) && rr.elapsed_ms + ' мс',
          ].filter(Boolean).join(' · ')}</p>
          {rr.error ? <pre className="danger">{rr.error}</pre> : <>
            {(rr.status_code === 401 || rr.effective_status === 401) && role.privilege_level > 0 && (
              <p className="warn">Сервер отклонил сессию роли «{role.name}» (401 / форма входа). Проверьте или обновите Cookie этой роли.</p>
            )}
            {rr.redirect_location && <p className="muted">Location: {rr.redirect_location}</p>}
            {rr.json_schema_summary && <p className="muted">Схема JSON · {rr.json_schema_summary}</p>}
            {respHeadersText && <details><summary>Заголовки ответа</summary><pre>{respHeadersText}</pre></details>}
            {rr.body_preview ? <pre>{rr.body_preview}</pre>
              : <p className="muted">{rr.body_size === 0 ? 'Пустое тело ответа' : 'Фрагмент ответа недоступен'}</p>}
          </>}
        </div>}
      </>}
    {rr?.curl_command && <button className="btn small" onClick={() => copyCurl(role.name, rr.curl_command)}>
      <Icon name="copy" size={16} />{copiedKey === role.name ? 'Скопировано' : 'Копировать curl'}
    </button>}
  </article>;
}

export function RowDetails({ row, roles, active, onClose, decisionNote, setDecisionNote, handleSaveDecision, copiedKey, copyCurl }) {
  const a = row.assessment;
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [saveError, setSaveError] = useState('');
  async function save(key) {
    setSaving(true);
    setSaveError('');
    setSaved(false);
    try {
      await handleSaveDecision(key);
      setSaved(true);
    } catch (e) {
      setSaveError(e.message || 'Не удалось сохранить решение');
    } finally {
      setSaving(false);
    }
  }
  return <Dialog title="Детали маршрута" onClose={onClose} variant="drawer">
    <div className="dialog-content stack">
      <section className="sample">
        <div className="route-title"><Method method={row.method} /><strong className="mono">{row.sample_url || row.normalized_path}</strong></div>
        <p className="meta">Источник: {row.discovery_source} · Роли обнаружения: {(row.discovered_by_roles || []).join(', ') || '—'}</p>
        {row.sample_body && <details>
          <summary>Тело примера {row.sample_content_type && ' · ' + row.sample_content_type}</summary>
          <pre>{row.sample_body}</pre>
        </details>}
      </section>

      {a && <section className={'card detail-block' + (row.result_code ? ' warn' : '')}>
        <Verdict assessment={a} incomplete={row.result_code} />
        {a.user_hint && <p><strong>Подсказка:</strong> {a.user_hint}</p>}
        <p>{a.llm_explanation}</p>
        {a.llm_evidence && <p className="muted">Основание — {a.llm_evidence}</p>}
        {a.validator_notes && <p className="warn">Валидатор ({a.validator_status}) — {a.validator_notes}</p>}
        {row.result_code && <p className="meta">Код полноты: {row.result_code}{row.warnings?.includes('DATA_CORRUPTED') ? ' · Часть данных повреждена.' : ''}</p>}
      </section>}

      <section>
        <h3>Запросы и ответы по ролям</h3>
        <div className="responses">
          {roles.map(role => (
            <RoleTranscriptCard
              key={role.name}
              role={role}
              rr={row.responses?.[role.name]}
              row={row}
              active={active}
              copiedKey={copiedKey}
              copyCurl={copyCurl}
            />
          ))}
        </div>
      </section>

      <section>
        <h3>Решение аналитика</h3>
        <input aria-label="Комментарий аналитика" placeholder="Комментарий к решению" value={decisionNote}
          disabled={saving} onChange={e => { setSaved(false); setDecisionNote(e.target.value); }} />
        <div className="actions decisions">
          {['confirmed_bug', 'expected_ok', 'false_positive'].map(key => (
            <button key={key} className={'btn small ' + HUMAN_META[key].cls}
              aria-pressed={row.human_decision?.decision === key} disabled={saving} onClick={() => save(key)}>
              {key === 'confirmed_bug' ? 'Подтвердить баг' : HUMAN_META[key].label}
            </button>
          ))}
        </div>
        {saving && <p className="meta" role="status">Сохранение…</p>}
        {saved && <p className="ok save-message" role="status">Решение сохранено</p>}
        {saveError && <p className="danger save-message" role="alert">{saveError}</p>}
      </section>
    </div>
  </Dialog>;
}
