import React, { useState } from 'react';
import { Dialog, Empty, Icon, NewScanButton, Progress, ScanStatus, Search, when } from './ui';
import { Guide } from './Workspace';

const VERDICT_META = {
  VULNERABLE_BFLA: { label: 'Права администратора · BFLA', cls: 'pill-danger' },
  VULNERABLE_UNAUTH: { label: 'Доступ без входа', cls: 'pill-danger' },
  POTENTIAL_IDOR: { label: 'Возможный IDOR', cls: 'pill-danger' },
  SUSPICIOUS_REVIEW: { label: 'Требует проверки', cls: 'pill-warn' },
  OK_PROTECTED: { label: 'Защищено', cls: 'pill-ok' },
  OK_PUBLIC: { label: 'Публичный доступ', cls: 'pill-info' },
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

function ResponseCode({ response }) {
  if (!response) return <span className="muted">—</span>;
  const { status_code: code, error } = response;
  return <span className={'mono http ' + statusPillClass(code, error)}>{error || !code ? 'Нет ответа' : 'HTTP ' + code}</span>;
}

function Verdict({ assessment }) {
  const vm = VERDICT_META[assessment?.verdict] || { label: assessment?.verdict || 'Нет оценки', cls: 'pill-muted' };
  return <>
    <span className={'pill ' + vm.cls}>{vm.label}</span>
    {assessment && <div className="meta">
      {assessmentSource(assessment.analyzed_by)}
      {Number.isFinite(assessment.confidence) && <div>Уверенность {Math.round(assessment.confidence * 100)}%</div>}
    </div>}
  </>;
}

function MatrixRow({ row, roles, onSelect }) {
  const decision = HUMAN_META[row.human_decision?.decision];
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
        <ResponseCode response={response} />
        {response && !response.error && <span className="meta">{response.body_size} Б</span>}
      </td>;
    })}
    <td><span className="mobile-label">Оценка</span><Verdict assessment={row.assessment} /></td>
    <td><span className="mobile-label">Решение</span>
      {decision ? <span className={'pill ' + decision.cls}>{decision.label}</span> : <span className="muted">Не разобрано</span>}
    </td>
    <td className="arrow"><Icon name="right" size={16} /></td>
  </tr>;
}

export function Matrix({ scan, stats, roles, filteredRows, filterMode, setFilterMode, searchText, setSearchText,
  onSelect, onNew }) {
  const [guide, setGuide] = useState(false);
  return <>
    <header className="page-head project-head">
      <h1>{scan.target_name}</h1>
      <p className="target-meta"><ScanStatus scan={scan} /><span>{scan.base_url}</span><time>{when(scan.created_at)}</time></p>
      <NewScanButton onClick={onNew} />
    </header>
    {scan.status !== 'completed' && <section className="card run-status">
      <div className="split"><span>{scan.phase}</span><strong>{scan.progress}%</strong></div>
      <Progress value={scan.progress} />
      {scan.error && <p className="danger">{scan.error}</p>}
    </section>}
    <Summary stats={stats} />
    <div className="split map-head">
      <div className="inline"><h2>Карта API</h2>
        <button className="icon-btn" onClick={() => setGuide(true)} aria-label="Как читать карту"><Icon name="help" size={18} /></button>
      </div>
      <div className="inline">
        {['markdown', 'json'].map(format => <a key={format} className="btn small" href={'/api/scans/' + scan.id + '/export?format=' + format} target="_blank" rel="noreferrer">
          <Icon name="download" size={16} />{format === 'json' ? 'JSON' : 'Markdown'}
        </a>)}
      </div>
    </div>
    {guide && <Dialog title="Как читать карту" onClose={() => setGuide(false)}><div className="dialog-content"><Guide /></div></Dialog>}
    <div className="toolbar">
      <div className="chips" role="group" aria-label="Фильтр по оценке">
        {[
          ['all', 'Все', stats.total], ['anomalies', 'Аномалии', stats.anomalies],
          ['review', 'На проверке', stats.review], ['ok', 'Без замечаний', stats.safe],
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
        <tbody>{filteredRows.map(row => <MatrixRow key={row.id} row={row} roles={roles} onSelect={onSelect} />)}</tbody>
      </table>
    </div> : stats.total ? <Empty icon="search" title="По этим условиям ничего не найдено">
      <button className="btn" onClick={() => { setFilterMode('all'); setSearchText(''); }}>Сбросить фильтры</button>
    </Empty> : <Empty icon="map" title="В карте пока нет маршрутов" />}
    <p className="scan-id mono">ID {scan.id} · {scan.phase}</p>
  </>;
}

export function RowDetails({ row, roles, onClose, decisionNote, setDecisionNote, handleSaveDecision, copiedKey, copyCurl }) {
  const a = row.assessment;
  return <Dialog title="Детали маршрута" onClose={onClose} variant="drawer">
    <div className="dialog-content stack">
      <div className="route-title"><Method method={row.method} /><strong className="mono">{row.sample_url || row.normalized_path}</strong></div>
      {row.sample_body && <section>
        <h3>Тело запроса · {row.sample_content_type || 'raw'}</h3>
        <pre>{row.sample_body}</pre>
      </section>}
      {a && <section className="card detail-block">
        <Verdict assessment={a} />
        <p>{a.llm_explanation}</p>
        {a.llm_evidence && <p className="muted">Основание оценки — {a.llm_evidence}</p>}
        {a.validator_notes && <p className="warn">Валидатор ({a.validator_status}) — {a.validator_notes}</p>}
      </section>}
      <section>
        <h3>Решение аналитика</h3>
        <input aria-label="Комментарий аналитика" placeholder="Комментарий к решению" value={decisionNote}
          onChange={e => setDecisionNote(e.target.value)} />
        <div className="actions decisions">
          {['confirmed_bug', 'expected_ok', 'false_positive'].map(key => (
            <button key={key} className={'btn small ' + HUMAN_META[key].cls}
              aria-pressed={row.human_decision?.decision === key} onClick={() => handleSaveDecision(key)}>
              {key === 'confirmed_bug' ? 'Подтвердить баг' : HUMAN_META[key].label}
            </button>
          ))}
        </div>
      </section>
      <section>
        <h3>Ответы по ролям</h3>
        <p className="muted">HTTP-статус присылает сервер. Даже при HTTP 200 в теле может быть сообщение «Страница не найдена».</p>
        <div className="responses">
          {roles.map(r => {
            const rr = row.responses?.[r.name];
            if (!rr) return null;
            return <article key={r.name} className="card detail-block">
              <div className="split"><strong>{r.name} <span className="muted">({r.privilege_level})</span></strong>
                <span><ResponseCode response={rr} />{!rr.error && <span className="muted"> · {rr.body_size} Б · {rr.elapsed_ms} мс</span>}</span>
              </div>
              {rr.error ? <pre className="danger">{rr.error}</pre> : <>
                {rr.redirect_location && <p className="muted">Location: {rr.redirect_location}</p>}
                {rr.json_schema_summary && <p className="muted">Схема JSON · {rr.json_schema_summary}</p>}
                <pre>{rr.body_preview || 'Пустое тело ответа'}</pre>
              </>}
              {rr.curl_command && <button className="btn small" onClick={() => copyCurl(r.name, rr.curl_command)}>
                <Icon name="copy" size={16} />{copiedKey === r.name ? 'Скопировано' : 'Копировать curl'}
              </button>}
            </article>;
          })}
        </div>
      </section>
    </div>
  </Dialog>;
}
