import React, { useEffect, useMemo, useState } from 'react';
import { deleteScanById, deleteScanGroup, historyPage, isActive, mergeScansRequest, renameScanGroup, updateScanMeta } from './requests';
import { Dialog, Empty, Icon, NewScanButton, Progress, ScanStatus, Search, when } from './ui';
import mapImage from './map.svg';

const pages = [
  ['map', 'Карта API', 'map'],
  ['collector', 'Сбор трафика', 'code'],
  ['history', 'История сканов', 'layers'],
  ['log', 'Журнал', 'pulse'],
];

function Navigation({ page }) {
  return <nav aria-label="Разделы">{pages.map(([id, label, icon]) => (
    <a key={id} href={'#' + id} aria-current={page === id ? 'page' : undefined}>
      <Icon name={icon} />{label}
    </a>
  ))}</nav>;
}

function Brand() {
  return <a className="brand" href="#map"><img src="/hyena.svg" width="32" height="32" alt="" />Hyena</a>;
}

function Connection({ status, probe, database }) {
  const [open, setOpen] = useState(false);
  const qwen = status?.services?.qwen_serve;
  const giga = status?.services?.gigacode;
  const activeName = status?.active_provider === 'qwen_serve'
    ? 'Qwen Serve'
    : status?.active_provider === 'gigacode'
    ? 'GigaCode'
    : 'LLM-сервисы';
  const activeAddr = status?.active_provider === 'qwen_serve'
    ? 'localhost:4170'
    : status?.active_provider === 'gigacode'
    ? 'localhost:8765'
    : ':4170 / :8765';
  const label = !status ? 'Проверка…' : status.ready ? 'Подключён' : 'Недоступен';
  const dot = <i className={'dot ' + (!status ? 'muted' : status.ready ? 'ok' : 'danger')} />;
  return <>
    <button className="connection" onClick={() => setOpen(true)} aria-label={activeName + '. ' + label}>
      <span><span className="inline">{dot}{activeName}</span>
        <span className="meta">{label} · {activeAddr}</span>
      </span>
      <Icon name="right" size={16} />
    </button>
    {open && <Dialog title="Состояние сервисов" onClose={() => setOpen(false)}>
      <div className="dialog-content stack">
        <div className="split"><strong>SQLite</strong>
          <span className={database === false ? 'danger' : 'muted'}>{database === null ? 'Проверка…' : database ? 'Доступна' : 'Нет связи'}</span>
        </div>
        <div className="split">
          <strong>Qwen Serve (приоритет)</strong>
          <span className="inline">
            <i className={'dot ' + (!status ? 'muted' : qwen?.ready ? 'ok' : 'danger')} />
            {!status ? 'Проверка…' : qwen?.ready ? 'Подключён' : 'Недоступен'}
          </span>
        </div>
        <p className="mono muted">127.0.0.1:4170</p>
        <div className="split">
          <strong>GigaCode (резерв)</strong>
          <span className="inline">
            <i className={'dot ' + (!status ? 'muted' : giga?.ready ? 'ok' : 'danger')} />
            {!status ? 'Проверка…' : giga?.ready ? 'Подключён' : 'Недоступен'}
          </span>
        </div>
        <p className="mono muted">{giga?.url || '127.0.0.1:8765/proxy/v1'}</p>
        {status?.ready && <dl className="pair-list">
          <dt>Активный сервис</dt><dd>{activeName}</dd>
          <dt>Быстрая модель</dt><dd>{status.fast_model || '—'}</dd>
          <dt>Модель анализа</dt><dd>{status.reasoning_model || '—'}</dd>
        </dl>}
        {status && !status.ready && <p className="muted">Ни Qwen Serve (:4170), ни GigaCode (:8765) не отвечают. Скан сможет работать только по правилам.</p>}
        <button className="btn" onClick={probe} disabled={!status}><Icon name="refresh" size={17} />Проверить снова</button>
      </div>
    </Dialog>}
  </>;
}

export function GroupAssignDialog({ scan, knownGroups = [], onClose, onSaved }) {
  const [groupValue, setGroupValue] = useState(scan?.group_name || '');
  const [titleValue, setTitleValue] = useState(scan?.target_name || '');
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState('');

  async function handleSave(explicitGroup) {
    const nextGroup = explicitGroup !== undefined ? explicitGroup : groupValue;
    setSaving(true);
    setErr('');
    try {
      await updateScanMeta(scan.id, {
        group_name: nextGroup.trim(),
        target_name: titleValue.trim() || scan.target_name,
      });
      onSaved?.(scan.id, nextGroup.trim());
      onClose();
    } catch (e) {
      setErr(e.message || 'Не удалось сохранить группу');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog title="Группа и название скана" onClose={onClose}>
      <div className="dialog-content stack">
        <label className="field">Название скана
          <input
            value={titleValue}
            onChange={(e) => setTitleValue(e.target.value)}
            placeholder="Название скана"
          />
        </label>

        <label className="field">Группа (введите новую или выберите ниже)
          <input
            value={groupValue}
            onChange={(e) => setGroupValue(e.target.value)}
            placeholder="Без группы"
            autoFocus
          />
        </label>

        {knownGroups.length > 0 && (
          <div>
            <span className="meta" style={{ marginBottom: 8 }}>Существующие группы:</span>
            <div className="actions">
              {knownGroups.map((g) => (
                <button
                  key={g.name}
                  type="button"
                  className={'btn small' + (groupValue.trim() === g.name ? ' primary' : '')}
                  onClick={() => setGroupValue(g.name)}
                >
                  <Icon name="folder" size={15} />
                  {g.name} ({g.count})
                </button>
              ))}
            </div>
          </div>
        )}

        {err && <p className="danger" role="alert">{err}</p>}

        <div className="actions" style={{ justifyContent: 'space-between' }}>
          {scan?.group_name ? (
            <button
              type="button"
              className="btn small"
              disabled={saving}
              onClick={() => handleSave('')}
            >
              Убрать из группы
            </button>
          ) : <span />}
          <div className="actions">
            <button type="button" className="btn" disabled={saving} onClick={onClose}>Отмена</button>
            <button type="button" className="btn primary" disabled={saving} onClick={() => handleSave()}>
              {saving ? 'Сохранение…' : 'Сохранить'}
            </button>
          </div>
        </div>
      </div>
    </Dialog>
  );
}

export function Workspace({ page, scans, selectedId, onSelect, status, probe, database, children }) {
  return <div className="layout">
    <aside className="sidebar">
      <Brand />
      <Navigation page={page} />
      {scans.length > 0 && <section className="recent">
        <h2>Последние сканы</h2>
        {scans.slice(0, 6).map(scan => (
          <button key={scan.id} className={selectedId === scan.id ? 'current' : ''} onClick={() => onSelect(scan.id)}>
            <ScanStatus scan={scan} compact />
            <span className="truncate">
              {scan.target_name}
              <small className="meta">
                {scan.group_name ? `${scan.group_name} · ${when(scan.created_at)}` : when(scan.created_at)}
              </small>
            </span>
            {scan.status === 'running' && <span className="recent-progress">{scan.progress}%</span>}
          </button>
        ))}
      </section>}
      <Connection database={database} status={status} probe={probe} />
    </aside>
    <div className="content">
      <header className="mobile"><Brand /><Connection database={database} status={status} probe={probe} /></header>
      <main>{children}</main>
      <div className="tab-bar"><Navigation page={page} /></div>
    </div>
  </div>;
}

const guide = [
  ['code', 'info', 'Что означает HTTP-статус?', 'Это код, который вернул сервер. Например, при HTTP 200 в теле ответа может быть страница «Не найдено». Статус и содержимое ответа стоит рассматривать вместе.'],
  ['spark', 'ok', 'Как формируется оценка?', 'Под оценкой указан её источник — правила, модель или валидатор. Процент показывает уверенность в оценке. Объяснение и основания доступны в карточке маршрута.'],
  ['review', 'purple', 'Зачем нужно решение аналитика?', 'Решение фиксирует результат ручной проверки. Оно хранится отдельно от автоматической оценки. К решению можно добавить комментарий.'],
  ['clock', 'warn', 'Почему вместо данных открывается форма входа?', 'Возможно, срок действия сессии истёк. Проверьте, открывается ли страница в браузере под вашей учётной записью. Если сайт просит войти, авторизуйтесь заново.'],
];

export function Guide() {
  return <div className="card guide">
    {guide.map(([icon, color, label, text]) => <details key={icon}>
      <summary><span className={'icon-tile ' + color}><Icon name={icon} size={19} /></span>
        {label}<Icon name="down" size={18} />
      </summary>
      <p>{text}</p>
    </details>)}
  </div>;
}

export function Welcome({ onNew }) {
  return <>
    <header className="page-head"><div><h1>Карта API</h1><p>Сравнение прав доступа для разных ролей</p></div></header>
    <section className="card welcome">
      <div>
        <h2>Запустите первый скан</h2>
        <p>Соберите сессию через вкладку «Сбор трафика» или укажите адрес стенда и куки ролей. На карте вы увидите, как сервер отвечает на один и тот же запрос для разных ролей.</p>
        <NewScanButton onClick={onNew} />
      </div>
      <img src={mapImage} alt="" />
    </section>
    <h2 className="section-title">Как читать карту</h2>
    <Guide />
  </>;
}

const PAGE_SIZE = 24;

function HistoryCard({ scan, onSelect, onEditGroup, onDelete, deletingId }) {
  return (
    <article className="card history-item">
      <button type="button" className="history-open" onClick={() => onSelect(scan.id)}>
        <span className="split"><strong className="truncate">{scan.target_name}</strong><ScanStatus scan={scan} /></span>
        <span className="meta truncate">{scan.base_url}</span>
        <span className="meta">{when(scan.created_at)}</span>
        <Progress value={scan.progress} />
        <span className="split">
          <span>Маршруты <b>{scan.stats?.total_endpoints ?? '—'}</b></span>
          <span>Аномалии <b>{scan.stats?.anomalies_found ?? '—'}</b></span>
          <Icon name="right" size={16} />
        </span>
      </button>
      <div className="history-actions split">
        <button
          type="button"
          className={'btn small ' + (scan.group_name ? 'pill-info' : 'muted')}
          onClick={() => onEditGroup(scan)}
          title="Назначить или сменить группу"
        >
          <Icon name="folder" size={14} />
          <span className="truncate" style={{ maxWidth: 170 }}>{scan.group_name || 'В группу'}</span>
        </button>
        <button
          type="button"
          className="icon-btn danger"
          disabled={deletingId === scan.id}
          onClick={() => onDelete(scan)}
          aria-label={'Удалить скан ' + scan.target_name}
          title="Удалить скан"
        >
          <Icon name="trash" size={16} />
        </button>
      </div>
    </article>
  );
}

export function History({ onSelect, onNew, onChanged, onDeletedScan }) {
  const [query, setQuery] = useState('');
  const [groupFilter, setGroupFilter] = useState('');
  const [groupedView, setGroupedView] = useState(true);
  const [offset, setOffset] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);

  const [editingScan, setEditingScan] = useState(null);
  const [renamingGroup, setRenamingGroup] = useState(null);
  const [renameTarget, setRenameTarget] = useState('');
  const [mergingSpec, setMergingSpec] = useState(null); // { domain?, group_name?, title, targetGroup, scansCount, uniqueCount }
  const [deleteSourcesOnMerge, setDeleteSourcesOnMerge] = useState(false);
  const [mergeBusy, setMergeBusy] = useState(false);
  const [deletingId, setDeletingId] = useState('');
  const [groupBusy, setGroupBusy] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setError('');
    setResult(null);
    async function load() {
      try {
        const data = await historyPage(signal, PAGE_SIZE, offset, query, groupFilter);
        if (signal.aborted) return;
        setResult(data);
        if (data.scans.some(isActive)) timer = setTimeout(load, 2500);
      } catch (e) {
        if (!signal.aborted) setError(e.message);
      }
    }
    let timer = setTimeout(load, query ? 250 : 0);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [offset, query, groupFilter, retry]);

  const matching = result?.scans || [];
  const total = result?.total ?? matching.length;
  const groups = result?.groups || [];
  const unassignedCount = result?.unassigned_count ?? 0;
  const domains = result?.domains || [];
  const multiScanDomains = useMemo(
    () => domains.filter((d) => d.scans_count >= 2),
    [domains]
  );

  const sections = useMemo(() => {
    if (!groupedView || groupFilter || groups.length === 0) {
      return null;
    }
    const map = new Map();
    const ungrouped = [];
    for (const s of matching) {
      if (s.group_name) {
        if (!map.has(s.group_name)) map.set(s.group_name, []);
        map.get(s.group_name).push(s);
      } else {
        ungrouped.push(s);
      }
    }
    const out = [];
    for (const [gName, items] of map.entries()) {
      out.push({ name: gName, items, isNamed: true });
    }
    if (ungrouped.length > 0) {
      out.push({ name: 'Без группы', items: ungrouped, isNamed: false });
    }
    return out;
  }, [matching, groupedView, groupFilter, groups.length]);

  const search = text => { setOffset(0); setQuery(text); };
  const selectGroupFilter = g => { setOffset(0); setGroupFilter(g); };

  function refreshAll() {
    setRetry(n => n + 1);
    onChanged?.();
  }

  async function handleDeleteSingle(scan) {
    if (!window.confirm(`Удалить скан «${scan.target_name}» из истории?`)) return;
    setDeletingId(scan.id);
    setError('');
    try {
      await deleteScanById(scan.id);
      onDeletedScan?.(scan.id);
      refreshAll();
    } catch (e) {
      setError(e.message || 'Не удалось удалить скан');
    } finally {
      setDeletingId('');
    }
  }

  async function handleRenameGroupSubmit() {
    if (!renamingGroup) return;
    setGroupBusy(true);
    setError('');
    try {
      await renameScanGroup(renamingGroup, renameTarget.trim());
      if (groupFilter === renamingGroup) {
        setGroupFilter(renameTarget.trim());
      }
      setRenamingGroup(null);
      refreshAll();
    } catch (e) {
      setError(e.message || 'Не удалось переименовать группу');
    } finally {
      setGroupBusy(false);
    }
  }

  async function handleUngroup(groupName) {
    if (!window.confirm(`Расформировать группу «${groupName}»? Сами сканы останутся в разделе «Без группы».`)) return;
    setGroupBusy(true);
    setError('');
    try {
      await renameScanGroup(groupName, '');
      if (groupFilter === groupName) setGroupFilter('');
      refreshAll();
    } catch (e) {
      setError(e.message || 'Не удалось расформировать группу');
    } finally {
      setGroupBusy(false);
    }
  }

  async function handleDeleteWholeGroup(groupName) {
    if (!window.confirm(`Удалить ВСЕ сканы в группе «${groupName}» безвозвратно?`)) return;
    setGroupBusy(true);
    setError('');
    try {
      await deleteScanGroup(groupName);
      if (groupFilter === groupName) setGroupFilter('');
      onDeletedScan?.();
      refreshAll();
    } catch (e) {
      setError(e.message || 'Не удалось удалить группу сканов');
    } finally {
      setGroupBusy(false);
    }
  }

  function openMergeDomainModal(d) {
    setDeleteSourcesOnMerge(false);
    setMergingSpec({
      domain: d.domain,
      group_name: null,
      title: `Сводная карта · ${d.domain}`,
      targetGroup: '',
      scansCount: d.scans_count,
      uniqueCount: d.unique_endpoints,
    });
  }

  function openMergeGroupModal(gName, count) {
    setDeleteSourcesOnMerge(false);
    setMergingSpec({
      domain: null,
      group_name: gName,
      title: `Сводная карта · ${gName}`,
      targetGroup: gName,
      scansCount: count,
      uniqueCount: null,
    });
  }

  async function handleConfirmMerge() {
    if (!mergingSpec) return;
    setMergeBusy(true);
    setError('');
    try {
      const res = await mergeScansRequest({
        domain: mergingSpec.domain || null,
        group_name: mergingSpec.group_name || null,
        target_name: mergingSpec.title.trim() || undefined,
        target_group: mergingSpec.targetGroup.trim(),
        delete_sources: Boolean(deleteSourcesOnMerge),
      });
      setMergingSpec(null);
      refreshAll();
      if (res?.scan_id) {
        onSelect(res.scan_id);
      }
    } catch (e) {
      setError(e.message || 'Не удалось объединить сканы');
    } finally {
      setMergeBusy(false);
    }
  }

  return <>
    <header className="page-head">
      <div><h1>История сканов</h1><p>{query || groupFilter ? 'Найдено' : 'Всего запусков'} — {result ? total : '…'}</p></div>
      <NewScanButton onClick={onNew} />
    </header>

    {multiScanDomains.length > 0 && (
      <section className="card detail-block stack" style={{ marginBottom: 18, gap: 12 }}>
        <div>
          <h3 style={{ margin: 0 }}>Сборка всех сканов домена в единую карту API (без дублей)</h3>
          <span className="meta">
            Объединяет все маршруты, роли и лучшие ответы из разных запусков одного домена в один сводный отчёт без повторных запросов к стенду:
          </span>
        </div>
        <div className="responses" style={{ marginTop: 0 }}>
          {multiScanDomains.map((d) => (
            <div
              key={d.domain}
              className="split card"
              style={{ background: 'var(--bg)', padding: '12px 16px', flexWrap: 'wrap', gap: 10 }}
            >
              <div>
                <strong className="mono">{d.domain}</strong>
                <span className="meta">
                  Сканов домена: <strong>{d.scans_count}</strong> · Суммарно уникальных API без дублей:{' '}
                  <strong>{d.unique_endpoints}</strong>
                </span>
              </div>
              <button
                type="button"
                className="btn small primary"
                disabled={mergeBusy}
                onClick={() => openMergeDomainModal(d)}
              >
                <Icon name="layers" size={16} />
                Собрать все в одну карту ({d.unique_endpoints} API)
              </button>
            </div>
          ))}
        </div>
      </section>
    )}

    <div className="toolbar">
      <Search label="Название, адрес или группа" value={query} onChange={search} />
      <div className="actions">
        {groups.length > 0 && !groupFilter && (
          <label className="check" style={{ alignItems: 'center' }}>
            <input type="checkbox" checked={groupedView} onChange={e => setGroupedView(e.target.checked)} />
            По группам
          </label>
        )}
        <button className="btn small" onClick={() => setRetry(n => n + 1)}>
          <Icon name="refresh" size={16} />Обновить
        </button>
      </div>
    </div>

    {groups.length > 0 && (
      <div className="toolbar" style={{ marginTop: -6 }}>
        <div className="chips" role="group" aria-label="Фильтр по группам">
          <button aria-pressed={groupFilter === ''} onClick={() => selectGroupFilter('')}>
            Все<span>{groups.reduce((acc, g) => acc + g.count, unassignedCount)}</span>
          </button>
          {groups.map((g) => (
            <button key={g.name} aria-pressed={groupFilter === g.name} onClick={() => selectGroupFilter(g.name)}>
              <Icon name="folder" size={14} />{g.name}<span>{g.count}</span>
            </button>
          ))}
          {unassignedCount > 0 && (
            <button aria-pressed={groupFilter === '__none__'} onClick={() => selectGroupFilter('__none__')}>
              Без группы<span>{unassignedCount}</span>
            </button>
          )}
        </div>
        {groupFilter && groupFilter !== '__none__' && (
          <div className="actions">
            <button
              className="btn small"
              disabled={groupBusy}
              onClick={() => { setRenamingGroup(groupFilter); setRenameTarget(groupFilter); }}
            >
              Переименовать группу
            </button>
            <button className="btn small" disabled={groupBusy} onClick={() => handleUngroup(groupFilter)}>
              Расформировать
            </button>
            <button className="btn small danger" disabled={groupBusy} onClick={() => handleDeleteWholeGroup(groupFilter)}>
              <Icon name="trash" size={15} />Удалить сканы группы
            </button>
          </div>
        )}
      </div>
    )}

    {error ? <Empty title={error} icon="pulse"><button className="btn" onClick={() => setRetry(n => n + 1)}>Повторить</button></Empty>
      : !result ? <div className="card skeleton" role="status" aria-label="Загрузка" />
      : !matching.length && !query && !groupFilter ? <Empty title="Сканов пока нет"><p>Здесь появятся запуски по всем проектам и группам.</p></Empty>
      : !matching.length ? <Empty title="Ничего не найдено" icon="search">
          <button className="btn" onClick={() => { search(''); selectGroupFilter(''); }}>Сбросить фильтры</button>
        </Empty>
      : sections ? (
        <div className="stack">
          {sections.map((sec) => (
            <section key={sec.name} className="group-section">
              <div className="split group-head">
                <div className="inline">
                  <Icon name="folder" size={18} />
                  <h3>{sec.name}</h3>
                  <span className="pill pill-muted">{sec.items.length}</span>
                </div>
                {sec.isNamed && (
                  <div className="actions">
                    {sec.items.length >= 2 && (
                      <button
                        type="button"
                        className="btn small primary"
                        disabled={groupBusy || mergeBusy}
                        onClick={() => openMergeGroupModal(sec.name, sec.items.length)}
                      >
                        <Icon name="layers" size={15} />Собрать в одну карту
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn small"
                      disabled={groupBusy}
                      onClick={() => { setRenamingGroup(sec.name); setRenameTarget(sec.name); }}
                    >
                      Переименовать
                    </button>
                    <button
                      type="button"
                      className="btn small"
                      disabled={groupBusy}
                      onClick={() => handleUngroup(sec.name)}
                    >
                      Расформировать
                    </button>
                    <button
                      type="button"
                      className="btn small danger"
                      disabled={groupBusy}
                      onClick={() => handleDeleteWholeGroup(sec.name)}
                    >
                      <Icon name="trash" size={15} />Удалить все
                    </button>
                  </div>
                )}
              </div>
              <div className="history">
                {sec.items.map((s) => (
                  <HistoryCard
                    key={s.id}
                    scan={s}
                    onSelect={onSelect}
                    onEditGroup={setEditingScan}
                    onDelete={handleDeleteSingle}
                    deletingId={deletingId}
                  />
                ))}
              </div>
            </section>
          ))}
        </div>
      ) : (
        <div className="history">
          {matching.map((s) => (
            <HistoryCard
              key={s.id}
              scan={s}
              onSelect={onSelect}
              onEditGroup={setEditingScan}
              onDelete={handleDeleteSingle}
              deletingId={deletingId}
            />
          ))}
        </div>
      )}

    {!error && total > PAGE_SIZE && <div className="split pagination">
      <button className="btn small" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Назад</button>
      <span className="muted">{offset + 1}–{offset + matching.length} из {total}</span>
      <button className="btn small" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>Далее</button>
    </div>}

    {editingScan && (
      <GroupAssignDialog
        scan={editingScan}
        knownGroups={groups}
        onClose={() => setEditingScan(null)}
        onSaved={() => refreshAll()}
      />
    )}

    {renamingGroup && (
      <Dialog title={`Переименовать группу «${renamingGroup}»`} onClose={() => setRenamingGroup(null)}>
        <div className="dialog-content stack">
          <label className="field">Новое название группы
            <input
              value={renameTarget}
              onChange={(e) => setRenameTarget(e.target.value)}
              placeholder="Введите новое название"
              autoFocus
            />
          </label>
          <div className="actions" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn" onClick={() => setRenamingGroup(null)}>Отмена</button>
            <button
              type="button"
              className="btn primary"
              disabled={groupBusy || !renameTarget.trim()}
              onClick={handleRenameGroupSubmit}
            >
              {groupBusy ? 'Сохранение…' : 'Переименовать'}
            </button>
          </div>
        </div>
      </Dialog>
    )}

    {mergingSpec && (
      <Dialog title="Собрать единую карту API без дублей" onClose={() => setMergingSpec(null)}>
        <div className="dialog-content stack">
          <p className="meta" style={{ fontSize: 13 }}>
            Будут объединены все сканы{' '}
            {mergingSpec.domain ? <>домена <strong className="mono">{mergingSpec.domain}</strong></> : <>группы <strong>«{mergingSpec.group_name}»</strong></>}{' '}
            ({mergingSpec.scansCount} шт.). Дублирующиеся маршруты схлопнутся по методу и нормализованному пути, ответы всех ролей объединятся в общую матрицу доступа.
          </p>

          <label className="field">Название сводного скана
            <input
              value={mergingSpec.title}
              onChange={(e) => setMergingSpec((prev) => ({ ...prev, title: e.target.value }))}
              placeholder="Сводная карта API"
            />
          </label>

          <label className="field">Поместить сводный скан в группу (опционально)
            <input
              list="hyena-merge-groups"
              value={mergingSpec.targetGroup}
              onChange={(e) => setMergingSpec((prev) => ({ ...prev, targetGroup: e.target.value }))}
              placeholder="Без группы"
            />
            <datalist id="hyena-merge-groups">
              {groups.map((g) => <option key={g.name} value={g.name} />)}
            </datalist>
          </label>

          <label className="check">
            <input
              type="checkbox"
              checked={deleteSourcesOnMerge}
              onChange={(e) => setDeleteSourcesOnMerge(e.target.checked)}
            />
            Удалить исходные разрозненные сканы после сборки единой карты
          </label>

          <div className="actions" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn" disabled={mergeBusy} onClick={() => setMergingSpec(null)}>
              Отмена
            </button>
            <button type="button" className="btn primary" disabled={mergeBusy} onClick={handleConfirmMerge}>
              <Icon name="layers" size={16} />
              {mergeBusy ? 'Сборка карты…' : 'Собрать единую карту'}
            </button>
          </div>
        </div>
      </Dialog>
    )}
  </>;
}

export function Journal({ scans, scan, onSelect }) {
  const logs = scan?.logs || [];
  const options = scan && !scans.some(s => s.id === scan.id) ? [scan, ...scans] : scans;
  return <>
    <header className="page-head">
      <div><h1>Журнал</h1><p>События выбранного скана · {logs.length}</p></div>
      {scans.length > 0 && <select aria-label="Скан" value={scan?.id || ''} onChange={e => onSelect(e.target.value)}>
        {options.map(s => <option key={s.id} value={s.id}>
          {s.group_name ? `[${s.group_name}] ` : ''}{s.target_name} · {when(s.created_at)}
        </option>)}
      </select>}
    </header>
    {logs.length ? <ol className="card logs">{logs.map((l, i) => <li key={i}>
      <time title={when(l.created_at)}>{l.created_at && new Date(l.created_at).toLocaleTimeString('ru-RU')}</time>
      <span className={l.level === 'ERROR' ? 'danger' : l.level === 'WARNING' ? 'warn' : 'info'}>{l.level}</span>
      <span>{l.message}</span>
    </li>)}</ol> : <Empty icon="pulse" title="Событий пока нет"><p>Сообщения появятся во время сканирования.</p></Empty>}
  </>;
}
