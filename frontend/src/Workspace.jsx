import React, { useEffect, useState } from 'react';
import { historyPage, isActive } from './requests';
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
            <span className="truncate">{scan.target_name}<small className="meta">{when(scan.created_at)}</small></span>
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

const PAGE_SIZE = 12;

export function History({ onSelect, onNew }) {
  const [query, setQuery] = useState('');
  const [offset, setOffset] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setError('');
    setResult(null);
    async function load() {
      try {
        const data = await historyPage(signal, PAGE_SIZE, offset, query);
        if (signal.aborted) return;
        setResult(data);
        if (data.scans.some(isActive)) timer = setTimeout(load, 2500);
      } catch (e) {
        if (!signal.aborted) setError(e.message);
      }
    }
    let timer = setTimeout(load, query ? 250 : 0);
    return () => { controller.abort(); clearTimeout(timer); };
  }, [offset, query, retry]);
  const matching = result?.scans || [];
  const total = result?.total ?? matching.length;
  const search = text => { setOffset(0); setQuery(text); };
  return <>
    <header className="page-head">
      <div><h1>История сканов</h1><p>{query ? 'Найдено' : 'Всего запусков'} — {result ? total : '…'}</p></div>
      <NewScanButton onClick={onNew} />
    </header>
    <div className="toolbar">
      <Search label="Название или адрес проекта" value={query} onChange={search} />
      <button className="btn small" onClick={() => setRetry(n => n + 1)}><Icon name="refresh" size={16} />Обновить</button>
    </div>
    {error ? <Empty title={error} icon="pulse"><button className="btn" onClick={() => setRetry(n => n + 1)}>Повторить</button></Empty>
      : !result ? <div className="card skeleton" role="status" aria-label="Загрузка" />
      : !matching.length && !query ? <Empty title="Сканов пока нет"><p>Здесь появятся запуски по всем проектам.</p></Empty>
      : !matching.length ? <Empty title="Ничего не найдено" icon="search"><button className="btn" onClick={() => search('')}>Очистить поиск</button></Empty>
      : <div className="history">{matching.map(s => (
        <button key={s.id} className="card history-item" onClick={() => onSelect(s.id)}>
          <span className="split"><strong className="truncate">{s.target_name}</strong><ScanStatus scan={s} /></span>
          <span className="meta truncate">{s.base_url}</span>
          <span className="meta">{when(s.created_at)}</span>
          <Progress value={s.progress} />
          <span className="split"><span>Маршруты <b>{s.stats?.total_endpoints ?? '—'}</b></span>
            <span>Аномалии <b>{s.stats?.anomalies_found ?? '—'}</b></span>
            <Icon name="right" size={16} /></span>
        </button>
      ))}</div>}
    {!error && total > PAGE_SIZE && <div className="split pagination">
      <button className="btn small" disabled={!offset} onClick={() => setOffset(offset - PAGE_SIZE)}>Назад</button>
      <span className="muted">{offset + 1}–{offset + matching.length} из {total}</span>
      <button className="btn small" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>Далее</button>
    </div>}
  </>;
}

export function Journal({ scans, scan, onSelect }) {
  const logs = scan?.logs || [];
  const options = scan && !scans.some(s => s.id === scan.id) ? [scan, ...scans] : scans;
  return <>
    <header className="page-head">
      <div><h1>Журнал</h1><p>События выбранного скана · {logs.length}</p></div>
      {scans.length > 0 && <select aria-label="Скан" value={scan?.id || ''} onChange={e => onSelect(e.target.value)}>
        {options.map(s => <option key={s.id} value={s.id}>{s.target_name} · {when(s.created_at)}</option>)}
      </select>}
    </header>
    {logs.length ? <ol className="card logs">{logs.map((l, i) => <li key={i}>
      <time title={when(l.created_at)}>{l.created_at && new Date(l.created_at).toLocaleTimeString('ru-RU')}</time>
      <span className={l.level === 'ERROR' ? 'danger' : l.level === 'WARNING' ? 'warn' : 'info'}>{l.level}</span>
      <span>{l.message}</span>
    </li>)}</ol> : <Empty icon="pulse" title="Событий пока нет"><p>Сообщения появятся во время сканирования.</p></Empty>}
  </>;
}
