import React, { useEffect, useRef } from 'react';

// 24px line icons follow the TrueTrack navigation and controls.
const paths = {
  map: 'M9 3H4a1 1 0 0 0-1 1v5h6ZM15 3h5a1 1 0 0 1 1 1v5h-6ZM9 15H3v5a1 1 0 0 0 1 1h5ZM15 15h6v5a1 1 0 0 1-1 1h-5ZM9 6h6M6 9v6m12-6v6M9 18h6',
  layers: 'm12 3 9 5-9 5-9-5 9-5ZM3 13l9 5 9-5M3 17.5l9 5 9-5',
  pulse: 'M3 12h4l3-8 4 16 3-8h4',
  plus: 'M12 5v14M5 12h14',
  down: 'm6 9 6 6 6-6',
  right: 'm9 6 6 6-6 6',
  close: 'M6 6l12 12M18 6 6 18',
  refresh: 'M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16M20 20v-4h-4',
  search: 'M18 11a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 4 4',
  download: 'M12 3v12m-5-5 5 5 5-5M4 16v3q0 1 1 1h14q1 0 1-1v-3',
  review: 'M9 21H4v-5L16 4q1-1 2 0l3 3q1 1 0 2ZM14 6l5 5',
  code: 'm7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16',
  spark: 'M10 3c1 6 2 8 8 9-6 1-7 3-8 9-1-6-2-8-8-9 6-1 7-3 8-9ZM19 2v6m-3-3h6',
  help: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM9.5 9a2.5 2.5 0 0 1 5 0c0 2.5-2.5 2-2.5 4.5M12 17h.01',
  copy: 'M11 9h8q2 0 2 2v8q0 2-2 2h-8q-2 0-2-2v-8q0-2 2-2ZM5 15V5a1 1 0 0 1 1-1h10',
  upload: 'M12 15V3m-5 5 5-5 5 5M4 16v3q0 1 1 1h14q1 0 1-1v-3',
  clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2',
  trash: 'M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v3',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z',
};
export function Icon({ name, size = 20 }) {
  return <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor"
    strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name]} /></svg>;
}

export function Dialog({ title, children, onClose, variant = '' }) {
  const ref = useRef(null);
  useEffect(() => {
    const node = ref.current;
    node.showModal();
    return () => node.close();
  }, []);
  return (
    <dialog ref={ref} aria-label={title} className={variant} onCancel={onClose}
      onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="dialog-inner">
        <header className="dialog-head">
          <h2>{title}</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Закрыть"><Icon name="close" /></button>
        </header>
        {children}
      </div>
    </dialog>
  );
}

export function Empty({ title, children, icon = 'layers' }) {
  return <section className="card empty"><Icon name={icon} size={28} /><h2>{title}</h2>{children}</section>;
}

export function Search({ label, value, onChange }) {
  return <label className="search"><Icon name="search" size={18} />
    <input type="search" aria-label={label} placeholder={label} value={value} onChange={e => onChange(e.target.value)} />
  </label>;
}

export function when(value) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(+date) ? value : date.toLocaleString('ru-RU', {
    day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit',
  });
}

export function ScanStatus({ scan, compact = false }) {
  const [label, tone] = ({
    completed: ['Завершён', 'ok'], failed: ['Ошибка', 'danger'],
    partial: ['Неполные данные', 'warn'], cancelled: ['Отменён', 'muted'],
    interrupted: ['Прерван', 'warn'], queued: ['В очереди', 'warn'], running: ['В работе', 'info'],
  })[scan.status] || [scan.status, 'muted'];
  return <span className="status" title={label}>
    <i className={'dot ' + tone} />{!compact && label}
  </span>;
}

export function Progress({ value }) {
  return <div className="progress" role="progressbar" aria-label="Прогресс скана" aria-valuenow={value || 0}><div style={{ width: Math.min(100, Math.max(0, value || 0)) + '%' }} /></div>;
}

export function NewScanButton({ onClick }) {
  return <button className="btn primary" onClick={onClick}><Icon name="plus" />Новый скан</button>;
}
