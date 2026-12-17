import React from 'react';
import { Dialog, Icon } from './ui';

const options = [
  ['reuseDomainEndpoints', 'Объединить с ранее найденными API этого домена (без дублей)'],
  ['checkIdor', 'Горизонтальный IDOR / BOLA (чужие ID объектов)'],
  ['useCollector', 'Подтянуть трафик и куки из буфера MITM-коллектора'],
  ['usePlaywrightSpa', 'Playwright для SPA (кликает меню, вкладки, строки)'],
  ['chainApiResponses', 'Цепочечный обход API по ID из JSON-ответов'],
  ['parseJsChunks', 'Анализ JS-чанков (Webpack/Vite)'],
  ['fuzzingEnabled', 'Рекурсивный фаззинг'],
  ['llmEnabled', 'Оценка нейросетью (Qwen :4170 / GigaCode :8765)'],
  ['alwaysAnalyze', 'Всегда оценивать каждый ответ моделью (отсеивает 200→404)'],
  ['verifySsl', 'Проверять сертификат TLS'],
  ['allowMutating', 'Повторять POST/PUT-запросы (только на стенде)'],
];

export default function ScanDialog({ tab, onTab, onClose, configYaml, setConfigYaml, exampleYaml, formState,
  updateForm, knownGroups = [], launchError, launching, onStart }) {
  function field(key, label, placeholder = '', Element = 'input') {
    return <label className="field">{label}
      <Element value={formState[key]} placeholder={placeholder} autoComplete="off" spellCheck={false}
        onChange={e => updateForm(key, e.target.value)} />
    </label>;
  }
  return <Dialog title="Новый фоновый скан" variant="scan-dialog" onClose={onClose}>
    <div className="dialog-tabs">
      <div className="segments" role="group" aria-label="Конфигурация">
        <button aria-pressed={tab === 'form'} onClick={() => onTab('form')}>Форма</button>
        <button aria-pressed={tab === 'yaml'} onClick={() => onTab('yaml')}>YAML</button>
      </div>
      {tab === 'yaml' && exampleYaml && <button className="btn small" onClick={() => setConfigYaml(exampleYaml)}>Шаблон для стенда</button>}
    </div>
    <div className="dialog-content stack" key={tab}>
      {tab === 'form' ? <>
        <section>
          <h3>Проект</h3>
          <div className="form-grid">
            {field('baseUrl', 'Адрес стенда', 'https://staging.internal.local')}
            {field('targetName', 'Название проекта')}
            <label className="field">Группа скана (опционально)
              <input
                list="hyena-dialog-groups"
                value={formState.groupName || ''}
                placeholder="Например: Kalita IFT"
                autoComplete="off"
                onChange={e => updateForm('groupName', e.target.value)}
              />
              <datalist id="hyena-dialog-groups">
                {knownGroups.map(g => <option key={g.name} value={g.name} />)}
              </datalist>
            </label>
            {field('seedPaths', 'Стартовые пути через запятую')}
            {field('allowedHosts', 'Дополнительные хосты через запятую', 'api.staging.internal.local')}
          </div>
        </section>
        {[
          ['admin', 'Администратор', 100],
          ['user', 'Пользователь А', 10],
          ['user_b', 'Пользователь Б (для IDOR · опционально)', 10],
        ].map(([role, title, lvl]) => <section key={role} className="card role-card">
          <div className="split">
            <h3>{title} <span className="meta mono">{role} · {lvl}</span></h3>
          </div>
          <div className="form-grid">
            {field(role + 'Cookie', 'Cookie', role === 'user_b' ? 'Оставьте пустым, если проверяете только 2 роли' : '', 'textarea')}
            {field(role + 'Headers', 'Дополнительные заголовки', 'По одному на строку', 'textarea')}
          </div>
        </section>)}
        <section>
          <h3>Сертификаты TLS</h3>
          <div className="form-grid">
            {field('clientCertPath', 'Клиентский сертификат', 'client.crt')}
            {field('clientKeyPath', 'Ключ сертификата', 'client.key')}
          </div>
        </section>
        <section>
          <h3>Нейросеть и параметры</h3>
          <div className="form-grid" style={{ marginBottom: 10 }}>
            <label className="field">Приоритет LLM-сервиса
              <select value={formState.llmProvider} onChange={e => updateForm('llmProvider', e.target.value)}>
                <option value="auto">Авто (сначала Qwen Serve :4170, затем GigaCode :8765)</option>
                <option value="qwen_serve">Только Qwen Serve (127.0.0.1:4170)</option>
                <option value="gigacode">Только GigaCode (127.0.0.1:8765)</option>
              </select>
            </label>
            {field('qwenServeUrl', 'Адрес Qwen Serve', 'http://127.0.0.1:4170')}
          </div>
          <div className="form-grid">
            {options.map(([key, label]) => <label className="check" key={key}>
              <input type="checkbox" checked={formState[key]} onChange={e => updateForm(key, e.target.checked)} />{label}
            </label>)}
          </div>
        </section>
      </> : <>
        <label className="field">Группа скана (опционально)
          <input
            list="hyena-yaml-groups"
            value={formState.groupName || ''}
            placeholder="Например: Kalita IFT"
            autoComplete="off"
            onChange={e => updateForm('groupName', e.target.value)}
          />
          <datalist id="hyena-yaml-groups">
            {knownGroups.map(g => <option key={g.name} value={g.name} />)}
          </datalist>
        </label>
        <textarea className="yaml" aria-label="Конфигурация YAML" value={configYaml} onChange={e => setConfigYaml(e.target.value)} spellCheck={false} />
      </>}
    </div>
    {launchError && <p role="alert" className="launch-error danger">{String(launchError)}</p>}
    <footer className="actions">
      <button className="btn" onClick={onClose}>Отмена</button>
      <button className="btn primary" disabled={launching} onClick={onStart}>{launching ? 'Запускаем…' : 'Запустить в фоне'}</button>
    </footer>
  </Dialog>;
}
