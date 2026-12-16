export const isActive = scan => ['queued', 'running'].includes(scan?.status);

export async function readJson(response, fallback) {
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    const message = typeof data?.detail === 'string' && data.code ? data.detail : fallback;
    throw new Error(data?.code ? message + ' (' + data.code + ')' : message);
  }
  return data;
}

export async function historyPage(signal, limit, offset = 0, q = '') {
  const params = new URLSearchParams({ limit, offset, q });
  const result = await readJson(await fetch('/api/scans?' + params, { signal }), 'Не удалось загрузить историю');
  if (!Array.isArray(result.scans)) throw new Error('Некорректный ответ сервера');
  // Legacy servers and the read-only preview only return an unpaged list.
  if (!Number.isInteger(result.total)) {
    const term = q.trim().toLowerCase();
    const matches = result.scans.filter(s => [s.target_name, s.base_url].join(' ').toLowerCase().includes(term));
    return { scans: matches.slice(offset, offset + limit), total: matches.length };
  }
  return result;
}
