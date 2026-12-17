export const isActive = scan => ['queued', 'running'].includes(scan?.status);

export async function readJson(response, fallback) {
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    const message = typeof data?.detail === 'string' && data.code ? data.detail : fallback;
    throw new Error(data?.code ? message + ' (' + data.code + ')' : message);
  }
  return data;
}

export async function historyPage(signal, limit, offset = 0, q = '', group = '') {
  const params = new URLSearchParams({ limit, offset, q });
  if (group) params.set('group', group);
  const result = await readJson(await fetch('/api/scans?' + params, { signal }), 'Не удалось загрузить историю');
  if (!Array.isArray(result.scans)) throw new Error('Некорректный ответ сервера');
  if (!Number.isInteger(result.total)) {
    const term = q.trim().toLowerCase();
    const matches = result.scans.filter(s =>
      [s.target_name, s.base_url, s.group_name].join(' ').toLowerCase().includes(term)
    );
    return {
      scans: matches.slice(offset, offset + limit),
      total: matches.length,
      groups: result.groups || [],
      unassigned_count: result.unassigned_count ?? 0,
      domains: result.domains || [],
    };
  }
  return {
    ...result,
    groups: result.groups || [],
    unassigned_count: result.unassigned_count ?? 0,
    domains: result.domains || [],
  };
}

export async function mergeScansRequest(payload) {
  const res = await fetch('/api/scans/merge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return readJson(res, 'Не удалось объединить сканы');
}

export async function setCollectorRoleAuth(payload) {
  const res = await fetch('/api/collector/role-auth', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return readJson(res, 'Не удалось сохранить куки роли в буфер');
}

export async function deleteCollectorRoleAuth(roleName) {
  const res = await fetch('/api/collector/role-auth/' + encodeURIComponent(roleName), {
    method: 'DELETE',
  });
  return readJson(res, 'Не удалось удалить роль из буфера');
}

export async function updateScanMeta(scanId, payload) {
  const res = await fetch('/api/scans/' + encodeURIComponent(scanId), {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return readJson(res, 'Не удалось обновить скан');
}

export async function deleteScanById(scanId) {
  const res = await fetch('/api/scans/' + encodeURIComponent(scanId), {
    method: 'DELETE',
  });
  return readJson(res, 'Не удалось удалить скан');
}

export async function renameScanGroup(oldName, newName) {
  const res = await fetch('/api/scans/groups/rename', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ old_name: oldName, new_name: newName }),
  });
  return readJson(res, 'Не удалось переименовать группу');
}

export async function deleteScanGroup(groupName) {
  const res = await fetch('/api/scans/groups/delete', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ group_name: groupName }),
  });
  return readJson(res, 'Не удалось удалить группу сканов');
}
