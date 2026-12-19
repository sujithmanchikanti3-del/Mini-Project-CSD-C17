import { AssessmentRecord, ServerConfig, Stats, Summary } from '../types';
import { getAnonymousDeviceId } from './device';

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try { message = ((await res.json()) as { error?: string }).error ?? message; } catch { /* keep default */ }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

function apiFetch(url: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set('X-Anonymous-Device-ID', getAnonymousDeviceId());
  return fetch(url, { ...init, headers });
}

async function downloadReport(id: string): Promise<void> {
  const response = await apiFetch(`/api/assessments/${encodeURIComponent(id)}/report.odt`);
  if (!response.ok) {
    let message = `Report download failed (${response.status})`;
    try { message = ((await response.json()) as { error?: string }).error ?? message; } catch { /* keep default */ }
    throw new Error(message);
  }
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') ?? '';
  const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? `security-assessment-${id}.odt`;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const api = {
  config: () => fetch('/api/config').then((r) => json<ServerConfig>(r)),
  stats: () => apiFetch('/api/stats').then((r) => json<Stats>(r)),
  list: () => apiFetch('/api/assessments').then((r) => json<Summary[]>(r)),
  get: (id: string) => apiFetch(`/api/assessments/${encodeURIComponent(id)}`).then((r) => json<AssessmentRecord>(r)),
  remove: (id: string) => apiFetch(`/api/assessments/${encodeURIComponent(id)}`, { method: 'DELETE' }).then(async (r) => { if (!r.ok) throw new Error(((await r.json()) as { error?: string }).error ?? 'Delete failed'); }),
  clearHistory: () => apiFetch('/api/assessments', { method: 'DELETE' }).then((r) => json<{ deleted: number }>(r)),
  downloadReport,
  async startUrl(url: string, useNvd: boolean, useAi: boolean): Promise<string> {
    const body = await json<{ id: string }>(await apiFetch('/api/assessments/url', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, useNvd, useAi }),
    }));
    return body.id;
  },
  async start(file: File, useNvd: boolean, useAi: boolean): Promise<string> {
    const fd = new FormData();
    fd.set('useNvd', String(useNvd));
    fd.set('useAi', String(useAi));
    fd.set('project', file, file.name);
    const body = await json<{ id: string }>(await apiFetch('/api/assessments', { method: 'POST', body: fd }));
    return body.id;
  },
};

export const fmtBytes = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
export const fmtDate = (iso: string) => new Date(iso).toLocaleString();
