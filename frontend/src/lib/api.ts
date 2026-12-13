import { AssessmentRecord, ServerConfig, Stats, Summary } from '../types';

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try { message = ((await res.json()) as { error?: string }).error ?? message; } catch { /* keep default */ }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

export const api = {
  config: () => fetch('/api/config').then((r) => json<ServerConfig>(r)),
  stats: () => fetch('/api/stats').then((r) => json<Stats>(r)),
  list: () => fetch('/api/assessments').then((r) => json<Summary[]>(r)),
  get: (id: string) => fetch(`/api/assessments/${encodeURIComponent(id)}`).then((r) => json<AssessmentRecord>(r)),
  remove: (id: string) => fetch(`/api/assessments/${encodeURIComponent(id)}`, { method: 'DELETE' }).then(async (r) => { if (!r.ok) throw new Error(((await r.json()) as { error?: string }).error ?? 'Delete failed'); }),
  reportUrl: (id: string) => `/api/assessments/${encodeURIComponent(id)}/report.odt`,
  async start(file: File, useNvd: boolean, useAi: boolean): Promise<string> {
    const fd = new FormData();
    fd.set('useNvd', String(useNvd));
    fd.set('useAi', String(useAi));
    fd.set('project', file, file.name);
    const body = await json<{ id: string }>(await fetch('/api/assessments', { method: 'POST', body: fd }));
    return body.id;
  },
};

export const fmtBytes = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
export const fmtDate = (iso: string) => new Date(iso).toLocaleString();
