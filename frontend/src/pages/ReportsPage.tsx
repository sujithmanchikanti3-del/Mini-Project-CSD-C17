import { useState } from 'react';
import { Empty, Notice, Panel, Tag } from '../components/ui';
import { api, fmtDate } from '../lib/api';
import { useAsync } from '../lib/useAsync';
import { Summary } from '../types';

function highestRisk(risk: Record<string, number>): string {
  for (const level of ['Critical', 'High', 'Medium', 'Low']) if ((risk[level] ?? 0) > 0) return level;
  return 'Not scored';
}

export function ReportsPage() {
  const { data, error, loading, reload } = useAsync(() => api.list(), []);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const del = async (id: string) => {
    if (!window.confirm('Delete this assessment and its stored results?')) return;
    setMsg(null);
    try { await api.remove(id); reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : 'Delete failed'); }
  };

  const clearAll = async () => {
    if (!window.confirm('Permanently delete all assessment history saved in this browser? This cannot be undone.')) return;
    setBusy(true); setMsg(null);
    try { await api.clearHistory(); reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : 'Could not clear history'); }
    finally { setBusy(false); }
  };

  const download = async (id: string) => {
    setMsg(null);
    try { await api.downloadReport(id); }
    catch (e) { setMsg(e instanceof Error ? e.message : 'Report download failed'); }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-accent">Analysis History</h1>
          <p className="text-sm text-slate-400">Assessments saved for this browser. Return using the same browser profile to access them.</p>
        </div>
        <button className="btn btn-ghost ml-auto" onClick={clearAll} disabled={busy || loading || !data?.length}>
          {busy ? 'Clearing…' : 'Clear All History'}
        </button>
      </div>
      <Notice tone="info">History is linked to an anonymous browser token, not a login. Anyone who obtains that token may access its records. Clearing browser storage or switching browsers loses access.</Notice>
      {msg && <Notice tone="error">{msg}</Notice>}
      {loading && <p className="text-slate-400">Loading history…</p>}
      {error && <Notice tone="error">Could not load analysis history: {error}</Notice>}
      {data && data.length === 0 && <Empty title="No analysis history yet">Complete a project assessment and it will automatically appear here.</Empty>}
      {data && data.length > 0 && (
        <Panel>
          <ul className="divide-y divide-ink-600/50">
            {data.map((s: Summary) => {
              const risk = s.counts?.risk ?? {};
              const riskLevel = highestRisk(risk);
              const vulnCount = (s.counts?.affected ?? 0) + (s.counts?.possible ?? 0);
              return (
                <li key={s.id} className="flex flex-wrap items-center gap-3 py-4">
                  <div className="min-w-48">
                    <div className="font-medium text-slate-100">{s.projectName}</div>
                    <div className="text-xs text-slate-500">{fmtDate(s.createdAt)} · {s.id.slice(0, 8)}</div>
                  </div>
                  <div className="flex flex-wrap gap-2 text-xs">
                    <Tag tone={s.status === 'completed' ? 'green' : s.status === 'failed' ? 'red' : 'amber'}>{s.status}</Tag>
                    {s.counts && <Tag>{s.counts.threats} threats</Tag>}
                    {s.counts && <Tag tone={vulnCount ? 'red' : 'slate'}>{vulnCount} vulnerability findings</Tag>}
                    {s.counts && <Tag tone={riskLevel === 'Critical' || riskLevel === 'High' ? 'red' : 'slate'}>Highest risk: {riskLevel}</Tag>}
                    {s.counts && <Tag>Risk C/H/M/L: {risk.Critical ?? 0}/{risk.High ?? 0}/{risk.Medium ?? 0}/{risk.Low ?? 0}</Tag>}
                  </div>
                  <div className="ml-auto flex flex-wrap gap-2">
                    {s.status === 'completed' && <a className="btn btn-ghost" href={`#/assessment/${s.id}`}>View Results</a>}
                    {s.status === 'completed'
                      ? <button className="btn btn-primary" onClick={() => download(s.id)}>Download ODT Report</button>
                      : <button className="btn btn-primary" disabled>Download ODT Report</button>}
                    <button className="btn btn-ghost" onClick={() => del(s.id)} disabled={s.status === 'running' || s.status === 'queued'}>Delete</button>
                  </div>
                </li>
              );
            })}
          </ul>
        </Panel>
      )}
      <p className="text-xs text-slate-500">The existing assessment engine does not calculate a single combined risk score. This history displays its original risk severity distribution instead of inventing a new score.</p>
    </div>
  );
}
