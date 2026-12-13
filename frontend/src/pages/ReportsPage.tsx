import { useState } from 'react';
import { Empty, Notice, Panel, Tag } from '../components/ui';
import { api, fmtDate } from '../lib/api';
import { useAsync } from '../lib/useAsync';

export function ReportsPage() {
  const { data, error, loading, reload } = useAsync(() => api.list(), []);
  const [msg, setMsg] = useState<string | null>(null);
  const del = async (id: string) => {
    if (!window.confirm('Delete this assessment and its stored results?')) return;
    try { await api.remove(id); reload(); } catch (e) { setMsg(e instanceof Error ? e.message : 'Delete failed'); }
  };
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-accent">Reports</h1>
        <p className="text-sm text-slate-400">Download an editable OpenDocument Text (.odt) report. It opens in LibreOffice Writer, Word and other office applications.</p>
      </div>
      {msg && <Notice tone="error">{msg}</Notice>}
      {loading && <p className="text-slate-400">Loading…</p>}
      {error && <Notice tone="error">{error}</Notice>}
      {data && data.length === 0 && <Empty title="No assessments yet">Run an assessment first; its report can then be downloaded here.</Empty>}
      {data && data.length > 0 && (
        <Panel>
          <ul className="divide-y divide-ink-600/50">
            {data.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center gap-3 py-3">
                <div>
                  <div className="font-medium text-slate-100">{s.projectName}</div>
                  <div className="text-xs text-slate-500">{fmtDate(s.createdAt)} · {s.id.slice(0, 8)}</div>
                </div>
                <div className="flex flex-wrap gap-2 text-xs">
                  <Tag tone={s.status === 'completed' ? 'green' : s.status === 'failed' ? 'red' : 'amber'}>{s.status}</Tag>
                  {s.counts && <Tag>{s.counts.threats} threats</Tag>}
                  {s.counts && <Tag tone={s.counts.affected ? 'red' : 'slate'}>{s.counts.affected} CVE affected</Tag>}
                  {s.nvdStatus && <Tag>NVD {s.nvdStatus}</Tag>}
                  {s.aiStatus && <Tag tone={s.aiStatus === 'completed' || s.aiStatus === 'partial' ? 'ai' : 'slate'}>AI {s.aiStatus}</Tag>}
                </div>
                <div className="ml-auto flex gap-2">
                  {s.status === 'completed' && <a className="btn btn-ghost" href={`#/assessment/${s.id}`}>View</a>}
                  {s.status === 'completed' ? <a className="btn btn-primary" href={api.reportUrl(s.id)} download>Download .odt</a> : <button className="btn btn-primary" disabled>Download .odt</button>}
                  <button className="btn btn-ghost" onClick={() => del(s.id)} disabled={s.status === 'running' || s.status === 'queued'}>Delete</button>
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </div>
  );
}
