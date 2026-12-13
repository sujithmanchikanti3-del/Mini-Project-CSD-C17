import { Donut } from '../components/Donut';
import { Empty, Notice, Panel, SeverityBadge, Stat, Tag, SEV_COLOR } from '../components/ui';
import { api, fmtDate } from '../lib/api';
import { go } from '../lib/useRoute';
import { useAsync } from '../lib/useAsync';

export function OverviewPage() {
  const { data: stats, error, loading } = useAsync(() => api.stats(), []);
  if (loading) return <p className="text-slate-400">Loading…</p>;
  if (error || !stats) return <Notice tone="error">Could not load statistics: {error}. Is the backend running?</Notice>;
  const none = stats.assessments.total === 0;
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-accent">Security Overview</h1>
        <p className="text-sm text-slate-400">Aggregated from {stats.assessments.completed} completed assessment(s) stored on this server. No sample data.</p>
      </div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Assessments" value={stats.assessments.total} hint={`${stats.assessments.completed} completed`} />
        <Stat label="STRIDE candidate threats" value={stats.threats} hint="rule-based, all assessments" />
        <Stat label="CVE findings (affected)" value={stats.cve.affected} hint={`${stats.cve.possible} possibly affected`} color={stats.cve.affected ? '#ef4444' : undefined} />
        <Stat label="Critical CVSS findings" value={stats.cve.critical} hint="affected + possible, NVD severity" color={stats.cve.critical ? '#ef4444' : undefined} />
      </div>
      {none ? (
        <Empty title="No assessments yet" action={<button className="btn btn-primary" onClick={() => go('#/upload')}>Upload a project</button>}>
          Upload a project ZIP to run the first assessment. Statistics and history appear here as soon as results exist.
        </Empty>
      ) : (
        <>
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Risk of candidate threats (V0.6 baseline)">
              <Donut centerLabel="threats" segments={(['Critical', 'High', 'Medium', 'Low'] as const).map((k) => ({ label: k, value: stats.risk[k], color: SEV_COLOR[k] }))} />
              <p className="mt-3 text-xs text-slate-500">Inherent risk of STRIDE candidates by rule-based policy. Not a vulnerability count.</p>
            </Panel>
            <Panel title="CVE findings (NVD)">
              <Donut centerLabel="findings" segments={[{ label: 'Affected (version in range)', value: stats.cve.affected, color: '#ef4444' }, { label: 'Possibly affected', value: stats.cve.possible, color: '#eab308' }]} />
              <p className="mt-3 text-xs text-slate-500">Separate from the risk chart: the two are never combined into one score.</p>
            </Panel>
          </div>
          <Panel title="Recent assessments">
            <ul className="divide-y divide-ink-600/50">
              {stats.recent.map((s) => (
                <li key={s.id}>
                  <a href={`#/assessment/${s.id}`} className="flex flex-wrap items-center gap-3 py-3 hover:bg-ink-700/40">
                    <span className="font-medium text-slate-100">{s.projectName}</span>
                    <span className="text-xs text-slate-500">{fmtDate(s.createdAt)}</span>
                    <span className="ml-auto flex flex-wrap items-center gap-2 text-xs">
                      <Tag>{s.counts?.threats ?? 0} threats</Tag>
                      <Tag tone={s.counts?.affected ? 'red' : 'slate'}>{s.counts?.affected ?? 0} CVE affected</Tag>
                      {s.counts && s.counts.risk.Critical > 0 && <SeverityBadge level="critical" label={`${s.counts.risk.Critical} critical risk`} />}
                      {s.counts && s.counts.risk.High > 0 && <SeverityBadge level="high" label={`${s.counts.risk.High} high risk`} />}
                      {s.nvdStatus && s.nvdStatus !== 'completed' && <Tag tone="amber">NVD {s.nvdStatus}</Tag>}
                      {s.aiStatus === 'completed' || s.aiStatus === 'partial' ? <Tag tone="ai">AI</Tag> : null}
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          </Panel>
        </>
      )}
    </div>
  );
}
