import { useState } from 'react';
import { Icon, IconName } from '../components/Icon';
import { Empty, Notice, Panel, SeverityBadge, Table, SEV_COLOR } from '../components/ui';
import { api, fmtDate } from '../lib/api';
import { getAnonymousDeviceId } from '../lib/device';
import { useAsync } from '../lib/useAsync';
import { Health } from '../lib/useHealth';
import { AssessmentRecord, ServerConfig, Severity, Summary } from '../types';

const LEVELS: Severity[] = ['Critical', 'High', 'Medium', 'Low'];
const BAR: Record<string, string> = { Critical: '#ef4444', High: '#fb5c82', Medium: '#9775fa', Low: '#19d3e6', None: '#475569' };
const DAY = 86_400_000;
const highest = (s: Summary): Severity | null => LEVELS.find((l) => (s.counts?.risk[l] ?? 0) > 0) ?? null;
const topRisk = (r: AssessmentRecord | null) =>
  [...(r?.result?.unified.local.risk.assessments ?? [])].filter((a) => a.risk).sort((a, b) => b.risk!.baseline - a.risk!.baseline)[0]?.risk ?? null;
const vulns = (s: Summary) => (s.counts?.affected ?? 0) + (s.counts?.possible ?? 0);

/** SHA-256 prefix of the browser token. The token itself grants access to history, so it is never displayed. */
async function fingerprint(): Promise<string> {
  if (!window.crypto.subtle) return 'hidden';
  const hash = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(getAnonymousDeviceId()));
  return Array.from(new Uint8Array(hash).slice(0, 6), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function load() {
  const list = await api.list();
  const done = list.filter((s) => s.status === 'completed');
  const [latest, previous] = await Promise.all([0, 1].map((i) => (done[i] ? api.get(done[i].id) : Promise.resolve(null))));
  return { list, latest, previous };
}

function Card({ icon, title, value, note }: { icon: IconName; title: string; value: string | number; note: string }) {
  return (
    <div className="panel flex items-center gap-4 p-4">
      <span className="text-indigo-300"><Icon name={icon} className="h-9 w-9" /></span>
      <div className="min-w-0">
        <div className="text-sm font-semibold text-slate-300">{title}</div>
        <div className="truncate text-2xl font-semibold text-white">{value}</div>
        <div className="text-xs text-slate-400">{note}</div>
      </div>
    </div>
  );
}

export function OverviewPage({ health, config }: { health: Health; config: ServerConfig | null }) {
  const { data, error, loading } = useAsync(load, []);
  const { data: device } = useAsync(fingerprint, []);
  const [days, setDays] = useState(7);
  if (loading) return <p className="text-slate-400">Loading…</p>;
  if (error || !data) return <Notice tone="error">Could not load the dashboard: {error}. Check that the backend is running.</Notice>;

  const { list, latest, previous } = data;
  const start = new Date();
  start.setHours(0, 0, 0, 0);
  start.setDate(start.getDate() - (days - 1));
  const inRange = list.filter((s) => new Date(s.createdAt) >= start);
  const prior = list.filter((s) => { const t = new Date(s.createdAt).getTime(); return t < start.getTime() && t >= start.getTime() - days * DAY; });
  const change = (f: (s: Summary) => number) => {
    const a = inRange.reduce((n, s) => n + f(s), 0);
    const b = prior.reduce((n, s) => n + f(s), 0);
    return { value: a, note: b ? `${a >= b ? '↑' : '↓'} ${Math.abs(Math.round(((a - b) / b) * 100))}% vs prior ${days} days` : `Last ${days} days` };
  };
  const total = change(() => 1);
  const threats = change((s) => s.counts?.threats ?? 0);
  const cves = change(vulns);

  const bars = Array.from({ length: days }, (_, i) => {
    const d = new Date(start);
    d.setDate(d.getDate() + i);
    const items = inRange.filter((s) => new Date(s.createdAt).toDateString() === d.toDateString());
    return { label: d.toLocaleDateString([], { month: 'short', day: 'numeric' }), total: items.length, parts: ['Low', 'Medium', 'High', 'Critical', 'None'].map((l) => [l, items.filter((s) => (highest(s) ?? 'None') === l).length] as const) };
  });
  const max = Math.max(4, ...bars.map((b) => b.total));

  const risk = topRisk(latest);
  const before = topRisk(previous);
  const latestSummary = list.find((s) => s.id === latest?.id);
  const unified = latest?.result?.unified;
  const findings = [
    ...(unified?.local.risk.assessments ?? []).map((a) => ({ id: a.threatId, title: a.title, category: unified?.local.stride.threats.find((t) => t.id === a.threatId)?.category ?? 'STRIDE', level: a.risk?.baselineCategory, basis: unified?.local.stride.threats.find((t) => t.id === a.threatId)?.basis ?? '', score: a.risk?.baseline ?? 0, impact: a.risk ? `${a.risk.baseline}/25` : 'Not scored' })),
    ...(unified?.vulnerability.assessment?.dependencies ?? []).flatMap((d) => d.findings.map((f) => ({ id: f.cveId, title: `${d.name} ${d.declaredVersion ?? ''}`, category: 'Vulnerability', level: f.cvss?.severity, basis: f.classification === 'AFFECTED' ? 'Affected' : 'Possibly affected', score: (f.cvss?.score ?? 0) * 2.5, impact: f.cvss ? `CVSS ${f.cvss.score}` : 'No CVSS' }))),
  ].sort((a, b) => b.score - a.score).slice(0, 5);

  const services: Array<[IconName, string, string, string, boolean]> = [
    ['db', 'Assessment database', 'Neon PostgreSQL when DATABASE_URL is set', 'Connected', true],
    ['code', 'Backend API', health.ms === null ? 'No response' : `Health check: ${health.ms} ms`, health.online ? 'Healthy' : 'Offline', !!health.online],
    ['spark', 'AI analysis (Groq)', config?.aiModel ?? 'No API key configured', config?.aiConfigured ? 'Configured' : 'Off', !!config?.aiConfigured],
    ['shield', 'NVD lookup', config?.nvdKeyConfigured ? 'API key configured' : 'Public rate limit', 'Opt-in', true],
    ['cloud', 'Frontend', window.location.host, 'Loaded', true],
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="mr-auto">
          <h1 className="text-2xl font-bold text-white lg:text-3xl">Security Assessment Dashboard</h1>
          <p className="text-sm text-slate-400">Threat analysis, risk ratings and assessment history</p>
        </div>
        <select aria-label="Date range" className="btn btn-ghost" value={days} onChange={(e) => setDays(Number(e.target.value))}>
          <option value={7}>Last 7 days</option><option value={14}>Last 14 days</option><option value={30}>Last 30 days</option>
        </select>
        <a href="#/upload" className="btn border-indigo-400 bg-gradient-to-r from-indigo-600 to-violet-600 text-white">+ New Assessment</a>
      </div>
      {list.length === 0 && <Empty title="No assessments yet" action={<a className="btn btn-primary" href="#/upload">Start an assessment</a>}>Upload a project ZIP or enter a URL. The dashboard fills in from the results.</Empty>}

      <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-[1.15fr_1.1fr_1fr]">
        <Panel title="Current Risk Score">
          <div className="flex w-full flex-col items-center gap-3">
            <div className="flex w-full flex-col items-center text-center">
              <svg
                viewBox="0 0 200 160"
                className="block h-auto w-full max-w-[260px]"
                role="img"
                aria-label={risk ? `Highest threat risk ${risk.baseline} of 25` : 'No risk score'}
              >
                <defs>
                  <linearGradient id="g">
                    <stop stopColor="#19f0f0" />
                    <stop offset="1" stopColor="#a855f7" />
                  </linearGradient>
                </defs>
                {[['#34415f', 100], ['url(#g)', risk ? (risk.baseline / 25) * 100 : 0]].map(([c, v]) =>
                  !!v && (
                    <path
                      key={c}
                      d="M31 141A90 90 0 1 1 169 141"
                      transform="translate(0 2)"
                      fill="none"
                      stroke={String(c)}
                      strokeWidth="16"
                      strokeLinecap="round"
                      pathLength="100"
                      strokeDasharray={`${v} 100`}
                    />
                  )
                )}
                <text x="100" y="98" textAnchor="middle" fill="#fff" fontSize="44" fontWeight="700">
                  {risk?.baseline ?? '–'}
                  <tspan fontSize="18" fill="#94a3b8"> / 25</tspan>
                </text>
              </svg>
              <div className="mt-1">
                {risk ? (
                  <SeverityBadge level={risk.baselineCategory} label={`${risk.baselineCategory} risk`} />
                ) : (
                  <span className="text-sm text-slate-400">No scored threats</span>
                )}
              </div>
              <div className="mt-2 text-xs text-slate-400">
                {risk && before
                  ? `${risk.baseline >= before.baseline ? '+' : ''}${risk.baseline - before.baseline} vs previous assessment`
                  : 'Highest threat in latest assessment'}
              </div>
            </div>
            <ul className="w-full max-w-[420px] divide-y divide-ink-600/60 text-sm">
              {LEVELS.map((l) => (
                <li key={l} className="flex items-center gap-2 py-2.5">
                  <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: SEV_COLOR[l] }} />
                  <span>{l}</span>
                  <b className="ml-auto tabular-nums">{latestSummary?.counts?.risk[l] ?? 0}</b>
                </li>
              ))}
            </ul>
          </div>
        </Panel>

        <Panel title="Assessment Activity" right={<span className="text-sm text-slate-300">Total: {inRange.length}</span>}>
          <div className="flex gap-2">
            <div className="flex h-44 flex-col justify-between text-xs text-slate-400"><span>{max}</span><span>{Math.round(max / 2)}</span><span>0</span></div>
            <div className="flex min-w-0 flex-1 items-end gap-1">
              {bars.map((b, i) => (
                <div key={b.label} className="min-w-0 flex-1 text-center" title={`${b.label}: ${b.total}`}>
                  <div className="flex h-44 flex-col-reverse items-center border-b border-ink-600">
                    {b.parts.map(([l, n]) => n > 0 && <span key={l} className="w-full max-w-8" style={{ height: `${(n / max) * 100}%`, background: BAR[l] }} />)}
                  </div>
                  <div className="mt-1 h-4 whitespace-nowrap text-[10px] text-slate-400">{days === 7 || i % Math.ceil(days / 5) === 0 ? b.label : ''}</div>
                </div>
              ))}
            </div>
          </div>
          <div className="mt-2 flex flex-wrap justify-center gap-4 text-xs text-slate-300">
            {['Low', 'Medium', 'High', 'Critical', 'None'].map((l) => <span key={l} className="flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: BAR[l] }} />{l === 'None' ? 'Unscored' : l}</span>)}
          </div>
        </Panel>

        <Panel title="Infrastructure & Services" className="md:col-span-2 2xl:col-span-1">
          <ul className="divide-y divide-ink-600/60">
            {services.map(([icon, name, detail, state, ok]) => (
              <li key={name} className="flex items-center gap-3 py-2">
                <span className="text-accent"><Icon name={icon} /></span>
                <div className="min-w-0"><div className="text-sm font-semibold">{name}</div><div className="truncate text-xs text-slate-400">{detail}</div></div>
                <span className={`ml-auto rounded-md border px-2 py-0.5 text-xs ${ok ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-300' : 'border-amber-500/50 text-amber-300'}`}>{state}</span>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-5">
        <Card icon="target" title="Total Assessments" value={total.value} note={total.note} />
        <Card icon="bug" title="Threats Detected" value={threats.value} note={threats.note} />
        <Card icon="shield" title="Vulnerabilities" value={cves.value} note={cves.note} />
        <Card icon="db" title="PostgreSQL Activity" value={`${list.length} records`} note={list[0] ? `Latest: ${fmtDate(list[0].createdAt)}` : 'Nothing saved yet'} />
        <Card icon="screen" title="Anonymous Device" value="Active" note={`Fingerprint: ${device ?? '…'}`} />
      </div>

      <div className="grid gap-4 2xl:grid-cols-[1.65fr_1fr]">
        <Panel title="Recent Findings" right={latest && <a className="text-sm text-accent" href={`#/assessment/${latest.id}`}>View all</a>}>
          <Table head={['Finding', 'Category', 'Severity', 'Basis', 'Detected', 'Risk impact']} empty={findings.length ? undefined : 'No findings in the latest assessment.'}>
            {findings.map((f, i) => (
              <tr key={`${f.id}-${i}`}>
                <td>{f.title}<div className="text-xs text-slate-500">{f.id}</div></td><td>{f.category}</td><td><SeverityBadge level={f.level} /></td>
                <td className="text-slate-300">{f.basis}</td><td className="text-slate-400">{latest && fmtDate(latest.createdAt)}</td><td className="font-semibold">{f.impact}</td>
              </tr>
            ))}
          </Table>
        </Panel>

        <Panel title="Assessment History" right={<a className="text-sm text-accent" href="#/reports">View history</a>}>
          {list.length === 0 && <p className="text-sm text-slate-400">Your assessments will appear here.</p>}
          <ol className="ml-1 border-l-2 border-accent/60">
            {list.slice(0, 5).map((s) => {
              const level = highest(s);
              return (
                <li key={s.id} className="relative pl-5">
                  <span className="absolute -left-[7px] top-4 h-3 w-3 rounded-full border-2 border-accent bg-ink-900" />
                  <a href={`#/assessment/${s.id}`} className="flex flex-wrap items-center gap-x-3 border-b border-ink-600/60 py-2.5 text-sm hover:bg-ink-700/40">
                    <span className="text-xs text-slate-400">{fmtDate(s.createdAt)}</span>
                    <span className="min-w-0 flex-1 truncate">{s.projectName}</span>
                    <SeverityBadge level={level} label={level ? `${level} (${s.counts?.risk[level]})` : s.status} />
                  </a>
                </li>
              );
            })}
          </ol>
        </Panel>
      </div>
    </div>
  );
}
