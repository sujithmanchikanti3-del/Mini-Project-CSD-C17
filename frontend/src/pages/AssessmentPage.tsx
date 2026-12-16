import { ReactNode, useMemo, useState } from 'react';
import { Donut } from '../components/Donut';
import { Empty, Notice, Panel, SeverityBadge, Stat, StageList, Table, Tag, SEV_COLOR } from '../components/ui';
import { api, fmtDate } from '../lib/api';
import { useAsync } from '../lib/useAsync';
import { AssessmentRecord, Finding, Severity, Threat } from '../types';

type Tab = 'architecture' | 'stride' | 'vulnerabilities' | 'risk';
const TABS: Array<[Tab, string]> = [['architecture', 'Architecture'], ['stride', 'STRIDE threats'], ['vulnerabilities', 'Vulnerabilities (NVD)'], ['risk', 'Risk']];

export function AssessmentPage({ id }: { id?: string }) {
  const { data: rec, error, loading } = useAsync(() => (id ? api.get(id) : Promise.resolve(null)), [id]);
  const [tab, setTab] = useState<Tab>('architecture');
  if (!id) return <Empty title="No assessment selected">Upload a project to run an assessment, or open one from Overview.</Empty>;
  if (loading) return <p className="text-slate-400">Loading…</p>;
  if (error || !rec) return <Notice tone="error">{error ?? 'Assessment not found.'}</Notice>;
  if (rec.status === 'failed') return <Notice tone="error">This assessment failed: {rec.error}</Notice>;
  if (!rec.result) return <Panel title="Assessment in progress"><StageList stages={rec.stages} /></Panel>;
  return <Detail rec={rec} tab={tab} setTab={setTab} />;
}

function Detail({ rec, tab, setTab }: { rec: AssessmentRecord; tab: Tab; setTab: (t: Tab) => void }) {
  const u = rec.result!.unified;
  const findings = (u.vulnerability.assessment?.dependencies ?? []).flatMap((d) => d.findings);
  const affected = findings.filter((f) => f.classification === 'AFFECTED').length;
  const rb = u.local.risk.summary.byBaselineCategory;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-accent">{rec.projectName}</h1>
          <p className="text-sm text-slate-400">{fmtDate(rec.createdAt)} · {rec.extraction?.fileCount ?? u.local.scan.fileCount} files analysed</p>
        </div>
        <div className="ml-auto flex gap-2">
          <a className="btn btn-ghost" href={`#/ai/${rec.id}`}>AI analysis</a>
          <button className="btn btn-primary" onClick={() => api.downloadReport(rec.id).catch((e) => window.alert(e instanceof Error ? e.message : 'Report download failed'))}>Download .odt report</button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Components" value={u.local.architecture.components.length} hint={`${u.local.architecture.relationships.length} relationships`} />
        <Stat label="STRIDE threats" value={u.local.stride.threats.length} hint="candidates, rule-based" />
        <Stat label="High / Critical risk" value={rb.High + rb.Critical} hint="V0.6 baseline" color={rb.High + rb.Critical ? '#f97316' : undefined} />
        <Stat label="CVE affected" value={affected} hint={`${findings.length - affected} possible`} color={affected ? '#ef4444' : undefined} />
        <Stat label="Dependencies" value={u.local.technology.dependencies.length} hint="declared" />
      </div>

      <div role="tablist" className="flex flex-wrap gap-1 border-b border-ink-600/60">
        {TABS.map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm transition ${tab === k ? 'border-accent text-accent' : 'border-transparent text-slate-400 hover:text-slate-100'}`}>{label}</button>
        ))}
      </div>

      {tab === 'architecture' && <ArchitectureTab rec={rec} />}
      {tab === 'stride' && <StrideTab rec={rec} />}
      {tab === 'vulnerabilities' && <VulnTab rec={rec} />}
      {tab === 'risk' && <RiskTab rec={rec} />}
    </div>
  );
}

function ArchitectureTab({ rec }: { rec: AssessmentRecord }) {
  const l = rec.result!.unified.local;
  const nonLib = l.architecture.components.filter((c) => c.type !== 'Library/Dependency');
  return (
    <div className="space-y-5">
      <Notice tone="info">The model shows what files declare (manifests, Dockerfiles). It does not describe runtime behaviour. “inferred” means derived by rule from declared dependencies.</Notice>
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title={`Project components (${nonLib.length})`}>
          <Table head={['Component', 'Type', 'Certainty']} empty={nonLib.length ? undefined : 'No components other than libraries were identified.'}>
            {nonLib.map((c) => <tr key={c.id}><td className="font-medium text-slate-100">{c.name}</td><td>{c.type}</td><td><Tag tone={c.certainty === 'declared' ? 'green' : 'slate'}>{c.certainty}</Tag></td></tr>)}
          </Table>
        </Panel>
        <Panel title={`Detected technologies (${l.technology.technologies.length})`}>
          <Table head={['Technology', 'Version', 'Ecosystem', 'Source']} empty={l.technology.technologies.length ? undefined : 'None detected.'}>
            {l.technology.technologies.map((t, i) => <tr key={i}><td className="font-medium text-slate-100">{t.name}</td><td className="font-mono text-xs">{t.version ?? '—'}</td><td>{t.ecosystem}</td><td className="font-mono text-xs">{t.source}</td></tr>)}
          </Table>
        </Panel>
      </div>
      <Panel title={`Declared dependencies (${l.technology.dependencies.length})`}>
        <Table head={['Dependency', 'Declared version', 'Ecosystem', 'Category']} empty={l.technology.dependencies.length ? undefined : 'No dependencies declared.'}>
          {l.technology.dependencies.map((d, i) => <tr key={i}><td className="font-medium text-slate-100">{d.name}</td><td className="font-mono text-xs">{d.version ?? '—'}</td><td>{d.ecosystem}</td><td>{d.category}</td></tr>)}
        </Table>
      </Panel>
      {l.architecture.warnings.map((w, i) => <Notice key={i} tone="warn">{w}</Notice>)}
    </div>
  );
}

const CATS = ['Spoofing', 'Tampering', 'Repudiation', 'Information Disclosure', 'Denial of Service', 'Elevation of Privilege'];

function StrideTab({ rec }: { rec: AssessmentRecord }) {
  const l = rec.result!.unified.local;
  const [cat, setCat] = useState<string>('All');
  const [open, setOpen] = useState<string | null>(null);
  const riskBy = useMemo(() => new Map(l.risk.assessments.map((r) => [r.threatId, r])), [l]);
  const counts = (c: string) => l.stride.threats.filter((t) => t.category === c).length;
  const shown = l.stride.threats.filter((t) => cat === 'All' || t.category === cat);
  return (
    <div className="space-y-4">
      <Notice tone="info">Candidate threats derived by fixed rules from the declared architecture. “assumption-dependent” threats apply only if their stated assumptions hold. They are not confirmed vulnerabilities.</Notice>
      <div className="flex flex-wrap gap-2">
        {['All', ...CATS].map((c) => (
          <button key={c} onClick={() => setCat(c)} aria-pressed={cat === c} className={`btn ${cat === c ? 'btn-primary' : 'btn-ghost'} !px-3 !py-1 text-xs`}>{c}{c !== 'All' && <span className="opacity-60"> {counts(c)}</span>}</button>
        ))}
      </div>
      {shown.length === 0 ? <Empty title="No threats in this category">The rules did not produce a candidate threat here for this project.</Empty> : (
        <div className="space-y-2">
          {shown.map((t) => <ThreatRow key={t.id} t={t} sev={riskBy.get(t.id)?.risk?.baselineCategory} open={open === t.id} toggle={() => setOpen(open === t.id ? null : t.id)} />)}
        </div>
      )}
    </div>
  );
}

function ThreatRow({ t, sev, open, toggle }: { t: Threat; sev?: Severity; open: boolean; toggle: () => void }) {
  return (
    <div className="panel">
      <button onClick={toggle} aria-expanded={open} className="flex w-full flex-wrap items-center gap-3 p-4 text-left">
        <Tag tone="cyan">{t.category}</Tag>
        <span className="font-medium text-slate-100">{t.title}</span>
        <span className="ml-auto flex items-center gap-2"><Tag tone={t.basis === 'observed' ? 'green' : 'amber'}>{t.basis}</Tag>{sev ? <SeverityBadge level={sev} /> : <Tag>not scored</Tag>}</span>
      </button>
      {open && (
        <div className="space-y-3 border-t border-ink-600/50 p-4 text-sm">
          <p className="text-slate-300">{t.description}</p>
          <div className="text-xs text-slate-400">Target: <span className="text-slate-200">{t.target.name}</span> · rule {t.ruleId}</div>
          <Section title="Observed facts">{t.observations.map((o, i) => <li key={i}>{o.statement}{o.evidence[0] && <span className="text-slate-500"> — {o.evidence[0].source}</span>}</li>)}</Section>
          <Section title="Assumptions">{t.assumptions.map((a, i) => <li key={i}>{a}</li>)}</Section>
          <Section title="Limitations">{t.limitations.map((a, i) => <li key={i}>{a}</li>)}</Section>
        </div>
      )}
    </div>
  );
}
const Section = ({ title, children }: { title: string; children: ReactNode }) => (
  <div><div className="label mb-1">{title}</div><ul className="list-disc space-y-1 pl-5 text-slate-300">{children}</ul></div>
);

function VulnTab({ rec }: { rec: AssessmentRecord }) {
  const u = rec.result!.unified;
  const v = u.vulnerability;
  const deps = v.assessment?.dependencies ?? [];
  const rows: Array<{ dep: string; f: Finding }> = deps.flatMap((d) => d.findings.map((f) => ({ dep: `${d.name}${d.declaredVersion ? `@${d.declaredVersion}` : ''}`, f })));
  const statusCount = deps.reduce<Record<string, number>>((a, d) => { a[d.status] = (a[d.status] ?? 0) + 1; return a; }, {});
  return (
    <div className="space-y-5">
      {v.status === 'completed' && <Notice tone="info">NVD lookup completed. A match means the declared version lies in a vulnerable range listed by NVD. It does not show that your code is exploitable, and “no match” is not proof of safety.</Notice>}
      {v.status === 'incomplete' && <Notice tone="warn">NVD coverage is INCOMPLETE{v.reason ? `: ${v.reason}` : ''}. Missing results do not mean the dependencies are free of vulnerabilities.</Notice>}
      {v.status === 'not-run' && <Notice tone="info">No NVD lookup was performed: {v.reason}. No conclusion about known vulnerabilities can be drawn.</Notice>}
      {v.status === 'failed' && <Notice tone="error">The NVD stage failed: {v.reason}</Notice>}
      {v.assessment && (
        <>
          <Panel title={`CVE findings (${rows.length})`}>
            <Table head={['Dependency', 'CVE', 'Match', 'Confidence', 'CVSS', 'Affected range']} empty={rows.length ? undefined : 'No dependency matched a CVE in the data that was retrieved.'}>
              {rows.map(({ dep, f }) => (
                <tr key={dep + f.cveId}>
                  <td className="font-medium text-slate-100">{dep}</td>
                  <td><a className="font-mono text-xs text-accent hover:underline" href={`https://nvd.nist.gov/vuln/detail/${f.cveId}`} target="_blank" rel="noreferrer noopener">{f.cveId}</a></td>
                  <td><Tag tone={f.classification === 'AFFECTED' ? 'red' : 'amber'}>{f.classification === 'AFFECTED' ? 'Affected' : 'Possibly affected'}</Tag></td>
                  <td>{f.confidence}</td>
                  <td>{f.cvss ? <span className="flex items-center gap-2"><span className="tabular-nums">{f.cvss.score}</span><SeverityBadge level={f.cvss.severity} /></span> : <span className="text-slate-500">n/a</span>}</td>
                  <td className="font-mono text-xs">{f.matchedRange}</td>
                </tr>
              ))}
            </Table>
          </Panel>

          {u.crossReferences.length > 0 && (
            <Panel title="Cross-reference: vulnerable dependency → architecture component → STRIDE threats">
              <p className="mb-3 text-xs text-slate-500">Links by shared component only. CVE findings and STRIDE threats keep their own meaning and are not merged or scored together.</p>
              <div className="space-y-3">
                {u.crossReferences.map((x) => (
                  <div key={x.dependency.name + x.dependency.ecosystem} className="rounded-lg border border-ink-600/60 p-3 text-sm">
                    <div className="flex flex-wrap items-center gap-2"><span className="font-medium text-slate-100">{x.dependency.name}{x.dependency.declaredVersion ? `@${x.dependency.declaredVersion}` : ''}</span>{x.findings.map((f) => <Tag key={f.cveId} tone={f.classification === 'AFFECTED' ? 'red' : 'amber'}>{f.cveId}</Tag>)}{x.declaredBy.length > 0 && <span className="text-xs text-slate-500">declared by {x.declaredBy.join(', ')}</span>}</div>
                    {x.relatedThreats.map((t) => <div key={t.threatId} className="mt-1 text-slate-300">↳ <Tag tone="cyan">{t.category}</Tag> {t.title} {t.baselineCategory && <SeverityBadge level={t.baselineCategory} />} <span className="text-xs text-slate-500">via {t.via}</span></div>)}
                    {x.note && <div className="mt-1 text-xs text-slate-500">{x.note}</div>}
                  </div>
                ))}
              </div>
            </Panel>
          )}

          <Panel title="Coverage: every dependency has exactly one status; none is declared “safe”">
            <div className="mb-3 flex flex-wrap gap-2">{Object.entries(statusCount).map(([k, n]) => <Tag key={k}>{k.replace(/_/g, ' ').toLowerCase()}: {n}</Tag>)}</div>
            <Table head={['Dependency', 'Status', 'Note']}>
              {deps.filter((d) => d.status !== 'ASSESSED' || d.findings.length === 0).slice(0, 100).map((d, i) => (
                <tr key={i}><td className="font-medium text-slate-100">{d.name}{d.declaredVersion ? `@${d.declaredVersion}` : ''}</td><td><Tag tone={d.status === 'ASSESSED' ? 'green' : 'amber'}>{d.status.replace(/_/g, ' ').toLowerCase()}</Tag></td><td className="text-xs text-slate-400">{d.notes[d.notes.length - 1]}</td></tr>
              ))}
            </Table>
            <p className="mt-2 text-xs text-slate-500">NVD requests: {v.assessment.stats.requestsMade} (cache hits {v.assessment.stats.cacheHits}).</p>
          </Panel>
        </>
      )}
    </div>
  );
}

function RiskTab({ rec }: { rec: AssessmentRecord }) {
  const l = rec.result!.unified.local;
  const s = l.risk.summary;
  return (
    <div className="space-y-5">
      <Notice tone="info">Inherent risk of each candidate STRIDE threat: likelihood × impact (1–5 each, 1–25). Bands: 1–4 Low, 5–9 Medium, 10–16 High, 17–25 Critical. The range shows best and worst case. CVE findings are reported separately and are not part of these ratings.</Notice>
      <Panel title="Distribution (baseline)"><Donut centerLabel="threats" segments={(['Critical', 'High', 'Medium', 'Low'] as const).map((k) => ({ label: k, value: s.byBaselineCategory[k], color: SEV_COLOR[k] }))} /></Panel>
      <Panel title="Risk per threat">
        <Table head={['Threat', 'L', 'I', 'Baseline', 'Range', 'Status']} empty={l.risk.assessments.length ? undefined : 'No threats to rate.'}>
          {l.risk.assessments.map((a) => (
            <tr key={a.threatId}>
              <td className="font-medium text-slate-100">{a.title}</td>
              <td className="tabular-nums">{a.likelihood?.baseline ?? '—'}</td><td className="tabular-nums">{a.impact?.baseline ?? '—'}</td>
              <td>{a.risk ? <span className="flex items-center gap-2"><span className="tabular-nums">{a.risk.baseline}</span><SeverityBadge level={a.risk.baselineCategory} /></span> : <Tag>not scored</Tag>}</td>
              <td className="tabular-nums text-xs">{a.risk ? `${a.risk.min}–${a.risk.max}` : '—'}</td>
              <td><Tag tone={a.uncertainty.manualReview ? 'amber' : 'green'}>{a.uncertainty.label}</Tag></td>
            </tr>
          ))}
        </Table>
      </Panel>
    </div>
  );
}
