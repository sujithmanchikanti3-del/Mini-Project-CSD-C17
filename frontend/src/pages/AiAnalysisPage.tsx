import { Empty, Notice, Panel, Tag } from '../components/ui';
import { api } from '../lib/api';
import { useAsync } from '../lib/useAsync';
import { Ai } from '../types';

const PRIORITY_TONE = { high: 'red', medium: 'amber', low: 'slate' } as const;

export function AiAnalysisPage({ id }: { id?: string }) {
  const { data: rec, error, loading } = useAsync(() => (id ? api.get(id) : Promise.resolve(null)), [id]);
  if (!id) return <Empty title="No assessment selected">Run an assessment first.</Empty>;
  if (loading) return <p className="text-slate-400">Loading…</p>;
  if (error || !rec) return <Notice tone="error">{error ?? 'Assessment not found.'}</Notice>;
  if (!rec.result) return <Notice tone="warn">This assessment has no results ({rec.status}).</Notice>;
  const ai: Ai = rec.result.ai;
  const threats = new Map(rec.result.unified.local.stride.threats.map((t) => [t.id, t]));
  const usable = ai.status === 'completed' || ai.status === 'partial';

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <h1 className="text-2xl font-semibold text-ai">AI threat analysis</h1>
          <p className="text-sm text-slate-400">{rec.projectName}</p>
        </div>
        <div className="ml-auto flex gap-2"><Tag tone="ai">AI-generated · not verified</Tag>{ai.model && <Tag>{ai.model}</Tag>}</div>
      </div>

      <Notice tone="ai">Everything on this page is written by an AI model that was given a summary of the rule-based findings. It explains existing findings only; it cannot add threats, CVEs or matches. Items that referenced unknown findings were discarded. Verify before acting.</Notice>

      {!usable && <Notice tone={ai.status === 'skipped' ? 'info' : 'warn'}>AI analysis is {ai.status}{ai.reason ? `: ${ai.reason}` : ''}. The rule-based assessment is complete and unaffected. <a className="underline" href={`#/assessment/${rec.id}`}>View findings</a></Notice>}
      {ai.status === 'partial' && <Notice tone="warn">{ai.reason}</Notice>}

      {usable && (
        <>
          {ai.summary && <Panel title="Summary"><p className="border-l-2 border-ai pl-3 text-slate-200">{ai.summary}</p></Panel>}

          {ai.priorities.length > 0 && (
            <Panel title="Prioritised remediation (AI-suggested order)">
              <ol className="space-y-2">
                {ai.priorities.map((p) => (
                  <li key={p.rank + p.id} className="flex gap-3 text-sm">
                    <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-ai/20 font-semibold text-ai">{p.rank}</span>
                    <div><span className="font-medium text-slate-100">{p.kind === 'vulnerability' ? `${p.id} (${p.dependency})` : threats.get(p.id)?.title ?? p.id}</span><div className="text-slate-400">{p.rationale}</div></div>
                  </li>
                ))}
              </ol>
            </Panel>
          )}

          <Panel title={`Threat explanations and mitigations (${ai.threats.length})`}>
            <div className="space-y-4">
              {ai.threats.map((e) => {
                const t = threats.get(e.threatId);
                return (
                  <article key={e.threatId} className="rounded-xl border border-ai/30 bg-ai/5 p-4">
                    <div className="mb-2 flex flex-wrap items-center gap-2">{t && <Tag tone="cyan">{t.category}</Tag>}<span className="font-medium text-slate-100">{t?.title ?? e.threatId}</span></div>
                    <p className="text-sm text-slate-200">{e.explanation}</p>
                    {e.impact && <p className="mt-2 text-sm text-slate-300"><span className="label mr-2">Potential impact</span>{e.impact}</p>}
                    {e.mitigations.length > 0 && (
                      <ul className="mt-3 space-y-1.5 text-sm">
                        {e.mitigations.map((m, i) => <li key={i} className="flex gap-2"><Tag tone={PRIORITY_TONE[m.priority]}>{m.priority}</Tag><span className="text-slate-200">{m.action}</span></li>)}
                      </ul>
                    )}
                  </article>
                );
              })}
              {ai.threats.length === 0 && <p className="text-sm text-slate-400">No threat explanations were returned.</p>}
            </div>
          </Panel>

          <Panel title={`Vulnerability explanations (${ai.vulnerabilities.length})`}>
            <div className="space-y-4">
              {ai.vulnerabilities.map((v) => (
                <article key={v.ref} className="rounded-xl border border-ai/30 bg-ai/5 p-4">
                  <div className="mb-2 flex flex-wrap items-center gap-2"><a className="font-mono text-sm text-accent hover:underline" target="_blank" rel="noreferrer noopener" href={`https://nvd.nist.gov/vuln/detail/${v.cveId}`}>{v.cveId}</a><span className="text-slate-300">{v.dependency}</span></div>
                  <p className="text-sm text-slate-200">{v.explanation}</p>
                  {v.impact && <p className="mt-2 text-sm text-slate-300"><span className="label mr-2">Potential impact</span>{v.impact}</p>}
                  {v.remediation && <p className="mt-2 text-sm text-slate-300"><span className="label mr-2">Remediation</span>{v.remediation}</p>}
                </article>
              ))}
              {ai.vulnerabilities.length === 0 && <p className="text-sm text-slate-400">No vulnerability explanations were returned (there may be no CVE findings).</p>}
            </div>
          </Panel>
          {ai.coverage && <p className="text-xs text-slate-500">Coverage: {ai.coverage.threatsSent} of {ai.coverage.threatsTotal} threats and {ai.coverage.vulnerabilitiesSent} of {ai.coverage.vulnerabilitiesTotal} CVE findings were sent for explanation.</p>}
        </>
      )}

      <Panel title="What was sent to the AI provider">
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">{ai.disclosure.map((d, i) => <li key={i}>{d}</li>)}</ul>
        {!rec.options.useAi && <p className="mt-2 text-xs text-slate-500">AI was not requested for this assessment, so nothing was sent.</p>}
      </Panel>
    </div>
  );
}
