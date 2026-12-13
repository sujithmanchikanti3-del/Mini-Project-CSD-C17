import { ReactNode } from 'react';
import { Severity, StageState } from '../types';

export const SEV_COLOR: Record<Severity, string> = { Critical: '#ef4444', High: '#f97316', Medium: '#eab308', Low: '#38bdf8' };
const sevOf = (s: string | null | undefined): Severity | null => {
  const v = (s ?? '').toLowerCase();
  return v === 'critical' ? 'Critical' : v === 'high' ? 'High' : v === 'medium' ? 'Medium' : v === 'low' ? 'Low' : null;
};

export function SeverityBadge({ level, label }: { level: string | null | undefined; label?: string }) {
  const s = sevOf(level);
  const color = s ? SEV_COLOR[s] : '#64748b';
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide" style={{ color, borderColor: `${color}66`, background: `${color}1a` }}>
      {label ?? s ?? 'Unrated'}
    </span>
  );
}

export function Tag({ children, tone = 'slate' }: { children: ReactNode; tone?: 'slate' | 'cyan' | 'ai' | 'amber' | 'green' | 'red' }) {
  const tones = { slate: 'border-slate-600 text-slate-300', cyan: 'border-accent/50 text-accent', ai: 'border-ai/60 text-ai bg-ai/10', amber: 'border-amber-500/50 text-amber-300', green: 'border-emerald-500/50 text-emerald-300', red: 'border-red-500/50 text-red-300' };
  return <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${tones[tone]}`}>{children}</span>;
}

export function Panel({ title, right, children, className = '' }: { title?: string; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`panel p-5 ${className}`}>
      {(title || right) && (
        <header className="mb-3 flex items-center justify-between gap-3">
          {title && <h2 className="text-sm font-semibold text-slate-100">{title}</h2>}
          {right}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint, color }: { label: string; value: ReactNode; hint?: string; color?: string }) {
  return (
    <div className="panel p-4">
      <div className="label">{label}</div>
      <div className="mt-1 text-3xl font-semibold tabular-nums" style={color ? { color } : undefined}>{value}</div>
      {hint && <div className="mt-1 text-xs text-slate-400">{hint}</div>}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-xl border border-dashed border-ink-600 px-6 py-10 text-center">
      <div className="text-sm font-medium text-slate-200">{title}</div>
      {children && <div className="mx-auto mt-1 max-w-md text-sm text-slate-400">{children}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Notice({ tone, children }: { tone: 'info' | 'warn' | 'error' | 'ai'; children: ReactNode }) {
  const t = { info: 'border-accent/40 bg-accent/5 text-slate-200', warn: 'border-amber-500/50 bg-amber-500/10 text-amber-100', error: 'border-red-500/50 bg-red-500/10 text-red-100', ai: 'border-ai/50 bg-ai/10 text-violet-100' }[tone];
  return <div className={`rounded-lg border px-3 py-2 text-sm ${t}`} role={tone === 'error' ? 'alert' : undefined}>{children}</div>;
}

const STAGE_LABEL: Record<string, string> = { upload: 'Upload received', extraction: 'Secure extraction', analysis: 'Architecture, STRIDE and risk analysis', nvd: 'NVD vulnerability lookup', ai: 'AI explanations' };
const STAGE_STYLE: Record<StageState, string> = { pending: 'bg-ink-600', running: 'bg-accent animate-pulse', done: 'bg-emerald-400', skipped: 'bg-slate-500', failed: 'bg-red-500' };

export function StageList({ stages }: { stages: Array<{ name: string; state: StageState; detail?: string }> }) {
  return (
    <ol className="space-y-2">
      {stages.map((s) => (
        <li key={s.name} className="flex items-start gap-3 text-sm">
          <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${STAGE_STYLE[s.state]}`} aria-hidden />
          <div>
            <span className="text-slate-200">{STAGE_LABEL[s.name] ?? s.name}</span>
            <span className="ml-2 text-xs uppercase tracking-wide text-slate-500">{s.state}</span>
            {s.detail && <div className="text-xs text-slate-400">{s.detail}</div>}
          </div>
        </li>
      ))}
    </ol>
  );
}

export function Table({ head, children, empty }: { head: string[]; children: ReactNode; empty?: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px]">
        <thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
        <tbody>{children}</tbody>
      </table>
      {empty && <div className="px-3 py-4 text-sm text-slate-400">{empty}</div>}
    </div>
  );
}
