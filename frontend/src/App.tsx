import { useEffect, useState } from 'react';
import { api } from './lib/api';
import { go, Route, useRoute } from './lib/useRoute';
import { Summary } from './types';
import { AiAnalysisPage } from './pages/AiAnalysisPage';
import { AssessmentPage } from './pages/AssessmentPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage } from './pages/ReportsPage';
import { UploadPage } from './pages/UploadPage';

const NAV: Array<{ key: Route['page']; label: string }> = [
  { key: 'overview', label: 'Overview' }, { key: 'upload', label: 'Upload' }, { key: 'assessment', label: 'Assessment' }, { key: 'ai', label: 'AI Analysis' }, { key: 'reports', label: 'Analysis History' },
];

export default function App() {
  const route = useRoute();
  const [latest, setLatest] = useState<Summary | null>(null);
  useEffect(() => { api.list().then((l) => setLatest(l.find((s) => s.status === 'completed') ?? null)).catch(() => setLatest(null)); }, [route]);

  const target = (key: Route['page']): string => {
    if ((key === 'assessment' || key === 'ai') && latest) return `#/${key}/${latest.id}`;
    return key === 'overview' ? '#/' : `#/${key}`;
  };
  const currentId = route.page === 'assessment' || route.page === 'ai' ? route.id ?? latest?.id : undefined;

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-10 border-b border-ink-600/60 bg-ink-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center gap-6 px-4 py-3">
          <a href="#/" className="flex items-center gap-2 font-semibold text-slate-100">
            <span className="grid h-7 w-7 place-items-center rounded-lg border border-accent/50 bg-accent/10 text-accent" aria-hidden>▲</span>
            AI Threat Assistance
          </a>
          <nav className="flex flex-wrap gap-1" aria-label="Main">
            {NAV.map((n) => (
              <a key={n.key} href={target(n.key)} aria-current={route.page === n.key ? 'page' : undefined}
                className={`rounded-lg px-3 py-1.5 text-sm ${route.page === n.key ? 'bg-accent/15 text-accent' : 'text-slate-400 hover:text-slate-100'}`}>
                {n.label}
              </a>
            ))}
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-8">
        {route.page === 'overview' && <OverviewPage />}
        {route.page === 'upload' && <UploadPage onDone={(id) => go(`#/assessment/${id}`)} />}
        {route.page === 'assessment' && <AssessmentPage id={currentId} />}
        {route.page === 'ai' && <AiAnalysisPage id={currentId} />}
        {route.page === 'reports' && <ReportsPage />}
      </main>
      <footer className="mx-auto max-w-7xl px-4 pb-8 text-xs text-slate-500">
        Rule-based findings (architecture, STRIDE, risk, NVD) and AI-generated explanations are always shown separately. Results are leads for review, not proof of exploitability.
      </footer>
    </div>
  );
}
