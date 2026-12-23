import { useEffect, useState } from 'react';
import { Icon, IconName } from './components/Icon';
import { useHealth } from './lib/useHealth';
import { useAsync } from './lib/useAsync';
import { api } from './lib/api';
import { go, Route, useRoute } from './lib/useRoute';
import { Summary } from './types';
import { AiAnalysisPage } from './pages/AiAnalysisPage';
import { AssessmentPage } from './pages/AssessmentPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage } from './pages/ReportsPage';
import { UploadPage } from './pages/UploadPage';

const NAV: Array<{ key: Route['page']; label: string; icon: IconName }> = [
  { key: 'overview', label: 'Dashboard', icon: 'home' }, { key: 'upload', label: 'New Assessment', icon: 'play' }, { key: 'reports', label: 'Assessment History', icon: 'clock' },
  { key: 'assessment', label: 'Findings', icon: 'target' }, { key: 'ai', label: 'AI Analysis', icon: 'spark' },
];

export default function App() {
  const route = useRoute();
  const health = useHealth();
  const { data: config } = useAsync(() => api.config(), []);
  const [dbOk, setDbOk] = useState<boolean | null>(null);
  const [latest, setLatest] = useState<Summary | null>(null);
  useEffect(() => { api.list().then((l) => { setDbOk(true); setLatest(l.find((s) => s.status === 'completed') ?? null); }).catch(() => { setDbOk(false); setLatest(null); }); }, [route]);

  const target = (key: Route['page']): string => {
    if ((key === 'assessment' || key === 'ai') && latest) return `#/${key}/${latest.id}`;
    return key === 'overview' ? '#/' : `#/${key}`;
  };
  const currentId = route.page === 'assessment' || route.page === 'ai' ? route.id ?? latest?.id : undefined;

  const status: Array<[string, boolean | null, string, string]> = [
    ['API', health.online, 'Online', 'Offline'],
    ['Database', dbOk, 'Connected', 'Unavailable'],
    ['AI Engine', config ? config.aiConfigured : null, 'Configured', 'Not configured'],
  ];
  const dot = (ok: boolean | null) => (ok === null ? 'bg-slate-500' : ok ? 'bg-emerald-400' : 'bg-red-400');
  const operational = health.online === true && dbOk === true;

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[16rem_minmax(0,1fr)] 2xl:grid-cols-[19rem_minmax(0,1fr)]">
      <aside className="flex min-w-0 flex-col border-b border-ink-600/70 bg-gradient-to-b from-ink-900 via-ink-900 to-indigo-950/70 lg:sticky lg:top-0 lg:h-screen lg:overflow-y-auto lg:border-b-0 lg:border-r">
        <a href="#/" className="flex items-center gap-3 p-4 lg:border-b lg:border-ink-600/70 lg:py-6">
          <span className="relative text-accent"><Icon name="shield" className="h-10 w-10" /></span>
          <span><span className="block text-lg font-semibold text-white">AI Threat Assistance</span><span className="block text-xs text-slate-400">Cybersecurity Assessment Platform</span></span>
        </a>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col lg:gap-2 lg:py-4" aria-label="Main">
          {NAV.map((n) => (
            <a key={n.key} href={target(n.key)} aria-current={route.page === n.key ? 'page' : undefined}
              className={`flex shrink-0 items-center gap-4 rounded-lg px-4 py-2.5 text-sm font-medium ${route.page === n.key ? 'bg-gradient-to-r from-indigo-600 to-indigo-900/70 text-white' : 'text-slate-300 hover:bg-ink-700 hover:text-white'}`}>
              <Icon name={n.icon} />{n.label}
            </a>
          ))}
        </nav>
        <div className="m-4 mt-auto hidden rounded-xl border border-indigo-500/60 bg-indigo-950/40 p-4 lg:block">
          <div className="font-semibold text-white">Anonymous Mode</div>
          <p className="mt-1 text-sm text-slate-400">No sign-in required. Assessments are private to this browser.</p>
        </div>
      </aside>
      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center gap-x-8 gap-y-2 border-b border-ink-600/70 px-4 py-3 text-sm lg:px-6 lg:py-4">
          <span className={`flex items-center gap-2 rounded-lg border px-4 py-1.5 font-semibold ${operational ? 'border-emerald-500/60 bg-emerald-500/10 text-emerald-300' : 'border-amber-500/60 bg-amber-500/10 text-amber-300'}`}>
            <Icon name="shield" className="h-4 w-4" />{operational ? 'System Operational' : health.online === null || dbOk === null ? 'Checking system' : 'System Degraded'}
          </span>
          <span className="flex flex-wrap gap-x-8 gap-y-1 xl:ml-auto">
            {status.map(([name, ok, yes, no]) => <span key={name} className="flex items-center gap-2"><span className={`h-2 w-2 rounded-full ${dot(ok)}`} />{name}: {ok === null ? 'Checking' : ok ? yes : no}</span>)}
          </span>
          <span className="flex items-center gap-2 text-slate-300"><Icon name="clock" className="h-4 w-4" />{health.now.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</span>
        </header>
        <main className="w-full flex-1 p-4 lg:p-6">
          {route.page === 'overview' && <OverviewPage health={health} config={config} />}
        {route.page === 'upload' && <UploadPage onDone={(id) => go(`#/assessment/${id}`)} />}
        {route.page === 'assessment' && <AssessmentPage id={currentId} />}
        {route.page === 'ai' && <AiAnalysisPage id={currentId} />}
        {route.page === 'reports' && <ReportsPage />}
        </main>
        <footer className="px-4 pb-4 text-xs text-slate-500 lg:px-6">Rule-based findings and AI-generated explanations are shown separately. Results are leads for review, not proof of exploitability.</footer>
      </div>
    </div>
  );
}
