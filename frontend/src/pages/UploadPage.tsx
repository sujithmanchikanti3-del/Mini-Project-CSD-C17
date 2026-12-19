import { DragEvent, useEffect, useRef, useState } from 'react';
import { Notice, Panel, StageList } from '../components/ui';
import { api, fmtBytes } from '../lib/api';
import { useAsync } from '../lib/useAsync';
import { AssessmentRecord } from '../types';

export function UploadPage({ onDone }: { onDone: (id: string) => void }) {
  const { data: cfg } = useAsync(() => api.config(), []);
  const [file, setFile] = useState<File | null>(null);
  const [inputMode, setInputMode] = useState<'zip' | 'url'>('zip');
  const [applicationUrl, setApplicationUrl] = useState('');
  const [useNvd, setUseNvd] = useState(false);
  const [useAi, setUseAi] = useState(false);
  const [drag, setDrag] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [rec, setRec] = useState<AssessmentRecord | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const timer = useRef<number | null>(null);
  useEffect(() => () => { if (timer.current) window.clearTimeout(timer.current); }, []);

  const choose = (f: File | undefined | null) => {
    setError(null);
    if (!f) return;
    if (!/\.zip$/i.test(f.name)) return setError('Only .zip files are accepted.');
    if (cfg && f.size > cfg.limits.maxUploadBytes) return setError(`That file is ${fmtBytes(f.size)}; the limit is ${fmtBytes(cfg.limits.maxUploadBytes)}.`);
    if (f.size === 0) return setError('The file is empty.');
    setFile(f);
  };
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); choose(e.dataTransfer.files[0]); };

  const poll = (id: string) => {
    api.get(id).then((r) => {
      setRec(r);
      if (r.status === 'completed') return onDone(id);
      if (r.status === 'failed') { setBusy(false); return setError(r.error ?? 'The assessment failed.'); }
      timer.current = window.setTimeout(() => poll(id), 700);
    }).catch((e: unknown) => { setBusy(false); setError(e instanceof Error ? e.message : 'Lost connection to the server.'); });
  };

  const start = async () => {
    if (inputMode === 'zip' && !file) return;
    if (inputMode === 'url' && !applicationUrl.trim()) return setError('Enter an application URL.');
    setBusy(true); setError(null); setRec(null);
    try {
      const id = inputMode === 'zip'
        ? await api.start(file as File, useNvd, useAi && !!cfg?.aiConfigured)
        : await api.startUrl(applicationUrl.trim(), useNvd, useAi && !!cfg?.aiConfigured);
      poll(id);
    }
    catch (e) { setBusy(false); setError(e instanceof Error ? e.message : 'Upload failed.'); }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold text-accent">Analyze an application</h1>
        <p className="text-sm text-slate-400">Choose a project ZIP or provide a publicly accessible application URL. Both use the existing assessment, AI, report and history workflow.</p>
      </div>
      <div className="flex gap-2 rounded-xl border border-ink-600 bg-ink-800/60 p-2">
        <button type="button" className={`btn flex-1 ${inputMode === 'zip' ? 'btn-primary' : 'btn-ghost'}`} onClick={() => { setInputMode('zip'); setError(null); }} disabled={busy}>ZIP file</button>
        <button type="button" className={`btn flex-1 ${inputMode === 'url' ? 'btn-primary' : 'btn-ghost'}`} onClick={() => { setInputMode('url'); setError(null); }} disabled={busy}>Application URL</button>
      </div>
      {inputMode === 'url' && (
        <div className="rounded-2xl border border-ink-600 bg-ink-800/60 p-5">
          <label htmlFor="application-url" className="mb-2 block text-sm font-medium text-slate-200">Application URL</label>
          <input id="application-url" type="url" value={applicationUrl} onChange={(e) => setApplicationUrl(e.target.value)}
            placeholder="https://your-application.com" disabled={busy}
            className="w-full rounded-lg border border-ink-600 bg-ink-950 px-3 py-3 text-slate-100 outline-none focus:border-accent" />
          <p className="mt-2 text-xs text-slate-500">Only publicly accessible HTTP/HTTPS websites are supported. This checks the public website snapshot, not private server-side source code.</p>
        </div>
      )}

      {inputMode === 'zip' && <div onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
        className={`rounded-2xl border-2 border-dashed p-10 text-center transition ${drag ? 'border-accent bg-accent/10' : 'border-ink-600 bg-ink-800/60'}`}>
        <input ref={input} type="file" accept=".zip,application/zip" className="hidden" onChange={(e) => choose(e.target.files?.[0])} aria-label="Choose project ZIP" />
        {file ? (
          <div>
            <div className="text-lg font-medium text-slate-100">{file.name}</div>
            <div className="text-sm text-slate-400">{fmtBytes(file.size)}</div>
          </div>
        ) : (
          <div className="text-slate-300">Drag and drop a project <span className="font-semibold">.zip</span> here</div>
        )}
        <button className="btn btn-ghost mt-4" onClick={() => input.current?.click()} disabled={busy}>Browse files</button>
        {cfg && <div className="mt-3 text-xs text-slate-500">Limit {fmtBytes(cfg.limits.maxUploadBytes)} upload · {fmtBytes(cfg.limits.maxExtractedBytes)} extracted · {cfg.limits.maxFiles.toLocaleString()} files. node_modules and .git are ignored.</div>}
      </div>}

      <Panel title="External services (both are opt-in, per assessment)">
        <div className="space-y-4 text-sm">
          <label className="flex gap-3">
            <input type="checkbox" className="mt-1 accent-cyan-400" checked={useNvd} onChange={(e) => setUseNvd(e.target.checked)} disabled={busy} />
            <span>
              <span className="font-medium text-slate-100">Look up vulnerabilities in NVD</span>
              <span className="block text-slate-400">Sends only CPE product names of recognised dependencies (for example <code className="font-mono">lodash:lodash</code>) to services.nvd.nist.gov. Dependency versions and source code are not sent. {cfg?.nvdKeyConfigured ? 'A server-side NVD API key is configured.' : 'No NVD key: public rate limit (5 requests / 30 s), so large projects take longer.'}</span>
            </span>
          </label>
          <label className="flex gap-3">
            <input type="checkbox" className="mt-1 accent-violet-400" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} disabled={busy || !cfg?.aiConfigured} />
            <span>
              <span className="font-medium text-slate-100">Add AI explanations and recommendations {cfg?.aiModel && <span className="text-xs text-ai">({cfg.aiModel})</span>}</span>
              <span className="block text-slate-400">
                {cfg?.aiConfigured
                  ? 'Sends a structured summary of the findings (threat titles and descriptions, dependency names and versions with CVEs, CVSS scores) to the AI provider. Never source code, file names, paths or the project name.'
                  : 'Not available: no AI key is configured on the server (set GROQ_API_KEY). Rule-based results work without it.'}
              </span>
            </span>
          </label>
        </div>
      </Panel>

      {error && <Notice tone="error">{error}</Notice>}
      <button className="btn btn-primary w-full py-3" onClick={start} disabled={(inputMode === 'zip' ? !file : !applicationUrl.trim()) || busy}>{busy ? 'Assessment running…' : 'Start assessment'}</button>

      {rec && <Panel title="Progress"><StageList stages={rec.stages} /></Panel>}
    </div>
  );
}
