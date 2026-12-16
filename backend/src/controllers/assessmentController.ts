import * as fs from 'fs';
import * as path from 'path';
import { Request, Response, NextFunction } from 'express';
import { AppContext } from '../app';
import { runPipeline } from '../services/analysis/pipeline';
import { buildOdt } from '../services/reports/odtReport';
import { isValidId, summarize } from '../services/storage/assessmentStore';
import { AssessmentRecord } from '../services/storage/types';
import { receiveUpload } from '../services/upload/uploadHandler';

const owner = (res: Response): string => String(res.locals.anonymousDeviceHash || '');

export function createController(ctx: AppContext) {
  const { config, store, deps } = ctx;
  let running = 0;

  const create = async (req: Request, res: Response, next: NextFunction) => {
    if (running >= config.maxConcurrentAssessments) {
      res.status(503).json({ error: 'The server is busy with other assessments. Try again shortly.' });
      return;
    }
    running++;
    let released = false;
    const release = () => { if (!released) { released = true; running--; } };
    try {
      const deviceHash = owner(res);
      const uploadDir = path.join(config.dataDir, 'uploads');
      await fs.promises.mkdir(uploadDir, { recursive: true, mode: 0o700 });
      const up = await receiveUpload(req, uploadDir, config.maxUploadBytes);
      const record: AssessmentRecord = {
        id: up.id, projectName: up.originalName.replace(/\.zip$/i, '') || 'project', uploadedFilename: up.originalName,
        createdAt: new Date().toISOString(), status: 'queued', options: up.options,
        stages: (['upload', 'extraction', 'analysis', 'nvd', 'ai'] as const).map((name) => ({ name, state: 'pending' as const })),
      };
      await store.save(record, deviceHash);
      res.status(202).json({ id: record.id });
      void runPipeline(record, up.zipPath, config, store, deviceHash, deps).finally(release);
    } catch (e) {
      release();
      next(e);
    }
  };

  const list = async (_req: Request, res: Response) => {
    res.json((await store.list(owner(res))).map(summarize));
  };

  const get = async (req: Request, res: Response) => {
    const rec = await store.get(String(req.params.id), owner(res));
    if (!rec) { res.status(404).json({ error: 'Assessment not found.' }); return; }
    res.json(rec);
  };

  const remove = async (req: Request, res: Response) => {
    const id = String(req.params.id);
    const deviceHash = owner(res);
    const rec = await store.get(id, deviceHash);
    if (!rec) { res.status(404).json({ error: 'Assessment not found.' }); return; }
    if (rec.status === 'running' || rec.status === 'queued') { res.status(409).json({ error: 'The assessment is still running.' }); return; }
    await store.delete(id, deviceHash);
    res.status(204).end();
  };

  const clear = async (_req: Request, res: Response) => {
    const deviceHash = owner(res);
    const records = await store.list(deviceHash);
    if (records.some((record) => record.status === 'queued' || record.status === 'running')) {
      res.status(409).json({ error: 'Wait for this browser’s active assessments to finish before clearing history.' });
      return;
    }
    const deleted = await store.clear(deviceHash);
    res.json({ deleted });
  };

  const report = async (req: Request, res: Response) => {
    const id = String(req.params.id);
    const rec = isValidId(id) ? await store.get(id, owner(res)) : null;
    if (!rec) { res.status(404).json({ error: 'Assessment not found.' }); return; }
    if (rec.status !== 'completed' || !rec.result) { res.status(409).json({ error: 'The assessment has no completed results yet.' }); return; }
    const safeName = rec.projectName.replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 60) || 'project';
    res.setHeader('Content-Type', 'application/vnd.oasis.opendocument.text');
    res.setHeader('Content-Disposition', `attachment; filename="security-assessment-${safeName}.odt"`);
    res.send(buildOdt(rec));
  };

  const stats = async (_req: Request, res: Response) => {
    const records = await store.list(owner(res));
    const all = records.filter((r) => r.status === 'completed' && r.result).map(summarize);
    const sum = (f: (c: NonNullable<ReturnType<typeof summarize>['counts']>) => number) => all.reduce((a, s) => a + (s.counts ? f(s.counts) : 0), 0);
    res.json({
      assessments: { total: records.length, completed: all.length },
      threats: sum((c) => c.threats),
      cve: { affected: sum((c) => c.affected), possible: sum((c) => c.possible), critical: sum((c) => c.criticalCve) },
      risk: { Critical: sum((c) => c.risk.Critical ?? 0), High: sum((c) => c.risk.High ?? 0), Medium: sum((c) => c.risk.Medium ?? 0), Low: sum((c) => c.risk.Low ?? 0) },
      recent: all.slice(0, 8),
    });
  };

  return { create, list, get, remove, clear, report, stats };
}
