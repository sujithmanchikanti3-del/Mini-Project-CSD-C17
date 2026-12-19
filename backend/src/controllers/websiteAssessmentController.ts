import { Request, Response, NextFunction } from 'express';
import { AppContext } from '../app';
import { runUrlPipeline } from '../services/analysis/urlPipeline';
import { AssessmentRecord } from '../services/storage/types';
import { validateWebsiteUrl } from '../services/website/urlAcquisition';

const owner = (res: Response): string => String(res.locals.anonymousDeviceHash || '');

export function createWebsiteAssessmentController(ctx: AppContext) {
  const { config, store, deps } = ctx;
  let running = 0;
  return async (req: Request, res: Response, next: NextFunction) => {
    if (running >= config.maxConcurrentAssessments) {
      res.status(503).json({ error: 'The server is busy with other assessments. Try again shortly.' });
      return;
    }
    try {
      if (typeof req.body?.url !== 'string' || req.body.url.length > 2048) {
        res.status(400).json({ error: 'Provide a valid application URL (maximum 2048 characters).' });
        return;
      }
      const url = validateWebsiteUrl(req.body.url);
      const id = require('node:crypto').randomUUID() as string;
      const useNvd = req.body.useNvd === true;
      const useAi = req.body.useAi === true;
      const record: AssessmentRecord = {
        id, projectName: `Website - ${url.hostname}`, uploadedFilename: url.origin,
        sourceType: 'url', sourceUrl: url.origin,
        createdAt: new Date().toISOString(), status: 'queued',
        options: { useNvd, useAi },
        stages: (['upload', 'extraction', 'analysis', 'nvd', 'ai'] as const).map((name) => ({ name, state: 'pending' as const })),
      };
      await store.save(record, owner(res));
      running++;
      res.status(202).json({ id });
      void runUrlPipeline(record, url.toString(), config, store, owner(res), deps)
        .finally(() => { running = Math.max(0, running - 1); });
    } catch (error) {
      if (error instanceof Error && /valid application URL|Only HTTP|Local and internal|Private or reserved|standard ports|usernames or passwords/.test(error.message)) {
        res.status(400).json({ error: error.message });
        return;
      }
      next(error);
    }
  };
}
