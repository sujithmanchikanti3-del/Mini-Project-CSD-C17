import * as fs from 'fs';
import * as path from 'path';
import express from 'express';
import { AppConfig } from './config';
import { createController } from './controllers/assessmentController';
import { createAssessmentRoutes } from './routes/assessmentRoutes';
import { createWebsiteAssessmentRoutes } from './routes/websiteAssessmentRoutes';
import { errorHandler, securityHeaders } from './middleware/security';
import { PipelineDeps } from './services/analysis/pipeline';
import { GroqClient } from './services/ai/groqClient';
import { AiClient } from './services/ai/types';
import { AssessmentStore, FileKeyValueStore } from './services/storage/assessmentStore';
import { PostgresAssessmentStore } from './services/storage/postgresAssessmentStore';
import { AssessmentRepository } from './services/storage/types';

export interface AppContext {
  config: AppConfig;
  store: AssessmentRepository;
  deps: PipelineDeps;
}

export interface AppOverrides {
  aiClient?: AiClient | null;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  store?: AssessmentRepository;
  now?: () => number;
}

export function createApp(config: AppConfig, overrides: AppOverrides = {}): { app: express.Express; ctx: AppContext } {
  fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  const store = overrides.store ?? (config.databaseUrl
    ? new PostgresAssessmentStore(config.databaseUrl)
    : new AssessmentStore(config.dataDir));
  const aiClient =
  overrides.aiClient !== undefined
    ? overrides.aiClient
    : config.groqApiKey
      ? new GroqClient(config.groqApiKey, config.aiModel)
      : null;
  const ctx: AppContext = {
    config, store,
    deps: { aiClient, nvdCacheStore: new FileKeyValueStore(path.join(config.dataDir, 'nvd-cache.json')), fetchImpl: overrides.fetchImpl, sleep: overrides.sleep, now: overrides.now },
  };
  const c = createController(ctx);

  const app = express();
  app.disable('x-powered-by');
  app.use(securityHeaders);
  // URL assessment submits a small JSON body; keep the parser limit deliberately low.
  app.use(express.json({ limit: '4kb' }));

  app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));
  app.get('/api/config', (_req, res) =>
    res.json({
      limits: { maxUploadBytes: config.maxUploadBytes, maxExtractedBytes: config.maxExtractedBytes, maxFiles: config.maxFiles },
      // Booleans only: keys are never returned.
      nvdKeyConfigured: config.nvdApiKey !== null,
      aiConfigured: aiClient !== null,
      aiModel: aiClient ? aiClient.model : null,
    }));
  app.use('/api', createAssessmentRoutes(c));
  app.use('/api', createWebsiteAssessmentRoutes(ctx));
  app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found.' }));

  if (config.staticDir && fs.existsSync(config.staticDir)) {
    app.use(express.static(config.staticDir, { index: 'index.html' }));
    app.get(/^\/(?!api\/).*/, (_req, res) => res.sendFile(path.join(config.staticDir as string, 'index.html')));
  }
  app.use(errorHandler);
  return { app, ctx };
}
