import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import {
  analyzeProject, assembleUnifiedAssessment, hasQueryableDependencies, KeyValueStore, NvdCache, NvdClient,
  runVulnerabilityStage, WorkspaceScanError,
} from '../../engine';
import { AppConfig } from '../../config';
import { analyzeWithAi, skippedAnalysis } from '../ai/aiService';
import { AiClient } from '../ai/types';
import { AssessmentRepository, AssessmentRecord, StageName, StageState } from '../storage/types';
import { acquireWebsiteSnapshot } from '../website/urlAcquisition';
import { scrub } from './pipeline';

export interface UrlPipelineDeps {
  aiClient: AiClient | null;
  nvdCacheStore: KeyValueStore;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

export async function runUrlPipeline(
  record: AssessmentRecord, sourceUrl: string, config: AppConfig,
  store: AssessmentRepository, deviceHash: string, deps: UrlPipelineDeps,
): Promise<void> {
  const workDir = path.join(config.dataDir, 'tmp', record.id);
  const stage = async (name: StageName, state: StageState, detail?: string) => {
    const item = record.stages.find((s) => s.name === name);
    if (item) { item.state = state; if (detail !== undefined) item.detail = detail; }
    await store.save(record, deviceHash);
  };
  record.status = 'running';
  try {
    await fs.mkdir(path.dirname(workDir), { recursive: true, mode: 0o700 });
    await stage('upload', 'done', 'Application URL received');
    await stage('extraction', 'running', 'Retrieving public website snapshot');
    const snapshot = await acquireWebsiteSnapshot(sourceUrl, workDir);
    record.extraction = { fileCount: snapshot.fileCount, totalBytes: snapshot.totalBytes, skipped: [] };
    await stage('extraction', 'done', `${snapshot.fileCount} public resources inspected`);

    await stage('analysis', 'running');
    const local = await analyzeProject(workDir, record.projectName);
    local.scan.warnings.push(
      'URL assessment is limited to publicly accessible website resources; server-side source code and private routes are not available from a URL.',
      ...snapshot.warnings,
    );
    await stage('analysis', 'done', `${local.stride.threats.length} candidate threats`);

    let vulnStage;
    if (!record.options.useNvd) {
      vulnStage = await runVulnerabilityStage(local.technology, record.projectName, null, 'NVD lookup was not requested for this assessment.');
      await stage('nvd', 'skipped', 'not requested');
    } else if (!hasQueryableDependencies(local.technology)) {
      vulnStage = await runVulnerabilityStage(local.technology, record.projectName, null, 'No supported dependency manifests or curated CPE mappings were available in the website snapshot.');
      await stage('nvd', 'skipped', 'no supported dependencies found');
    } else {
      await stage('nvd', 'running');
      vulnStage = await runVulnerabilityStage(local.technology, record.projectName, {
        client: new NvdClient({ apiKey: config.nvdApiKey, fetchImpl: deps.fetchImpl, sleep: deps.sleep, now: deps.now }),
        cache: new NvdCache(deps.nvdCacheStore),
      });
      await stage('nvd', vulnStage.status === 'completed' ? 'done' : 'failed', vulnStage.status === 'completed' ? undefined : vulnStage.reason);
    }

    const unified = scrub(assembleUnifiedAssessment(local, vulnStage), [workDir, config.dataDir]);
    let ai;
    if (!record.options.useAi) {
      ai = skippedAnalysis('AI explanations were not requested for this assessment.');
      await stage('ai', 'skipped', 'not requested');
    } else {
      await stage('ai', 'running');
      ai = await analyzeWithAi(unified, deps.aiClient);
      await stage('ai', ai.status === 'completed' ? 'done' : ai.status === 'skipped' ? 'skipped' : 'failed', ai.status === 'completed' ? undefined : ai.reason);
    }
    record.result = { unified, ai };
    record.status = 'completed';
  } catch (error) {
    record.status = 'failed';
    const running = record.stages.find((s) => s.state === 'running');
    record.error = error instanceof Error ? error.message.slice(0, 500) : 'Website assessment failed.';
    if (running) running.state = 'failed';
    if (error instanceof WorkspaceScanError) console.warn('[website-assessment] workspace scan issue:', error.message);
  } finally {
    await fs.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
    record.finishedAt = new Date().toISOString();
    await store.save(record, deviceHash).catch(() => undefined);
  }
}
