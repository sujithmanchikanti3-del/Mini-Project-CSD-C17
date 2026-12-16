import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  analyzeProject, assembleUnifiedAssessment, hasQueryableDependencies, KeyValueStore, NvdCache, NvdClient,
  runVulnerabilityStage, UnifiedAssessment, WorkspaceScanError,
} from '../../engine';
import { AppConfig } from '../../config';
import { analyzeWithAi, skippedAnalysis } from '../ai/aiService';
import { AiClient } from '../ai/types';
import { extractZip, ExtractionError } from '../extraction/zipExtractor';
import { AssessmentRepository, AssessmentRecord, StageName, StageState } from '../storage/types';

export interface PipelineDeps {
  aiClient: AiClient | null;
  nvdCacheStore: KeyValueStore;
  /** Test hooks. */
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

/**
 * Upload -> extraction -> analysis -> NVD -> AI. Reuses the engine unchanged:
 *   analyzeProject (offline STRIDE + risk) -> runVulnerabilityStage (opt-in NVD) -> assembleUnifiedAssessment -> AI explanations.
 * Uploaded files are never executed; the temporary extraction directory and the uploaded zip are always deleted.
 */
export async function runPipeline(record: AssessmentRecord, zipPath: string, config: AppConfig, store: AssessmentRepository, deviceHash: string, deps: PipelineDeps): Promise<void> {
  const tmpRoot = path.join(config.dataDir, 'tmp');
  await fs.promises.mkdir(tmpRoot, { recursive: true, mode: 0o700 });
  const workDir = path.join(tmpRoot, record.id);

  const stage = async (name: StageName, state: StageState, detail?: string) => {
    const s = record.stages.find((x) => x.name === name);
    if (s) { s.state = state; if (detail !== undefined) s.detail = detail; else delete s.detail; }
    await store.save(record, deviceHash);
  };

  record.status = 'running';
  try {
    await stage('upload', 'done');

    await stage('extraction', 'running');
    const extracted = await extractZip(zipPath, workDir, {
      maxFiles: config.maxFiles, maxEntryBytes: config.maxEntryBytes, maxTotalBytes: config.maxExtractedBytes, maxCompressionRatio: config.maxCompressionRatio,
    });
    record.extraction = { fileCount: extracted.fileCount, totalBytes: extracted.totalBytes, skipped: extracted.skipped };
    await stage('extraction', 'done', `${extracted.fileCount} files`);

    await stage('analysis', 'running');
    const local = await analyzeProject(extracted.projectRoot, record.projectName);
    await stage('analysis', 'done', `${local.stride.threats.length} candidate threats`);

    let vulnStage;
    if (!record.options.useNvd) {
      vulnStage = await runVulnerabilityStage(local.technology, record.projectName, null, 'NVD lookup was not requested for this assessment.');
      await stage('nvd', 'skipped', 'not requested');
    } else if (!hasQueryableDependencies(local.technology)) {
      vulnStage = await runVulnerabilityStage(local.technology, record.projectName, null, 'No dependency has a supported ecosystem and a curated CPE mapping, so NVD was not contacted.');
      await stage('nvd', 'skipped', 'nothing to look up');
    } else {
      await stage('nvd', 'running');
      vulnStage = await runVulnerabilityStage(local.technology, record.projectName, {
        client: new NvdClient({ apiKey: config.nvdApiKey, fetchImpl: deps.fetchImpl, sleep: deps.sleep, now: deps.now }),
        cache: new NvdCache(deps.nvdCacheStore),
      });
      await stage('nvd', vulnStage.status === 'completed' ? 'done' : 'failed', vulnStage.status === 'completed' ? undefined : vulnStage.reason);
    }

    const unified = scrub(assembleUnifiedAssessment(local, vulnStage), [workDir, extracted.projectRoot, config.dataDir]);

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
    if (error instanceof ExtractionError || error instanceof WorkspaceScanError) record.error = scrubText(error.message, [workDir, config.dataDir]);
    else { record.error = 'The assessment failed unexpectedly. Check the server log.'; console.error('[assessment] unexpected failure:', error instanceof Error ? error.message : 'unknown'); }
    if (running) running.state = 'failed';
  } finally {
    // Delete uploaded material BEFORE publishing the final status, so 'completed'/'failed' always means the files are gone.
    await fs.promises.rm(workDir, { recursive: true, force: true }).catch(() => undefined);
    await fs.promises.rm(zipPath, { force: true }).catch(() => undefined);
    record.finishedAt = new Date().toISOString();
    await store.save(record, deviceHash).catch(() => undefined);
  }
}

function scrubText(text: string, roots: string[]): string {
  let out = text;
  for (const r of [...roots, os.tmpdir()].sort((a, b) => b.length - a.length)) if (r) out = out.split(r).join('<project>');
  return out;
}

/** Remove absolute paths and bulky file listings before anything is stored or returned. */
export function scrub(unified: UnifiedAssessment, roots: string[]): UnifiedAssessment {
  let json = JSON.stringify(unified);
  for (const r of [...roots, os.tmpdir()].filter(Boolean).sort((a, b) => b.length - a.length)) {
    json = json.split(JSON.stringify(r).slice(1, -1)).join('<project>');
  }
  const out = JSON.parse(json) as UnifiedAssessment;
  out.local.scan.workspacePath = '[uploaded project]';
  out.local.scan.files = [];
  out.local.scan.directories = [];
  return out;
}
