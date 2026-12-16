import * as fs from 'fs';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { KeyValueStore } from '../../engine';
import { AssessmentRecord, AssessmentSummary, AssessmentRepository } from './types';

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DEVICE_HASH = /^[0-9a-f]{64}$/;
export const isValidId = (id: string): boolean => ID.test(id);

/**
 * Retry only transient filesystem errors commonly returned on Windows when
 * antivirus/indexing software or a short-lived reader temporarily holds a file.
 * Never delete the destination before rename: doing so would lose the last
 * valid assessment if the subsequent rename also failed.
 */
async function renameWithRetry(source: string, destination: string): Promise<void> {
  const retryable = new Set(['EPERM', 'EACCES', 'EBUSY']);
  const delaysMs = [40, 80, 160, 320, 640, 1000];
  let lastError: NodeJS.ErrnoException | undefined;

  for (let attempt = 0; attempt <= delaysMs.length; attempt++) {
    try {
      await fs.promises.rename(source, destination);
      return;
    } catch (error) {
      const err = error as NodeJS.ErrnoException;
      lastError = err;
      if (!err.code || !retryable.has(err.code) || attempt === delaysMs.length) {
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, delaysMs[attempt]));
    }
  }

  throw lastError ?? new Error('Could not persist assessment record.');
}

/** Development-only JSON store, partitioned by device hash. Holds results, never uploaded source code. */
export class AssessmentStore implements AssessmentRepository {
  private readonly dir: string;
  /** Serialize writes to the same assessment within this server process. */
  private readonly writeQueues = new Map<string, Promise<void>>();

  constructor(dataDir: string) {
    this.dir = path.join(dataDir, 'assessments');
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
  }

  private ownerDir(deviceHash: string): string {
    if (!DEVICE_HASH.test(deviceHash)) throw new Error('Invalid anonymous device identity.');
    return path.join(this.dir, deviceHash);
  }

  private file(id: string, deviceHash: string): string {
    if (!isValidId(id)) throw new Error('Invalid assessment id.');
    return path.join(this.ownerDir(deviceHash), `${id}.json`);
  }

  async save(record: AssessmentRecord, deviceHash: string): Promise<void> {
    const destination = this.file(record.id, deviceHash);
    await fs.promises.mkdir(path.dirname(destination), { recursive: true, mode: 0o700 });
    const queueKey = `${deviceHash}:${record.id}`;
    const previous = this.writeQueues.get(queueKey) ?? Promise.resolve();

    // A failed earlier write must not permanently block later updates.
    const current = previous
      .catch(() => undefined)
      .then(async () => {
        const temporary = `${destination}.${process.pid}.${randomUUID()}.tmp`;
        try {
          // wx prevents accidental reuse/collision with another temporary file.
          await fs.promises.writeFile(temporary, JSON.stringify(record), {
            encoding: 'utf8',
            flag: 'wx',
            mode: 0o600,
          });
          await renameWithRetry(temporary, destination);
        } finally {
          // After a successful rename the temp path no longer exists.
          // On failure, remove only this write's uniquely named temp file.
          try {
            await fs.promises.unlink(temporary);
          } catch (error) {
            const code = (error as NodeJS.ErrnoException).code;
            if (code !== 'ENOENT') {
              // Preserve the original write/rename error; temp cleanup is best effort.
            }
          }
        }
      });

    this.writeQueues.set(queueKey, current);
    try {
      await current;
    } finally {
      if (this.writeQueues.get(queueKey) === current) {
        this.writeQueues.delete(queueKey);
      }
    }
  }

  async get(id: string, deviceHash: string): Promise<AssessmentRecord | null> {
    if (!isValidId(id) || !DEVICE_HASH.test(deviceHash)) return null;
    try {
      return JSON.parse(await fs.promises.readFile(this.file(id, deviceHash), 'utf8')) as AssessmentRecord;
    } catch {
      return null;
    }
  }

  async delete(id: string, deviceHash: string): Promise<boolean> {
    if (!isValidId(id) || !DEVICE_HASH.test(deviceHash)) return false;
    try {
      await fs.promises.unlink(this.file(id, deviceHash));
      return true;
    } catch {
      return false;
    }
  }

  async list(deviceHash: string): Promise<AssessmentRecord[]> {
    if (!DEVICE_HASH.test(deviceHash)) return [];
    const dir = this.ownerDir(deviceHash);
    let names: string[];
    try { names = (await fs.promises.readdir(dir)).filter((n) => n.endsWith('.json')); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []; throw error; }
    const out: AssessmentRecord[] = [];
    for (const n of names) {
      const r = await this.get(n.slice(0, -5), deviceHash);
      if (r) out.push(r);
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async clear(deviceHash: string): Promise<number> {
    if (!DEVICE_HASH.test(deviceHash)) return 0;
    const dir = this.ownerDir(deviceHash);
    try {
      const names = (await fs.promises.readdir(dir)).filter((n) => n.endsWith('.json'));
      await Promise.all(names.map((name) => fs.promises.unlink(path.join(dir, name))));
      return names.length;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return 0;
      throw error;
    }
  }
}

export function summarize(r: AssessmentRecord): AssessmentSummary {
  const s: AssessmentSummary = { id: r.id, projectName: r.projectName, createdAt: r.createdAt, status: r.status, options: r.options };
  if (r.result) {
    const u = r.result.unified;
    const findings = (u.vulnerability.assessment?.dependencies ?? []).flatMap((d) => d.findings);
    const affected = findings.filter((f) => f.classification === 'AFFECTED').length;
    s.counts = {
      threats: u.local.stride.threats.length,
      affected,
      possible: findings.length - affected,
      criticalCve: findings.filter((f) => (f.cvss?.severity ?? '').toUpperCase() === 'CRITICAL').length,
      risk: { ...u.local.risk.summary.byBaselineCategory },
    };
    s.nvdStatus = u.vulnerability.status;
    s.aiStatus = r.result.ai.status;
  }
  return s;
}

/** Memento-style key/value store persisted to one JSON file; backs the NVD response cache (public CVE data only). */
export class FileKeyValueStore implements KeyValueStore {
  private data: Record<string, unknown> = {};

  constructor(private readonly file: string) {
    try {
      this.data = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      this.data = {};
    }
  }

  get<T>(key: string): T | undefined {
    return this.data[key] as T | undefined;
  }

  update(key: string, value: unknown): void {
    if (value === undefined) delete this.data[key];
    else this.data[key] = value;
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      const tmp = `${this.file}.${process.pid}.${randomUUID()}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.data), { flag: 'wx', mode: 0o600 });
      // Cache is best-effort. Assessment records use the async, retrying store above.
      try {
        fs.renameSync(tmp, this.file);
      } catch {
        try { fs.unlinkSync(tmp); } catch { /* best effort */ }
      }
    } catch {
      /* the cache is best-effort */
    }
  }
}
