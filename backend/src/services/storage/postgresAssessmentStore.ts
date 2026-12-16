import { AssessmentRecord, AssessmentRepository } from './types';
import { isValidId } from './assessmentStore';

interface QueryResult<T = Record<string, unknown>> { rows: T[]; rowCount: number | null }
interface PgPool {
  query<T = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<QueryResult<T>>;
  end(): Promise<void>;
}

const DEVICE_HASH = /^[0-9a-f]{64}$/;

/** PostgreSQL-backed, device-scoped assessment repository. Raw browser tokens are never stored. */
export class PostgresAssessmentStore implements AssessmentRepository {
  private readonly pool: PgPool;
  readonly ready: Promise<void>;

  constructor(databaseUrl: string, poolOverride?: PgPool) {
    if (poolOverride) {
      this.pool = poolOverride;
    } else {
      // Lazy load keeps local file-backed development/tests independent of PostgreSQL.
      // The pg package is installed for deployed environments through backend/package.json.
      const { Pool } = require('pg') as { Pool: new (options: Record<string, unknown>) => PgPool };
      this.pool = new Pool({
        connectionString: databaseUrl,
        max: 5,
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 10_000,
        statement_timeout: 15_000,
        application_name: 'ai-threat-assistance',
      });
    }
    this.ready = this.migrate();
  }

  private async migrate(): Promise<void> {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ata_schema_migrations (
        version TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE TABLE IF NOT EXISTS ata_assessments (
        id UUID PRIMARY KEY,
        device_hash CHAR(64) NOT NULL CHECK (device_hash ~ '^[0-9a-f]{64}$'),
        project_name TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
        threat_count INTEGER NOT NULL DEFAULT 0 CHECK (threat_count >= 0),
        vulnerability_count INTEGER NOT NULL DEFAULT 0 CHECK (vulnerability_count >= 0),
        risk_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
        assessment_data JSONB NOT NULL
      );
      CREATE INDEX IF NOT EXISTS ata_assessments_device_created_idx
        ON ata_assessments (device_hash, created_at DESC);
      CREATE INDEX IF NOT EXISTS ata_assessments_device_status_idx
        ON ata_assessments (device_hash, status);
      INSERT INTO ata_schema_migrations (version) VALUES ('001_anonymous_assessments')
        ON CONFLICT (version) DO NOTHING;
    `);
  }

  private assertDevice(deviceHash: string): void {
    if (!DEVICE_HASH.test(deviceHash)) throw new Error('Invalid anonymous device identity.');
  }

  async save(record: AssessmentRecord, deviceHash: string): Promise<void> {
    await this.ready;
    this.assertDevice(deviceHash);
    const unified = record.result?.unified;
    const threats = unified?.local.stride.threats.length ?? 0;
    const dependencies = unified?.vulnerability.assessment?.dependencies ?? [];
    const vulnerabilities = dependencies.reduce((count, dependency) => count + dependency.findings.length, 0);
    const risk = unified?.local.risk.summary.byBaselineCategory ?? {};
    const result = await this.pool.query(
      `INSERT INTO ata_assessments
        (id, device_hash, project_name, created_at, status, threat_count, vulnerability_count, risk_summary, assessment_data)
       VALUES ($1::uuid, $2, $3, $4::timestamptz, $5, $6, $7, $8::jsonb, $9::jsonb)
       ON CONFLICT (id) DO UPDATE SET
         project_name = EXCLUDED.project_name,
         created_at = EXCLUDED.created_at,
         status = EXCLUDED.status,
         threat_count = EXCLUDED.threat_count,
         vulnerability_count = EXCLUDED.vulnerability_count,
         risk_summary = EXCLUDED.risk_summary,
         assessment_data = EXCLUDED.assessment_data
       WHERE ata_assessments.device_hash = EXCLUDED.device_hash`,
      [record.id, deviceHash, record.projectName, record.createdAt, record.status, threats, vulnerabilities, JSON.stringify(risk), JSON.stringify(record)],
    );
    if (result.rowCount === 0) throw new Error('Assessment ownership conflict.');
  }

  async get(id: string, deviceHash: string): Promise<AssessmentRecord | null> {
    await this.ready;
    this.assertDevice(deviceHash);
    if (!isValidId(id)) return null;
    const result = await this.pool.query<{ assessment_data: AssessmentRecord | string }>(
      'SELECT assessment_data FROM ata_assessments WHERE id = $1::uuid AND device_hash = $2 LIMIT 1', [id, deviceHash],
    );
    if (!result.rows[0]) return null;
    const data = result.rows[0].assessment_data;
    return typeof data === 'string' ? JSON.parse(data) as AssessmentRecord : data;
  }

  async list(deviceHash: string): Promise<AssessmentRecord[]> {
    await this.ready;
    this.assertDevice(deviceHash);
    const result = await this.pool.query<{ assessment_data: AssessmentRecord | string }>(
      'SELECT assessment_data FROM ata_assessments WHERE device_hash = $1 ORDER BY created_at DESC', [deviceHash],
    );
    return result.rows.map((row) => typeof row.assessment_data === 'string' ? JSON.parse(row.assessment_data) as AssessmentRecord : row.assessment_data);
  }

  async delete(id: string, deviceHash: string): Promise<boolean> {
    await this.ready;
    this.assertDevice(deviceHash);
    if (!isValidId(id)) return false;
    const result = await this.pool.query('DELETE FROM ata_assessments WHERE id = $1::uuid AND device_hash = $2', [id, deviceHash]);
    return (result.rowCount ?? 0) > 0;
  }

  async clear(deviceHash: string): Promise<number> {
    await this.ready;
    this.assertDevice(deviceHash);
    const result = await this.pool.query('DELETE FROM ata_assessments WHERE device_hash = $1', [deviceHash]);
    return result.rowCount ?? 0;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
