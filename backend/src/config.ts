import * as path from 'path';

export interface AppConfig {
  host: string;
  port: number;
  dataDir: string;
  databaseUrl: string | null;
  maxUploadBytes: number;
  maxExtractedBytes: number;
  maxEntryBytes: number;
  maxFiles: number;
  maxCompressionRatio: number;
  maxConcurrentAssessments: number;
  nvdApiKey: string | null;
  groqApiKey: string | null;
  aiModel: string;
  /** Directory with the built frontend, if it should be served by this server. */
  staticDir: string | null;
}

const int = (v: string | undefined, d: number): number => {
  const n = Number(v);
  return v !== undefined && v !== '' && Number.isFinite(n) && n > 0 ? Math.floor(n) : d;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env, overrides: Partial<AppConfig> = {}): AppConfig {
  return {
    host: env.HOST || '127.0.0.1',
    port: int(env.PORT, 3001),
    dataDir: path.resolve(env.DATA_DIR || './data'),
    databaseUrl: env.DATABASE_URL?.trim() || null,
    maxUploadBytes: int(env.MAX_UPLOAD_BYTES, 50 * 1024 * 1024),
    maxExtractedBytes: int(env.MAX_EXTRACTED_BYTES, 200 * 1024 * 1024),
    maxEntryBytes: int(env.MAX_ENTRY_BYTES, 25 * 1024 * 1024),
    maxFiles: int(env.MAX_FILES, 10000),
    maxCompressionRatio: int(env.MAX_COMPRESSION_RATIO, 100),
    maxConcurrentAssessments: int(env.MAX_CONCURRENT, 2),
    nvdApiKey: env.NVD_API_KEY?.trim() || null,
    groqApiKey: env.GROQ_API_KEY?.trim() || null,
    aiModel: env.AI_MODEL?.trim() || 'llama-3.3-70b-versatile',
    staticDir: env.STATIC_DIR ? path.resolve(env.STATIC_DIR) : null,
    ...overrides,
  };
}
