import * as fs from 'fs';
import * as path from 'path';
import { createApp } from './app';
import { loadConfig } from './config';

/** Minimal .env loader (no dependency). Real environment variables win. */
function loadDotEnv(file: string): void {
  try {
    for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
      const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
      if (m && !line.trim().startsWith('#') && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  } catch { /* no .env */ }
}

loadDotEnv(path.resolve(__dirname, '..', '.env'));
const defaultStatic = path.resolve(__dirname, '..', '..', 'frontend', 'dist');
const config = loadConfig(process.env, { staticDir: process.env.STATIC_DIR ? path.resolve(process.env.STATIC_DIR) : fs.existsSync(defaultStatic) ? defaultStatic : null });
const { app, ctx } = createApp(config);

Promise.resolve(ctx.store.ready).then(() => {
  app.listen(config.port, config.host, () => {
    console.log(`AI Threat Assistance listening on http://${config.host}:${config.port}`);
    console.log(`History storage: ${config.databaseUrl ? 'PostgreSQL' : 'local JSON (development only)'} | NVD key: ${config.nvdApiKey ? 'configured' : 'not set (public rate limit)'} | AI: ${config.groqApiKey ? `configured (${config.aiModel})` : 'not configured (rule-based results only)'}`);
    if (config.staticDir) console.log(`Serving dashboard from ${config.staticDir}`);
  });
}).catch((error: unknown) => {
  console.error('[startup] Database initialization failed. Server not started:', error instanceof Error ? error.message : 'unknown error');
  process.exitCode = 1;
});
