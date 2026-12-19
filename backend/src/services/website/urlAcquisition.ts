import * as dns from 'node:dns/promises';
import * as net from 'node:net';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';

export interface WebsiteSnapshot {
  fileCount: number;
  totalBytes: number;
  warnings: string[];
  finalUrl: string;
}

const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_ASSET_BYTES = 1 * 1024 * 1024;
const MAX_ASSETS = 20;
const TIMEOUT_MS = 12_000;

function isPrivateAddress(address: string): boolean {
  if (net.isIPv4(address)) {
    const p = address.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) || p[0] >= 224;
  }
  if (net.isIPv6(address)) {
    const a = address.toLowerCase();
    return a === '::1' || a === '::' || a.startsWith('fc') ||
      a.startsWith('fd') || a.startsWith('fe80:') || a.startsWith('::ffff:');
  }
  return true;
}

export function validateWebsiteUrl(input: string): URL {
  let url: URL;
  try { url = new URL(input); } catch { throw new Error('Enter a valid application URL.'); }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Only HTTP and HTTPS URLs are supported.');
  if (url.username || url.password) throw new Error('URLs containing usernames or passwords are not accepted.');
  if (url.port && !['80', '443'].includes(url.port)) throw new Error('Only standard HTTP/HTTPS ports are accepted.');
  if (url.hostname === 'localhost' || url.hostname.endsWith('.localhost') || url.hostname.endsWith('.local')) {
    throw new Error('Local and internal destinations are not allowed.');
  }
  return url;
}

async function assertPublicHost(url: URL): Promise<void> {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (isPrivateAddress(host)) throw new Error('Private or reserved IP destinations are not allowed.');
    return;
  }
  const records = await dns.lookup(host, { all: true, verbatim: true });
  if (!records.length || records.some((r) => isPrivateAddress(r.address))) {
    throw new Error('The hostname resolves to a private or reserved address.');
  }
}

async function readLimited(response: Response, limit: number): Promise<Buffer> {
  const declared = Number(response.headers.get('content-length') || 0);
  if (declared > limit) throw new Error('The website response exceeded the download limit.');
  const reader = response.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) { await reader.cancel(); throw new Error('The website response exceeded the download limit.'); }
      chunks.push(Buffer.from(value));
    }
  } finally { reader.releaseLock(); }
  return Buffer.concat(chunks);
}

async function safeFetch(input: URL): Promise<{ response: Response; url: URL }> {
  let current = new URL(input);
  for (let hop = 0; hop <= 4; hop++) {
    await assertPublicHost(current);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    let response: Response;
    try {
      response = await fetch(current, {
        method: 'GET', redirect: 'manual', signal: controller.signal,
        headers: { 'User-Agent': 'AI-Threat-Assistance-Scanner/1.0', Accept: 'text/html,application/xhtml+xml,*/*;q=0.5' },
      });
    } catch {
      throw new Error('Could not retrieve the application URL (connection or timeout).');
    } finally { clearTimeout(timer); }
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location || hop === 4) throw new Error('The website has too many or invalid redirects.');
      const next = new URL(location, current);
      validateWebsiteUrl(next.toString());
      current = next;
      continue;
    }
    return { response, url: current };
  }
  throw new Error('Could not safely resolve the application URL.');
}

export async function acquireWebsiteSnapshot(input: string, destination: string): Promise<WebsiteSnapshot> {
  const start = validateWebsiteUrl(input);
  await fs.mkdir(destination, { recursive: true, mode: 0o700 });
  const warnings: string[] = [];
  const { response, url } = await safeFetch(start);
  if (!response.ok) throw new Error(`The website returned HTTP ${response.status}.`);
  const contentType = (response.headers.get('content-type') || '').toLowerCase();
  if (!contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
    throw new Error('The supplied URL did not return an HTML page.');
  }
  const html = (await readLimited(response, MAX_HTML_BYTES)).toString('utf8');
  const headers = Object.fromEntries([
    'strict-transport-security', 'content-security-policy', 'x-content-type-options',
    'x-frame-options', 'referrer-policy', 'permissions-policy',
  ].map((name) => [name, response.headers.get(name) || 'missing']));
  for (const [name, value] of Object.entries(headers)) if (value === 'missing') warnings.push(`Missing security header: ${name}.`);
  if (url.protocol !== 'https:') warnings.push('The application is served over HTTP rather than HTTPS.');
  if (response.url && new URL(response.url).hostname !== start.hostname) warnings.push('The application redirected to a different hostname.');

  await fs.writeFile(path.join(destination, 'index.html'), html.slice(0, MAX_HTML_BYTES), { mode: 0o600 });
  await fs.writeFile(path.join(destination, 'website-security-headers.json'), JSON.stringify(headers, null, 2), { mode: 0o600 });

  const assetRefs = [...html.matchAll(/(?:src|href)\s*=\s*["']([^"'#]+)["']/gi)]
    .map((m) => m[1])
    .filter((ref) => /\.(?:js|css)(?:[?#]|$)/i.test(ref))
    .slice(0, MAX_ASSETS);
  let assetCount = 0;
  let assetBytes = 0;
  for (let i = 0; i < assetRefs.length; i++) {
    try {
      const assetUrl = new URL(assetRefs[i], url);
      if (assetUrl.origin !== url.origin || !['http:', 'https:'].includes(assetUrl.protocol)) continue;
      const fetched = await safeFetch(assetUrl);
      if (!fetched.response.ok) continue;
      const type = (fetched.response.headers.get('content-type') || '').toLowerCase();
      const isCss = /\.css(?:[?#]|$)/i.test(assetUrl.pathname) || type.includes('text/css');
      const isJs = /\.js(?:[?#]|$)/i.test(assetUrl.pathname) || type.includes('javascript');
      if (!isCss && !isJs) continue;
      const body = await readLimited(fetched.response, MAX_ASSET_BYTES);
      const ext = isCss ? 'css' : 'js';
      await fs.writeFile(path.join(destination, `asset-${i + 1}.${ext}`), body, { mode: 0o600 });
      assetCount++;
      assetBytes += body.length;
    } catch (error) {
      warnings.push(`Some public website assets could not be inspected: ${error instanceof Error ? error.message : 'request failed'}`);
    }
  }
  await fs.writeFile(path.join(destination, 'package.json'), JSON.stringify({
    name: `website-snapshot-${url.hostname.replace(/[^a-z0-9.-]/gi, '-')}`,
    version: '0.0.0', private: true,
    description: 'Temporary, read-only public website snapshot for security assessment',
  }, null, 2), { mode: 0o600 });
  return {
    fileCount: 2 + assetCount,
    totalBytes: Buffer.byteLength(html) + assetBytes,
    warnings: [...new Set(warnings)],
    finalUrl: url.toString(),
  };
}
