const fs = require('fs');
const os = require('os');
const path = require('path');
const OUT = path.join(__dirname, '..', 'out');
const { createZip } = require(path.join(OUT, 'services/reports/zipWriter.js'));
const { createApp } = require(path.join(OUT, 'app.js'));
const { loadConfig } = require(path.join(OUT, 'config.js'));

const KEY = '12345678-aaaa-bbbb-cccc-123456789abc';
const AI_KEY = 'sk-ant-test-secret-key-0000';
const DEVICE_A = Buffer.alloc(32, 1).toString('base64url');
const DEVICE_B = Buffer.alloc(32, 2).toString('base64url');
const deviceHeaders = (id = DEVICE_A) => ({ 'x-anonymous-device-id': id });

function nvdCve(id, criteria, end) {
  return { cve: { id, vulnStatus: 'Analyzed', published: '2021-01-01T00:00:00.000', descriptions: [{ lang: 'en', value: `Flaw ${id}` }], metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL' } }] }, configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria, versionEndExcluding: end }] }] }] } };
}
const page = (items) => JSON.stringify({ resultsPerPage: items.length, startIndex: 0, totalResults: items.length, vulnerabilities: items });
const LODASH = nvdCve('CVE-2021-23337', 'cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*', '4.17.21');

function mockNvdFetch(calls = []) {
  return async (url, init) => {
    calls.push({ url, headers: init && init.headers });
    return new Response(url.includes('lodash%3Alodash') ? page([LODASH]) : page([]));
  };
}

function projectZip(extra = []) {
  return createZip([
    { name: 'demo/package.json', data: Buffer.from(JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.20', express: '4.17.1' } })) },
    { name: 'demo/Dockerfile', data: Buffer.from('FROM node:latest\n') },
    { name: 'demo/src/index.js', data: Buffer.from("console.log('hello')\n") },
    ...extra,
  ]);
}

async function startServer({ config = {}, overrides = {} } = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ata-test-'));
  const cfg = loadConfig({}, { dataDir, port: 0, ...config });
  const { app, ctx } = createApp(cfg, { sleep: async () => {}, now: (() => { let t = 1e6; return () => (t += 10000); })(), ...overrides });
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
  base,
  ctx,
  dataDir,

  close: () => new Promise((resolve, reject) => {
    server.close((err) => {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });

    // Close idle and keep-alive connections so tests can exit.
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
  })
};
}

async function upload(base, buf, { name = 'demo.zip', useNvd = false, useAi = false, field = 'project', deviceId = DEVICE_A } = {}) {
  const fd = new FormData();
  fd.set('useNvd', String(useNvd));
  fd.set('useAi', String(useAi));
  fd.set(field, new Blob([buf]), name);
  const res = await fetch(`${base}/api/assessments`, { method: 'POST', headers: deviceHeaders(deviceId), body: fd });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

async function waitDone(base, id, timeoutMs = 20000, deviceId = DEVICE_A) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const rec = await (await fetch(`${base}/api/assessments/${id}`, { headers: deviceHeaders(deviceId) })).json();
    if (rec.status === 'completed' || rec.status === 'failed') return rec;
    if (Date.now() > end) throw new Error('assessment did not finish: ' + JSON.stringify(rec.stages));
    await new Promise((r) => setTimeout(r, 25));
  }
}

const walk = (d) => (fs.existsSync(d) ? fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)])) : []);

module.exports = { OUT, KEY, AI_KEY, DEVICE_A, DEVICE_B, deviceHeaders, createZip, mockNvdFetch, projectZip, startServer, upload, waitDone, walk, LODASH, page };
