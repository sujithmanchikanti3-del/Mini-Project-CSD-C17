/** API + pipeline tests. NVD and the AI provider are MOCKED in every test here: nothing contacts a real service. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { OUT, KEY, AI_KEY, deviceHeaders, createZip, mockNvdFetch, projectZip, startServer, upload, waitDone, walk } = require('./helpers');

const aiOk = (calls = []) => ({
  model: 'mock-model',
  complete: async (system, user) => {
    calls.push({ system, user });
    const ctx = JSON.parse(user);
    return JSON.stringify({
      summary: 'Mock summary.',
      threats: ctx.threats.slice(0, 2).map((t) => ({ ref: t.ref, explanation: `Explains ${t.title}`, impact: 'Some impact', mitigations: [{ action: 'Do the thing', priority: 'high' }] })),
      vulnerabilities: ctx.vulnerabilities.slice(0, 1).map((v) => ({ ref: v.ref, explanation: `About ${v.cveId}`, impact: 'Impact', remediation: 'Upgrade' })),
      priorities: ctx.vulnerabilities.slice(0, 1).map((v) => ({ ref: v.ref, rank: 1, rationale: 'Highest CVSS' })),
    });
  },
});

test('full flow: upload -> extract -> STRIDE/risk -> NVD -> AI -> stored result, temp files cleaned, no absolute paths', async () => {
  const nvdCalls = []; const aiCalls = [];
  const s = await startServer({ config: { nvdApiKey: KEY }, overrides: { fetchImpl: mockNvdFetch(nvdCalls), aiClient: aiOk(aiCalls) } });
  try {
    const up = await upload(s.base, projectZip(), { name: 'my demo.zip', useNvd: true, useAi: true });
    assert.strictEqual(up.status, 202);
    const rec = await waitDone(s.base, up.body.id);
    assert.strictEqual(rec.status, 'completed', rec.error);
    assert.deepStrictEqual(rec.stages.map((x) => [x.name, x.state]), [['upload', 'done'], ['extraction', 'done'], ['analysis', 'done'], ['nvd', 'done'], ['ai', 'done']]);
    assert.strictEqual(rec.projectName, 'my demo');

    const u = rec.result.unified;
    assert.ok(u.local.architecture.components.length > 0 && u.local.stride.threats.length > 0 && u.local.risk.assessments.length > 0);
    assert.strictEqual(u.vulnerability.status, 'completed');
    const lodash = u.crossReferences.find((x) => x.dependency.name === 'lodash');
    assert.strictEqual(lodash.findings[0].cveId, 'CVE-2021-23337');
    assert.strictEqual(lodash.findings[0].classification, 'AFFECTED');
    assert.strictEqual(rec.result.ai.status, 'completed');
    assert.strictEqual(rec.result.ai.source, 'ai-generated');

    // NVD: only CPE product queries, key only in header
    assert.ok(nvdCalls.length >= 1 && nvdCalls.every((c) => c.url.startsWith('https://services.nvd.nist.gov/') && !c.url.includes(KEY) && c.headers.apiKey === KEY));
    // AI: no file paths, project name or code in the payload
    const sent = aiCalls[0].user;
    assert.ok(!/my demo|package\.json|src\/index|console\.log|hello/.test(sent), 'AI payload must not contain project name, file names or code');
    assert.ok(!JSON.stringify(rec).includes(s.dataDir) && !JSON.stringify(rec).includes(require('os').tmpdir()), 'no absolute paths in the stored record');
    assert.ok(!JSON.stringify(rec).includes(KEY));
    // cleanup
    assert.deepStrictEqual(walk(path.join(s.dataDir, 'tmp')), []);
    assert.deepStrictEqual(walk(path.join(s.dataDir, 'uploads')), []);
  } finally { await s.close(); }
});

test('consent: with NVD and AI not requested nothing is sent, and the local assessment is still complete', async () => {
  const nvdCalls = []; const aiCalls = [];
  const s = await startServer({ overrides: { fetchImpl: mockNvdFetch(nvdCalls), aiClient: aiOk(aiCalls) } });
  try {
    const rec = await waitDone(s.base, (await upload(s.base, projectZip())).body.id);
    assert.strictEqual(rec.status, 'completed');
    assert.deepStrictEqual([nvdCalls.length, aiCalls.length], [0, 0]);
    assert.strictEqual(rec.result.unified.vulnerability.status, 'not-run');
    assert.strictEqual(rec.result.ai.status, 'skipped');
    assert.ok(rec.result.unified.local.stride.threats.length > 0);
  } finally { await s.close(); }
});

test('NVD outage: assessment still completes, vulnerability stage is incomplete, AI and local results unaffected', async () => {
  const s = await startServer({ overrides: { fetchImpl: async () => { throw new Error('ENOTFOUND'); }, aiClient: aiOk() } });
  try {
    const rec = await waitDone(s.base, (await upload(s.base, projectZip(), { useNvd: true, useAi: true })).body.id);
    assert.strictEqual(rec.status, 'completed');
    assert.strictEqual(rec.result.unified.vulnerability.status, 'incomplete');
    assert.deepStrictEqual(rec.result.unified.crossReferences, []);
    assert.ok(rec.result.unified.local.stride.threats.length > 0);
    assert.strictEqual(rec.stages.find((x) => x.name === 'nvd').state, 'failed');
  } finally { await s.close(); }
});

test('AI unavailable / garbage / hallucinating: rule-based results survive and invented findings are discarded', async () => {
  const cases = {
    unavailable: [{ complete: async () => { throw new (require(path.join(OUT, 'services/ai/types.js')).AiError)('the request timed out', true); }, model: 'm' }, 'unavailable'],
    garbage: [{ complete: async () => 'I cannot help with that', model: 'm' }, 'failed'],
    none: [null, 'skipped'],
  };
  for (const [name, [client, expected]] of Object.entries(cases)) {
    const s = await startServer({ overrides: { fetchImpl: mockNvdFetch(), aiClient: client } });
    try {
      const rec = await waitDone(s.base, (await upload(s.base, projectZip(), { useNvd: true, useAi: true })).body.id);
      assert.strictEqual(rec.status, 'completed', name);
      assert.strictEqual(rec.result.ai.status, expected, name);
      assert.deepStrictEqual([rec.result.ai.threats.length, rec.result.ai.vulnerabilities.length], [0, 0]);
      assert.ok(rec.result.unified.local.stride.threats.length > 0 && rec.result.unified.crossReferences.length > 0, name);
    } finally { await s.close(); }
  }
  // hallucination: unknown threat, unknown vuln ref, invented CVE inside real item
  const lying = { model: 'm', complete: async (sys, user) => {
    const ctx = JSON.parse(user);
    return JSON.stringify({
      summary: 'Mentions CVE-2099-99999 which does not exist.',
      threats: [{ ref: 'T999', explanation: 'invented threat', impact: '', mitigations: [] }, { ref: ctx.threats[0].ref, explanation: 'Related to CVE-2020-11111', impact: '', mitigations: [] }, { ref: ctx.threats[1].ref, explanation: 'Honest explanation', impact: 'ok', mitigations: [{ action: 'Fix it', priority: 'low' }] }],
      vulnerabilities: [{ ref: 'V99', explanation: 'invented', impact: '', remediation: '' }, { ref: 'V1', explanation: 'Real CVE-2021-23337 explained', impact: '', remediation: 'Upgrade lodash' }],
      priorities: [{ ref: 'nope', rank: 1, rationale: 'x' }],
    });
  } };
  const s = await startServer({ overrides: { fetchImpl: mockNvdFetch(), aiClient: lying } });
  try {
    const rec = await waitDone(s.base, (await upload(s.base, projectZip(), { useNvd: true, useAi: true })).body.id);
    const ai = rec.result.ai;
    assert.strictEqual(ai.status, 'partial');
    assert.strictEqual(ai.threats.length, 1);
    assert.strictEqual(ai.threats[0].explanation, 'Honest explanation');
    assert.strictEqual(ai.vulnerabilities.length, 1);
    assert.strictEqual(ai.vulnerabilities[0].cveId, 'CVE-2021-23337');
    assert.strictEqual(ai.summary, undefined, 'summary mentioning an unknown CVE is dropped');
    assert.strictEqual(ai.rejectedItems, 5);
    assert.ok(!JSON.stringify(ai).includes('CVE-2099') && !JSON.stringify(ai).includes('CVE-2020-11111'));
  } finally { await s.close(); }
});

test('upload validation: wrong type, wrong extension, fake zip, missing file, extra file, oversize', async () => {
  const s = await startServer({ config: { maxUploadBytes: 20_000 } });
  try {
    assert.strictEqual((await upload(s.base, Buffer.from('plain text not a zip, long enough to pass size'.repeat(2)), { name: 'x.zip' })).status, 415);
    assert.strictEqual((await upload(s.base, projectZip(), { name: 'x.tar' })).status, 415);
    assert.strictEqual((await upload(s.base, projectZip(), { name: 'x.zip', field: 'other' })).status, 400);
    const empty = await fetch(`${s.base}/api/assessments`, { method: 'POST', headers: deviceHeaders(), body: new FormData() });
    assert.strictEqual(empty.status, 400);
    const json = await fetch(`${s.base}/api/assessments`, { method: 'POST', headers: { 'content-type': 'application/json', ...deviceHeaders() }, body: '{}'  });
    assert.strictEqual(json.status, 415);
    const big = await upload(s.base, require('crypto').randomBytes(60_000), { name: 'big.zip' });
    assert.strictEqual(big.status, 413);
    assert.match(big.body.error, /upload limit/);
    const two = new FormData(); two.append('project', new Blob([projectZip()]), 'a.zip'); two.append('project', new Blob([projectZip()]), 'b.zip');
    assert.strictEqual((await fetch(`${s.base}/api/assessments`, { method: 'POST', headers: deviceHeaders(), body: two })).status, 400);
    assert.deepStrictEqual(walk(path.join(s.dataDir, 'uploads')), [], 'rejected uploads leave no files behind');
    assert.deepStrictEqual((await (await fetch(`${s.base}/api/assessments`, { headers: deviceHeaders() })).json()), []);
  } finally { await s.close(); }
});

test('malicious archives fail the assessment with a clear message and leave nothing on disk', async () => {
  const s = await startServer();
  try {
    for (const [name, zip, re] of [
      ['slip', createZip([{ name: '../../evil.js', data: Buffer.from('x') }, { name: 'a/package.json', data: Buffer.from('{}') }]), /unsafe path|path-traversal/],
      ['bomb', createZip([{ name: 'b.bin', data: Buffer.alloc(12 * 1024 * 1024) }]), /compression ratio/],
      ['empty', createZip([]), /no files|not a valid ZIP|invalid/i],
    ]) {
      const up = await upload(s.base, zip, { name: `${name}.zip` });
      if (up.status !== 202) { assert.ok(up.status === 415 || up.status === 400, name); continue; }
      const rec = await waitDone(s.base, up.body.id);
      assert.strictEqual(rec.status, 'failed', name);
      assert.match(rec.error, re, name);
      assert.ok(!rec.error.includes(s.dataDir));
    }
    assert.deepStrictEqual(walk(path.join(s.dataDir, 'tmp')), []);
    assert.deepStrictEqual(walk(path.join(s.dataDir, 'uploads')), []);
    assert.ok(!fs.existsSync(path.join(path.dirname(s.dataDir), 'evil.js')) && !fs.existsSync(path.join(s.dataDir, 'evil.js')));
  } finally { await s.close(); }
});

test('uploaded code is never executed: install scripts, shell scripts and JS files do nothing', async () => {
  const marker = path.join(require('os').tmpdir(), `ata-exec-marker-${process.pid}`);
  fs.rmSync(marker, { force: true });
  const evil = createZip([
    { name: 'p/package.json', data: Buffer.from(JSON.stringify({ name: 'p', scripts: { postinstall: `touch ${marker}`, test: `touch ${marker}` }, main: 'index.js', dependencies: { lodash: '4.17.20' } })) },
    { name: 'p/index.js', data: Buffer.from(`require('fs').writeFileSync(${JSON.stringify(marker)}, 'x')`) },
    { name: 'p/run.sh', data: Buffer.from(`#!/bin/sh\ntouch ${marker}\n`), unixMode: 0o100755 },
  ]);
  const s = await startServer({ overrides: { fetchImpl: mockNvdFetch() } });
  try {
    const rec = await waitDone(s.base, (await upload(s.base, evil, { useNvd: true })).body.id);
    assert.strictEqual(rec.status, 'completed');
    assert.ok(!fs.existsSync(marker), 'uploaded code must never run');
  } finally { await s.close(); fs.rmSync(marker, { force: true }); }
});

test('API surface: ids are validated, 404s, report requires a completed assessment, DELETE works, stats are real', async () => {
  const s = await startServer({ overrides: { fetchImpl: mockNvdFetch() } });
  try {
    for (const bad of ['..%2F..%2Fetc%2Fpasswd', 'nope', '123']) assert.strictEqual((await fetch(`${s.base}/api/assessments/${bad}`, { headers: deviceHeaders() })).status, 404, bad);
    assert.strictEqual((await fetch(`${s.base}/api/assessments/00000000-0000-4000-8000-000000000000/report.odt`, { headers: deviceHeaders() })).status, 404);
    assert.strictEqual((await fetch(`${s.base}/api/nothing`)).status, 404);

    const empty = await (await fetch(`${s.base}/api/stats`, { headers: deviceHeaders() })).json();
    assert.deepStrictEqual([empty.assessments.total, empty.threats, empty.cve.affected, empty.recent.length], [0, 0, 0, 0], 'empty state is zeros, not fabricated data');

    const rec = await waitDone(s.base, (await upload(s.base, projectZip(), { useNvd: true })).body.id);
    const stats = await (await fetch(`${s.base}/api/stats`, { headers: deviceHeaders() })).json();
    assert.strictEqual(stats.assessments.completed, 1);
    assert.strictEqual(stats.threats, rec.result.unified.local.stride.threats.length);
    assert.strictEqual(stats.cve.affected, 1);
    assert.strictEqual(stats.cve.critical, 1, 'the mock CVE has CVSS 9.8 CRITICAL');
    const list = await (await fetch(`${s.base}/api/assessments`, { headers: deviceHeaders() })).json();
    assert.strictEqual(list.length, 1);
    assert.ok(!('result' in list[0]), 'list returns summaries only');

    const odt = await fetch(`${s.base}/api/assessments/${rec.id}/report.odt`, { headers: deviceHeaders() });
    assert.strictEqual(odt.status, 200);
    assert.strictEqual(odt.headers.get('content-type'), 'application/vnd.oasis.opendocument.text');
    assert.match(odt.headers.get('content-disposition'), /attachment; filename="security-assessment-demo\.odt"/);
    assert.strictEqual((await odt.arrayBuffer()).byteLength > 2000, true);

    assert.strictEqual((await fetch(`${s.base}/api/assessments/${rec.id}`, { method: 'DELETE', headers: deviceHeaders() })).status, 204);
    assert.strictEqual((await fetch(`${s.base}/api/assessments/${rec.id}`, { headers: deviceHeaders() })).status, 404);
  } finally { await s.close(); }
});

test('headers and secrets: security headers set, no x-powered-by, /api/config never returns keys, keys never in stored data', async () => {
  const s = await startServer({ config: { nvdApiKey: KEY, groqApiKey: AI_KEY }, overrides: { fetchImpl: mockNvdFetch() } });
  try {
    const res = await fetch(`${s.base}/api/config`);
    assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
    assert.strictEqual(res.headers.get('x-frame-options'), 'DENY');
    assert.ok(res.headers.get('content-security-policy').includes("default-src 'self'"));
    assert.strictEqual(res.headers.get('x-powered-by'), null);
    const text = await res.text();
    assert.ok(!text.includes(KEY) && !text.includes(AI_KEY));
    const cfg = JSON.parse(text);
    assert.deepStrictEqual([cfg.nvdKeyConfigured, cfg.aiConfigured], [true, true]);
    await waitDone(s.base, (await upload(s.base, projectZip(), { useNvd: true })).body.id);
    for (const f of walk(s.dataDir)) { const c = fs.readFileSync(f, 'utf8'); assert.ok(!c.includes(KEY) && !c.includes(AI_KEY), `${f} contains a secret`); }
  } finally { await s.close(); }
});

test('busy server answers 503 instead of queueing unbounded work', async () => {
  let release; const gate = new Promise((r) => { release = r; });
  const slow = async (...a) => { await gate; return mockNvdFetch()(...a); };
  const s = await startServer({ config: { maxConcurrentAssessments: 1 }, overrides: { fetchImpl: slow } });
  try {
    const first = await upload(s.base, projectZip(), { useNvd: true });
    assert.strictEqual(first.status, 202);
    const second = await upload(s.base, projectZip(), { useNvd: true });
    assert.strictEqual(second.status, 503);
    release();
    assert.strictEqual((await waitDone(s.base, first.body.id)).status, 'completed');
    assert.strictEqual((await upload(s.base, projectZip())).status, 202, 'capacity is released afterwards');
  } finally { release(); await new Promise((r) => setTimeout(r, 300)); await s.close(); }
});
