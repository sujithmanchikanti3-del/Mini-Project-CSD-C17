const test = require('node:test');
const assert = require('node:assert/strict');
const { OUT, DEVICE_A, DEVICE_B, deviceHeaders, projectZip, startServer, upload, waitDone } = require('./helpers');

const readList = async (base, deviceId) => (await fetch(`${base}/api/assessments`, { headers: deviceHeaders(deviceId) })).json();

test('anonymous identity is required and strictly validated for private assessment APIs', async () => {
  const s = await startServer();
  try {
    assert.equal((await fetch(`${s.base}/api/assessments`)).status, 400);
    assert.equal((await fetch(`${s.base}/api/stats`, { headers: { 'x-anonymous-device-id': 'not-a-device-id' } })).status, 400);
    assert.equal((await fetch(`${s.base}/api/assessments`, { headers: deviceHeaders(DEVICE_A) })).status, 200);
  } finally { await s.close(); }
});

test('history is private per anonymous browser; get, report, delete and clear enforce ownership', async () => {
  const s = await startServer();
  try {
    const aUpload = await upload(s.base, projectZip(), { name: 'browser-a.zip', deviceId: DEVICE_A });
    const bUpload = await upload(s.base, projectZip(), { name: 'browser-b.zip', deviceId: DEVICE_B });
    assert.equal(aUpload.status, 202);
    assert.equal(bUpload.status, 202);
    const a = await waitDone(s.base, aUpload.body.id, 20000, DEVICE_A);
    const b = await waitDone(s.base, bUpload.body.id, 20000, DEVICE_B);
    assert.equal(a.status, 'completed');
    assert.equal(b.status, 'completed');

    assert.deepEqual((await readList(s.base, DEVICE_A)).map((x) => x.id), [a.id]);
    assert.deepEqual((await readList(s.base, DEVICE_B)).map((x) => x.id), [b.id]);
    assert.equal((await fetch(`${s.base}/api/assessments/${a.id}`, { headers: deviceHeaders(DEVICE_B) })).status, 404);
    assert.equal((await fetch(`${s.base}/api/assessments/${a.id}/report.odt`, { headers: deviceHeaders(DEVICE_B) })).status, 404);
    assert.equal((await fetch(`${s.base}/api/assessments/${b.id}`, { method: 'DELETE', headers: deviceHeaders(DEVICE_A) })).status, 404);

    const cleared = await fetch(`${s.base}/api/assessments`, { method: 'DELETE', headers: deviceHeaders(DEVICE_A) });
    assert.equal(cleared.status, 200);
    assert.deepEqual(await cleared.json(), { deleted: 1 });
    assert.deepEqual(await readList(s.base, DEVICE_A), []);
    assert.deepEqual((await readList(s.base, DEVICE_B)).map((x) => x.id), [b.id]);

    assert.equal((await fetch(`${s.base}/api/assessments/${b.id}`, { method: 'DELETE', headers: deviceHeaders(DEVICE_B) })).status, 204);
    assert.deepEqual(await readList(s.base, DEVICE_B), []);
  } finally { await s.close(); }
});

test('storage errors are returned safely instead of leaking database details', async () => {
  const failingStore = {
    save: async () => { throw new Error('private database connection string'); },
    get: async () => { throw new Error('private database connection string'); },
    delete: async () => { throw new Error('private database connection string'); },
    list: async () => { throw new Error('private database connection string'); },
    clear: async () => { throw new Error('private database connection string'); },
  };
  const s = await startServer({ overrides: { store: failingStore } });
  try {
    const res = await fetch(`${s.base}/api/assessments`, { headers: deviceHeaders(DEVICE_A) });
    assert.equal(res.status, 500);
    const body = await res.json();
    assert.deepEqual(body, { error: 'Internal server error.' });
    assert.ok(!JSON.stringify(body).includes('connection string'));
  } finally { await s.close(); }
});

test('PostgreSQL initialization failure is surfaced to startup and is not silently ignored', async () => {
  const { PostgresAssessmentStore } = require(`${OUT}/services/storage/postgresAssessmentStore.js`);
  const brokenPool = { query: async () => { throw new Error('database unavailable'); }, end: async () => {} };
  const store = new PostgresAssessmentStore('postgres://not-used', brokenPool);
  await assert.rejects(store.ready, /database unavailable/);
});

test('PostgreSQL repository uses parameterized owner-scoped queries and stores the complete result record', async () => {
  const { PostgresAssessmentStore } = require(`${OUT}/services/storage/postgresAssessmentStore.js`);
  const calls = [];
  const sample = {
    id: 'd4c4b0a1-8b2f-4f77-9c34-9c0e1b2a3d4e', projectName: 'demo', uploadedFilename: 'demo.zip',
    createdAt: '2026-12-16T12:00:00.000Z', status: 'completed', stages: [], options: { useNvd: false, useAi: false },
    result: { unified: { local: { stride: { threats: [{ id: 'T1' }] }, risk: { summary: { byBaselineCategory: { High: 1 } } } }, vulnerability: { assessment: { dependencies: [{ findings: [{ cveId: 'CVE-2024-0001' }] }] } } }, ai: { threats: [{ explanation: 'mitigation explanation' }] } },
  };
  const fakePool = {
    query: async (sql, values = []) => {
      calls.push({ sql, values });
      if (sql.includes('SELECT assessment_data')) return { rows: [{ assessment_data: sample }], rowCount: 1 };
      if (sql.includes('INSERT INTO ata_assessments')) return { rows: [], rowCount: 1 };
      if (sql.includes('DELETE FROM ata_assessments')) return { rows: [], rowCount: 1 };
      return { rows: [], rowCount: 0 };
    },
    end: async () => {},
  };
  const store = new PostgresAssessmentStore('postgres://not-used', fakePool);
  await store.ready;
  const hash = 'a'.repeat(64);
  await store.save(sample, hash);
  assert.equal((await store.get(sample.id, hash)).projectName, 'demo');
  assert.equal((await store.list(hash)).length, 1);
  assert.equal(await store.delete(sample.id, hash), true);
  assert.equal(await store.clear(hash), 1);

  const insert = calls.find((call) => call.sql.includes('INSERT INTO ata_assessments'));
  assert.ok(insert.sql.includes('$1::uuid') && insert.sql.includes('$9::jsonb'));
  assert.equal(insert.values[1], hash);
  assert.equal(JSON.parse(insert.values[8]).result.ai.threats[0].explanation, 'mitigation explanation');
  for (const call of calls.filter((entry) => /SELECT assessment_data|DELETE FROM ata_assessments/.test(entry.sql))) {
    assert.ok(call.sql.includes('device_hash = $'), 'read/delete query must be owner-scoped');
    assert.ok(call.values.includes(hash), 'owner hash must be a bound SQL parameter');
  }
});
