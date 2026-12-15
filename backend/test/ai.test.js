const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const { OUT } = require('./helpers');
const { buildAiContext, analyzeWithAi, validate } = require(path.join(OUT, 'services/ai/aiService.js'));
const { GroqClient } = require(path.join(OUT, 'services/ai/groqClient.js'));
const { AiError } = require(path.join(OUT, 'services/ai/types.js'));
const { analyzeProject, assembleUnifiedAssessment, runVulnerabilityStage, NvdClient } = require(path.join(OUT, 'engine.js'));
const { mockNvdFetch } = require('./helpers');

async function sample() {
  const fs = require('fs'); const os = require('os');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ata-ai-'));
  fs.mkdirSync(path.join(root, 'secretdir', 'svc'), { recursive: true });
  fs.writeFileSync(path.join(root, 'secretdir', 'svc', 'package.json'), JSON.stringify({ name: 'secretname', dependencies: { lodash: '4.17.20', express: '4.17.1' } }));
  fs.writeFileSync(path.join(root, 'secretdir', 'Dockerfile'), 'FROM node:latest\n');
  const local = await analyzeProject(root, 'secret-project-name');
  let t = 0;
  const stage = await runVulnerabilityStage(local.technology, 'x', { client: new NvdClient({ fetchImpl: mockNvdFetch(), sleep: async () => {}, now: () => (t += 1e4) }) });
  return assembleUnifiedAssessment(local, stage);
}

test('AI request context holds findings only: no project name, paths, file names or code', async () => {
  const u = await sample();
  const ctx = buildAiContext(u);
  const json = JSON.stringify(ctx.payload);
  assert.ok(!/secret-project-name|secretname|secretdir|svc|package\.json|\/tmp|node_modules/.test(json), json.slice(0, 300)); // generic rule text may say "the Dockerfile"; user-specific names and paths must not appear
  assert.ok(ctx.payload.threats.length > 0 && ctx.payload.vulnerabilities.length === 1);
  assert.ok(ctx.payload.threats.every((t) => /^T\d+$/.test(t.ref)), 'threat refs are opaque (real ids embed file/directory names)');
  assert.ok(!/image:|backend:|:\.\b|\|/.test(json), 'no ids that embed names');
  assert.ok(ctx.payload.vulnerabilities.every((v) => /^V\d+$/.test(v.ref)));
  assert.ok(ctx.knownCves.has('CVE-2021-23337'));
});

test('AI request is bounded and prioritised: affected + high severity first, coverage reported', async () => {
  const u = await sample();
  const ctx = buildAiContext(u);
  assert.strictEqual(ctx.payload.vulnerabilities[0].classification, 'AFFECTED');
  assert.deepStrictEqual(ctx.coverage, { threatsSent: Math.min(30, u.local.stride.threats.length), threatsTotal: u.local.stride.threats.length, vulnerabilitiesSent: 1, vulnerabilitiesTotal: 1 });
});

test('validation: unknown refs, invented CVEs, duplicates, bad shapes and over-long text are handled', async () => {
  const u = await sample();
  const ctx = buildAiContext(u);
  const t0 = ctx.payload.threats[0].ref;
  const raw = JSON.stringify({
    threats: [
      { ref: t0, explanation: 'x'.repeat(5000), impact: 'i', mitigations: Array.from({ length: 9 }, (_, i) => ({ action: `a${i}`, priority: i === 0 ? 'urgent' : 'high' })) },
      { ref: t0, explanation: 'duplicate', impact: '', mitigations: [] },
      'junk', null, { ref: 5 },
    ],
    vulnerabilities: [{ ref: 'V1', explanation: 'ok', impact: '', remediation: '' }],
    priorities: [{ ref: 'V1', rank: 'NaN', rationale: '' }, { ref: t0, rank: 2, rationale: 'r' }, { ref: 'V1', rank: 1, rationale: 'first' }],
  });
  const out = validate('```json\n' + raw + '\n```', ctx, 'm', () => new Date(0));
  assert.strictEqual(out.threats.length, 1);
  assert.strictEqual(out.threats[0].explanation.length, 900);
  assert.strictEqual(out.threats[0].mitigations.length, 5);
  assert.strictEqual(out.threats[0].mitigations[0].priority, 'medium', 'invalid priority is normalised');
  assert.deepStrictEqual(out.priorities.map((p) => [p.kind, p.rank]), [['vulnerability', 1], ['threat', 2]]);
  assert.strictEqual(out.status, 'partial');
  assert.ok(out.rejectedItems >= 5);
  assert.strictEqual(out.source, 'ai-generated');
});

test('validation: nothing usable is a failure, never an empty "completed"', async () => {
  const ctx = buildAiContext(await sample());
  assert.throws(() => validate('{"threats":[{"ref":"nope"}],"vulnerabilities":[],"priorities":[]}', ctx, 'm', () => new Date()));
  assert.throws(() => validate('not json', ctx, 'm', () => new Date()));
  assert.throws(() => validate('[1,2]', ctx, 'm', () => new Date()));
});

test('analyzeWithAi: no client -> skipped; no findings -> skipped; client error -> unavailable with a safe message', async () => {
  const u = await sample();
  assert.strictEqual((await analyzeWithAi(u, null)).status, 'skipped');
  const err = await analyzeWithAi(u, { model: 'm', complete: async () => { throw new AiError('the API key was rejected sk-ant-LEAK'); } });
  assert.strictEqual(err.status, 'unavailable');
  assert.match(err.reason, /Rule-based results are unaffected/);
  const none = { ...u, local: { ...u.local, stride: { ...u.local.stride, threats: [] } }, vulnerability: { status: 'not-run' } };
  assert.strictEqual((await analyzeWithAi(none, { model: 'm', complete: async () => '{}' })).status, 'skipped');
});


test('Groq client: correct request, key only in header, retries 5xx/429, no retry on 401, errors never contain the key', async () => {
  const SECRET = 'groq-very-secret-key';
  const seen = [];

  const mk = (responses) => {
    let i = 0;
    return async (url, init) => {
      seen.push({ url, init });
      return responses[Math.min(i++, responses.length - 1)]();
    };
  };

  const ok = () => new Response(JSON.stringify({
    choices: [
      { message: { content: 'hello' } }
    ]
  }));

  const c = new GroqClient(
    SECRET,
    'model-x',
    mk([
      () => new Response('', { status: 429 }),
      ok
    ]),
    5000,
    2
  );

  const realSetTimeout = global.setTimeout;
  global.setTimeout = (fn, ms, ...a) =>
    realSetTimeout(fn, Math.min(ms, 1), ...a);

  try {
    assert.strictEqual(await c.complete('sys', 'usr'), 'hello');
    assert.strictEqual(seen.length, 2);

    assert.strictEqual(
      seen[0].url,
      'https://api.groq.com/openai/v1/chat/completions'
    );

    assert.strictEqual(
      seen[0].init.headers.authorization,
      `Bearer ${SECRET}`
    );

    assert.ok(!seen[0].url.includes(SECRET));
    assert.ok(!String(seen[0].init.body).includes(SECRET));

    const body = JSON.parse(seen[0].init.body);

    assert.deepStrictEqual(
      [
        body.model,
        body.messages[0].role,
        body.messages[0].content,
        body.messages[1].role,
        body.messages[1].content
      ],
      ['model-x', 'system', 'sys', 'user', 'usr']
    );

    assert.strictEqual(body.max_tokens, 4096);

    seen.length = 0;

    await assert.rejects(
      new GroqClient(
        SECRET,
        'm',
        mk([() => new Response('', { status: 401 })])
      ).complete('s', 'u'),
      (e) =>
        e instanceof AiError &&
        /rejected/.test(e.message) &&
        !e.message.includes(SECRET)
    );

    assert.strictEqual(seen.length, 1);

    await assert.rejects(
      new GroqClient(
        SECRET,
        'm',
        async () => {
          throw new Error(`boom ${SECRET}`);
        },
        5000,
        1
      ).complete('s', 'u'),
      (e) => !e.message.includes(SECRET)
    );

    const hang = (url, init) =>
      new Promise((_, rej) =>
        init.signal.addEventListener('abort', () =>
          rej(new Error('aborted'))
        )
      );

    await assert.rejects(
      new GroqClient(SECRET, 'm', hang, 20, 1).complete('s', 'u'),
      /timed out/
    );

  } finally {
    global.setTimeout = realSetTimeout;
  }
});

