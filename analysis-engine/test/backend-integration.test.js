/**
 * Backend integration milestone (V0.7.1 -> unified assessment).
 * IMPORTANT: every NVD interaction here uses a MOCKED fetch. Nothing in this file talks to the real NVD API;
 * live verification is `npm run verify:nvd` on a machine with internet access.
 */
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const Module = require('module');
const { makeProject, OUT } = require('./helpers');

const load = (p) => require(path.join(OUT, p));
const { analyzeProject } = load('analyzeProject.js');
const { runUnifiedAssessment, assembleUnifiedAssessment, runVulnerabilityStage, libraryComponentId } = load('assessment/unifiedAssessment.js');
const { formatUnifiedReport, formatUnifiedSummary } = load('assessment/formatUnifiedReport.js');
const { assessVulnerabilities, hasQueryableDependencies, MAX_CONSECUTIVE_LOOKUP_FAILURES } = load('vulnerability/vulnerabilityAssessment.js');
const { NvdClient } = load('vulnerability/nvdClient.js');
const { NvdCache } = load('vulnerability/nvdCache.js');
const { formatVulnerabilityReport } = load('vulnerability/formatVulnerabilityReport.js');

const KEY = '12345678-aaaa-bbbb-cccc-123456789abc';

/* ------------------------------ mocked NVD ------------------------------ */
const nvdCve = (id, criteria, end, extra = {}) => ({ cve: { id, vulnStatus: 'Analyzed', published: '2021-01-01T00:00:00.000', descriptions: [{ lang: 'en', value: `Flaw ${id}` }], metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 7.5, baseSeverity: 'HIGH' } }] }, configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: [{ vulnerable: true, criteria, versionEndExcluding: end }] }] }] }, ...extra });
const body = (items) => JSON.stringify({ resultsPerPage: items.length, startIndex: 0, totalResults: items.length, vulnerabilities: items });
const LODASH = nvdCve('CVE-2021-23337', 'cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*', '4.17.21');
const EXPRESS = nvdCve('CVE-2022-24999', 'cpe:2.3:a:expressjs:express:*:*:*:*:*:node.js:*:*', '4.17.3');
const byProduct = (calls) => async (url) => {
  calls.push(url);
  if (url.includes('lodash%3Alodash')) return new Response(body([LODASH]));
  if (url.includes('expressjs%3Aexpress')) return new Response(body([EXPRESS]));
  return new Response(body([]));
};
const fakeClock = () => { let t = 1_000_000; return { now: () => (t += 1), sleep: async (ms) => { t += ms; } }; };
const client = (fetchImpl, extra = {}) => { const c = fakeClock(); return new NvdClient({ fetchImpl, sleep: c.sleep, now: c.now, ...extra }); };
const demoProject = () => makeProject({
  'package.json': JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.20', express: '4.17.1', pg: '^8.0.0', 'left-pad': '1.3.0' } }),
  Dockerfile: 'FROM node:latest\n',
});
const dep = (o) => ({ name: 'x', version: null, ecosystem: 'Node.js', category: 'dependencies', source: 'package.json', ...o });
const inv = (dependencies) => ({ technologies: [], dependencies, sources: [], warnings: [] });

/* ================================ NVD resilience (mocked) ================================ */

test('NVD outage: after consecutive failed lookups the remaining lookups are skipped, labelled, and the run is incomplete', async () => {
  let calls = 0;
  const f = async () => { calls++; throw new Error('getaddrinfo ENOTFOUND services.nvd.nist.gov'); };
  const deps = ['lodash', 'express', 'axios', 'moment', 'jsonwebtoken'].map((name) => dep({ name, version: '1.0.0' }));
  const r = await assessVulnerabilities(inv(deps), 'p', { client: client(f) });
  assert.strictEqual(calls, MAX_CONSECUTIVE_LOOKUP_FAILURES * 4, 'two products x (1 attempt + 3 retries), then stop');
  assert.deepStrictEqual(r.dependencies.map((d) => d.status), ['LOOKUP_FAILED', 'LOOKUP_FAILED', 'NOT_QUERIED', 'NOT_QUERIED', 'NOT_QUERIED']);
  assert.match(r.aborted, /NVD appears to be unavailable.*remaining 3 product lookup\(s\) were skipped/);
  assert.ok(r.incomplete);
  const text = formatVulnerabilityReport(r).join('\n');
  assert.match(text, /RUN STOPPED: NVD appears to be unavailable/);
  assert.match(text, /Lookup failed \(2\)/);
  assert.match(text, /Not queried \(3\)/);
});

test('NVD outage: a successful lookup resets the failure counter (isolated failures do not stop the run)', async () => {
  let n = 0;
  const f = async () => { n++; if (n <= 4) throw new Error('boom'); return new Response(body([])); };
  // product 1: 4 failing attempts; products 2..: succeed.
  const deps = ['lodash', 'express', 'axios', 'moment'].map((name) => dep({ name, version: '1.0.0' }));
  const r = await assessVulnerabilities(inv(deps), 'p', { client: client(f) });
  assert.strictEqual(r.aborted, undefined);
  assert.deepStrictEqual(r.dependencies.map((d) => d.status), ['LOOKUP_FAILED', 'ASSESSED', 'ASSESSED', 'ASSESSED']);
  assert.ok(r.incomplete, 'one failed lookup still makes the run incomplete');
});

test('hasQueryableDependencies: needs a supported ecosystem AND a curated mapping', () => {
  assert.strictEqual(hasQueryableDependencies(inv([dep({ name: 'lodash', version: '1.0.0' })])), true);
  assert.strictEqual(hasQueryableDependencies(inv([dep({ name: 'left-pad' }), dep({ name: 'lodash', ecosystem: 'Docker' })])), false);
  assert.strictEqual(hasQueryableDependencies(inv([])), false);
});

/* ================================ integrated workflow ================================ */

test('integration: scan -> architecture -> STRIDE -> risk -> NVD -> cross-reference in one run', async () => {
  const root = demoProject();
  const calls = [];
  const u = await runUnifiedAssessment(root, 'demo', { nvd: { client: client(byProduct(calls)) } });
  assert.strictEqual(u.vulnerability.status, 'completed');
  assert.strictEqual(calls.length, 2, 'only lodash and express are mapped and evaluable (pg/left-pad are unmapped)');
  assert.ok(u.local.architecture.components.length > 0 && u.local.stride.threats.length > 0 && u.local.risk.assessments.length > 0);
  const names = u.crossReferences.map((x) => x.dependency.name);
  assert.deepStrictEqual(names, ['lodash', 'express']);

  const lodash = u.crossReferences[0];
  assert.strictEqual(lodash.componentId, 'lib:Node.js|package.json|dependencies|lodash');
  assert.ok(u.local.architecture.components.some((c) => c.id === lodash.componentId));
  assert.deepStrictEqual(lodash.declaredBy, ['demo']);
  assert.strictEqual(lodash.findings[0].cveId, 'CVE-2021-23337');
  assert.strictEqual(lodash.findings[0].classification, 'AFFECTED', 'lodash is a verified mapping');
  assert.match(lodash.note, /No STRIDE threat currently refers to this component/);

  const express = u.crossReferences[1];
  assert.strictEqual(express.findings[0].classification, 'POSSIBLY_AFFECTED', 'express mapping is uncertain, so never AFFECTED');
  assert.ok(express.relatedThreats.length >= 1);
  for (const t of express.relatedThreats) {
    const real = u.local.stride.threats.find((s) => s.id === t.threatId);
    assert.ok(real, `${t.threatId} exists in the STRIDE analysis`);
    assert.strictEqual(real.title, t.title);
    assert.strictEqual(t.via, 'a component identified by this library (built-with)');
    const rated = u.local.risk.assessments.find((a) => a.threatId === t.threatId);
    assert.strictEqual(t.baselineCategory, rated.risk.baselineCategory, 'risk category is the V0.6 value, not recomputed');
  }
});

test('integration: the local results are byte-for-byte what Analyze Project produces; NVD never alters them', async () => {
  const root = demoProject();
  const alone = await analyzeProject(root, 'demo');
  const withNvd = await runUnifiedAssessment(root, 'demo', { nvd: { client: client(byProduct([])) } });
  const withoutNvd = await runUnifiedAssessment(root, 'demo', { nvd: null });
  for (const u of [withNvd, withoutNvd]) {
    assert.deepStrictEqual(u.local.architecture, alone.architecture);
    assert.deepStrictEqual(u.local.stride, alone.stride);
    assert.deepStrictEqual(u.local.risk, alone.risk);
    assert.deepStrictEqual(u.local.technology, alone.technology);
  }
});

test('no combined score and no double counting: separate sources, referenced not copied', async () => {
  const u = await runUnifiedAssessment(demoProject(), 'demo', { nvd: { client: client(byProduct([])) } });
  assert.deepStrictEqual(Object.keys(u).sort(), ['crossReferences', 'generatedAt', 'local', 'vulnerability', 'warnings']);
  const json = JSON.stringify(u.crossReferences).toLowerCase();
  assert.ok(!/combined|overall|total_?risk|aggregate/.test(json));
  for (const x of u.crossReferences) assert.deepStrictEqual(Object.keys(x).sort().filter((k) => /score|risk|rating/i.test(k)), [], 'no score fields on cross-references');
  // findings are the very same objects held by the vulnerability assessment
  const byName = new Map(u.vulnerability.assessment.dependencies.map((d) => [d.name, d]));
  for (const x of u.crossReferences) assert.strictEqual(x.findings, byName.get(x.dependency.name).findings);
  // each CVE finding in the assessment is represented exactly once across cross-references
  const all = u.vulnerability.assessment.dependencies.flatMap((d) => d.findings.map((f) => f.cveId + '|' + d.name));
  const crossed = u.crossReferences.flatMap((x) => x.findings.map((f) => f.cveId + '|' + x.dependency.name));
  assert.deepStrictEqual(crossed.sort(), all.sort());
  // a threat appears at most once per dependency
  for (const x of u.crossReferences) assert.strictEqual(new Set(x.relatedThreats.map((t) => t.threatId)).size, x.relatedThreats.length);
  // the risk summary is exactly V0.6's: adding CVEs changes no STRIDE or risk count
  const offline = await runUnifiedAssessment(demoProject(), 'demo', { nvd: null });
  assert.deepStrictEqual(u.local.risk.summary, offline.local.risk.summary);
  assert.strictEqual(u.local.stride.threats.length, offline.local.stride.threats.length);
});

test('offline / not requested: local assessment is complete, vulnerability stage is NOT RUN, nothing is claimed about CVEs', async () => {
  const original = globalThis.fetch;
  globalThis.fetch = undefined; // the environment has no network API at all
  try {
    const u = await runUnifiedAssessment(demoProject(), 'demo', { nvd: null, notRunReason: 'Network access to NVD was not allowed, so no request was made.' });
    assert.strictEqual(u.vulnerability.status, 'not-run');
    assert.deepStrictEqual(u.crossReferences, []);
    assert.ok(u.local.stride.threats.length > 0);
    const text = formatUnifiedReport(u).join('\n');
    assert.match(text, /Vulnerability stage: NOT-RUN — Network access to NVD was not allowed/);
    assert.match(text, /Dependency vulnerability assessment \(NVD\): NOT AVAILABLE/);
    assert.match(text, /no CVE conclusion can be drawn/);
    assert.match(formatUnifiedSummary(u), /CVE lookup not-run/);
  } finally { globalThis.fetch = original; }
});

test('NVD unavailable during a unified run: stage is INCOMPLETE, local results intact, no exception, clear warning', async () => {
  const root = makeProject({ 'package.json': JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.20', express: '4.17.1', axios: '1.0.0', moment: '2.29.0' } }), Dockerfile: 'FROM node:latest\n' });
  const alone = await analyzeProject(root, 'demo');
  const u = await runUnifiedAssessment(root, 'demo', { nvd: { client: client(async () => { throw new Error('connect ECONNREFUSED'); }) } });
  assert.strictEqual(u.vulnerability.status, 'incomplete');
  assert.deepStrictEqual(u.local.stride, alone.stride);
  assert.deepStrictEqual(u.crossReferences, []);
  const text = formatUnifiedReport(u).join('\n');
  assert.match(text, /vulnerability stage is INCOMPLETE/);
  assert.match(text, /NVD appears to be unavailable/);
  assert.ok(!/CVE findings \(NVD\): 0 affected/.test(text) || /INCOMPLETE/.test(text));
});

test('an unexpected failure inside the NVD stage becomes a FAILED stage; local results survive', async () => {
  const stage = await runVulnerabilityStage(inv([dep({ name: 'lodash', version: '4.17.20' })]), 'p', { client: client(byProduct([])), onProgress: () => { throw new Error('boom'); } });
  assert.strictEqual(stage.status, 'failed');
  assert.match(stage.reason, /failed unexpectedly: boom/);
  const local = await analyzeProject(demoProject(), 'demo');
  const u = assembleUnifiedAssessment(local, stage);
  assert.strictEqual(u.crossReferences.length, 0);
  assert.match(formatUnifiedReport(u).join('\n'), /Vulnerability stage: FAILED/);
});

test('cross-references degrade safely: a dependency with no architecture component is reported as unlinked; corrupt data is a warning, not a crash', async () => {
  const root = demoProject();
  const local = await analyzeProject(root, 'demo');
  const stage = await runVulnerabilityStage(local.technology, 'demo', { client: client(byProduct([])) });
  const stripped = { ...local, architecture: { ...local.architecture, components: local.architecture.components.filter((c) => c.type !== 'Library/Dependency') } };
  const u = assembleUnifiedAssessment(stripped, stage);
  assert.ok(u.crossReferences.length > 0 && u.crossReferences.every((x) => x.componentId === null && /no component/.test(x.note)));
  const broken = assembleUnifiedAssessment({ ...local, architecture: null }, stage);
  assert.ok(broken.warnings.some((w) => /Cross-references could not be built/.test(w)));
  assert.doesNotThrow(() => formatUnifiedReport({ ...broken, local }));
});

test('every detected dependency has an architecture component under libraryComponentId (guards against id-scheme drift)', async () => {
  const root = makeProject({
    'package.json': JSON.stringify({ name: 'a', dependencies: { lodash: '4.17.20' }, devDependencies: { typescript: '^5' } }),
    'requirements.txt': 'django==3.2.0\nrequests>=2.0\n',
    'pom.xml': '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>',
    'go.mod': 'module x\n\ngo 1.21\n\nrequire golang.org/x/crypto v0.1.0\n',
    'Cargo.toml': '[package]\nname = "c"\nversion = "0.1.0"\n\n[dependencies]\ntokio = "1.0"\n',
  });
  const local = await analyzeProject(root, 'multi');
  assert.ok(local.technology.dependencies.length >= 6);
  const ids = new Set(local.architecture.components.map((c) => c.id));
  for (const d of local.technology.dependencies) assert.ok(ids.has(libraryComponentId(d)), `${d.ecosystem}:${d.name} has no component`);
});

test('multi-ecosystem workflow: Java/Python/Go findings link to their components and keep ecosystem-specific matching', async () => {
  const root = makeProject({
    'pom.xml': '<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>',
    'requirements.txt': 'django==3.2.0\n',
  });
  const log4j = nvdCve('CVE-2021-44228', 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*', '2.15.0');
  const django = nvdCve('CVE-2021-35042', 'cpe:2.3:a:djangoproject:django:*:*:*:*:*:*:*:*', '3.2.5');
  const f = async (url) => new Response(body(url.includes('apache%3Alog4j') ? [log4j] : url.includes('djangoproject') ? [django] : []));
  const u = await runUnifiedAssessment(root, 'multi', { nvd: { client: client(f) } });
  const by = Object.fromEntries(u.crossReferences.map((x) => [x.dependency.name, x]));
  assert.strictEqual(by['org.apache.logging.log4j:log4j-core'].findings[0].cveId, 'CVE-2021-44228');
  assert.strictEqual(by['org.apache.logging.log4j:log4j-core'].findings[0].confidence, 'Medium', 'family-wide CPE caps confidence');
  assert.strictEqual(by.django.findings[0].cveId, 'CVE-2021-35042');
  assert.ok(by.django.componentId.startsWith('lib:Python|'));
  assert.ok(!u.crossReferences.some((x) => x.findings.some((fd) => fd.cveId === by.django.findings[0].cveId) && x.dependency.name !== 'django'), 'a CVE is attached only to its own dependency');
});

test('unknown / unusable versions and unmapped packages never gain findings or imply safety', async () => {
  const root = makeProject({ 'package.json': JSON.stringify({ dependencies: { lodash: '*', express: 'latest', 'left-pad': '1.0.0', moment: '^2.29.0' } }) });
  const u = await runUnifiedAssessment(root, 'p', { nvd: { client: client(byProduct([])) } });
  const st = Object.fromEntries(u.vulnerability.assessment.dependencies.map((d) => [d.name, d.status]));
  assert.deepStrictEqual(st, { lodash: 'VERSION_NOT_EVALUABLE', express: 'VERSION_NOT_EVALUABLE', 'left-pad': 'NO_CPE_MAPPING', moment: 'ASSESSED' });
  assert.deepStrictEqual(u.crossReferences, []);
  assert.match(formatUnifiedReport(u).join('\n'), /not evidence|NOT a statement that they are safe/);
});

/* ================================ report ================================ */

test('unified report: ordered sections, separate counts, explicit non-merging statement, no recommendations invented', async () => {
  const u = await runUnifiedAssessment(demoProject(), 'demo', { nvd: { client: client(byProduct([])) } });
  const lines = formatUnifiedReport(u);
  const text = lines.join('\n');
  const at = (re) => lines.findIndex((l) => re.test(l));
  const order = [/^=== Unified security assessment/, /^Overview/, /STRIDE threat analysis|=== STRIDE/i, /Risk assessment/i, /Dependency vulnerability assessment \(V0\.7/, /^Cross-reference:/, /^Recommendations/].map(at);
  assert.ok(order.every((i) => i >= 0), `missing section: ${order}`);
  assert.deepStrictEqual([...order].sort((a, b) => a - b), order, 'sections appear in the documented order');
  assert.match(text, /NOT merged into one score and nothing is counted twice/);
  assert.match(text, /does not define mitigation recommendations; none are shown/);
  assert.match(text, /CVE findings \(NVD\): 1 affected, 1 possibly affected/);
  assert.ok(!/overall risk|combined risk|total score/i.test(text));
  assert.match(formatUnifiedSummary(u), /not combined/);
});

test('unified report: hostile names and NVD text cannot inject lines; an API key never appears', async () => {
  const hostile = nvdCve('CVE-2021-23337', 'cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*', '4.17.21');
  hostile.cve.descriptions[0].value = 'bad\nINJECTED\u001b[31m red\u2028x';
  const root = makeProject({ 'package.json': JSON.stringify({ name: 'evil\nname', dependencies: { lodash: '4.17.20' } }) });
  const f = async () => new Response(body([hostile]));
  const u = await runUnifiedAssessment(root, 'evil\nname', { nvd: { client: client(f, { apiKey: KEY }) } });
  const lines = formatUnifiedReport(u);
  assert.ok(lines.every((l) => !/[\u0000-\u001f\u2028\u2029]/.test(l)));
  assert.ok(!lines.some((l) => l === 'INJECTED'));
  assert.ok(!JSON.stringify([lines, u.vulnerability.reason, u.warnings]).includes(KEY));
});

test('cache: a second unified run makes no NVD requests', async () => {
  const cache = new NvdCache({ m: new Map(), get(k) { return this.m.get(k); }, update(k, v) { this.m.set(k, JSON.parse(JSON.stringify(v))); } });
  const root = demoProject();
  const c1 = []; await runUnifiedAssessment(root, 'demo', { nvd: { client: client(byProduct(c1)), cache } });
  const c2 = []; const u = await runUnifiedAssessment(root, 'demo', { nvd: { client: client(byProduct(c2)), cache } });
  assert.strictEqual(c1.length, 2);
  assert.strictEqual(c2.length, 0);
  assert.strictEqual(u.vulnerability.assessment.stats.cacheHits, 2);
  assert.strictEqual(u.crossReferences.length, 2);
});

/* ================================ VS Code command (mocked vscode, mocked NVD) ================================ */

function mockVscode({ folders, consent } = {}) {
  const ui = { out: [], info: [], warn: [], err: [], modal: [] };
  const handlers = {};
  const mock = {
    ProgressLocation: { Notification: 15 },
    window: {
      createOutputChannel: (name) => ({ name, appendLine: (l) => ui.out.push(l), clear: () => { ui.out.length = 0; }, show() {}, dispose() {} }),
      showInformationMessage: async (m, opts) => { if (opts && opts.modal) { ui.modal.push(m); return consent; } ui.info.push(m); },
      showWarningMessage: (m) => ui.warn.push(m), showErrorMessage: (m) => ui.err.push(m),
      showInputBox: async () => undefined,
      withProgress: async (o, task) => task({ report() {} }, { onCancellationRequested: () => ({ dispose() {} }) }),
    },
    workspace: { workspaceFolders: folders },
    commands: { registerCommand: (id, h) => { handlers[id] = h; return { dispose() {} }; } },
  };
  return { mock, ui, handlers };
}
function activate(mock, ctx) {
  const originalLoad = Module._load;
  Module._load = function (request, ...rest) { return request === 'vscode' ? mock : originalLoad.call(this, request, ...rest); };
  try {
    for (const k of Object.keys(require.cache)) if (k.startsWith(OUT)) delete require.cache[k];
    const context = ctx ?? { subscriptions: [], globalState: (() => { const m = new Map(); return { m, get: (k) => m.get(k), update: (k, v) => { if (v === undefined) m.delete(k); else m.set(k, JSON.parse(JSON.stringify(v))); } }; })(), secrets: (() => { const m = new Map(); return { m, get: async (k) => m.get(k), store: async (k, v) => { m.set(k, v); }, delete: async (k) => { m.delete(k); } }; })() };
    require(path.join(OUT, 'main.js')).activate(context);
    return context;
  } finally { Module._load = originalLoad; }
}
const withFetch = async (fn, run) => { const o = globalThis.fetch; globalThis.fetch = fn; try { return await run(); } finally { globalThis.fetch = o; } };
const UNIFIED = 'securityArchitectureAssessment.runUnifiedAssessment';
const folderFor = (root) => [{ name: 'demo', uri: { scheme: 'file', fsPath: root } }];
const oneMapped = () => makeProject({ 'package.json': JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.20' } }), Dockerfile: 'FROM node:latest\n' });

test('command registration: unified command is registered and declared; V0.6 and V0.7 commands still present', () => {
  const { mock, handlers } = mockVscode({ folders: [] });
  activate(mock);
  assert.deepStrictEqual(Object.keys(handlers).sort(), [
    'securityArchitectureAssessment.analyzeProject', 'securityArchitectureAssessment.assessVulnerabilities',
    'securityArchitectureAssessment.clearNvdApiKey', 'securityArchitectureAssessment.revokeNvdConsent',
    'securityArchitectureAssessment.runUnifiedAssessment', 'securityArchitectureAssessment.setNvdApiKey',
  ]);
  const pkg = require('../package.json');
  assert.deepStrictEqual(pkg.contributes.commands.map((c) => c.command).sort(), Object.keys(handlers).sort());
  for (const id of Object.keys(handlers)) assert.ok(pkg.activationEvents.includes(`onCommand:${id}`), id);
});

test('command: consent is requested first; on Allow the unified report shows all sections and cross-references', async () => {
  const { mock, ui, handlers } = mockVscode({ folders: folderFor(oneMapped()), consent: 'Allow' });
  const ctx = activate(mock);
  const calls = [];
  await withFetch(byProduct(calls), () => handlers[UNIFIED]());
  assert.strictEqual(ui.modal.length, 1);
  assert.strictEqual(calls.length, 1);
  assert.ok(!calls[0].includes('apiKey'));
  const text = ui.out.join('\n');
  assert.match(text, /=== Unified security assessment ===/);
  assert.match(text, /CVE-2021-23337 — AFFECTED/);
  assert.match(text, /Cross-reference: vulnerable dependencies/);
  assert.ok(ui.info.some((m) => /Unified assessment: \d+ STRIDE candidate threat\(s\).*1 affected/.test(m)));
  assert.ok(ctx.globalState.m.size >= 1);
});

test('command: declining consent still delivers the full local assessment and makes no request', async () => {
  const { mock, ui, handlers } = mockVscode({ folders: folderFor(oneMapped()), consent: undefined });
  activate(mock);
  let n = 0;
  await withFetch(async () => { n++; return new Response(body([])); }, () => handlers[UNIFIED]());
  assert.strictEqual(n, 0);
  const text = ui.out.join('\n');
  assert.match(text, /STRIDE/);
  assert.match(text, /Vulnerability stage: NOT-RUN — Network access to NVD was not allowed/);
  assert.ok(ui.warn.some((m) => /CVE lookup not-run/.test(m)));
});

test('command: no mapped dependencies means no consent prompt and no request', async () => {
  const { mock, ui, handlers } = mockVscode({ folders: folderFor(makeProject({ 'package.json': JSON.stringify({ dependencies: { 'left-pad': '1.0.0' } }) })) });
  activate(mock);
  let n = 0;
  await withFetch(async () => { n++; return new Response(body([])); }, () => handlers[UNIFIED]());
  assert.strictEqual(n, 0);
  assert.strictEqual(ui.modal.length, 0);
  assert.match(ui.out.join('\n'), /did not contact NVD|NVD was not contacted/);
});

test('command: NVD unreachable -> warning, local report shown, extension does not crash', async () => {
  const { mock, ui, handlers } = mockVscode({ folders: folderFor(oneMapped()), consent: 'Allow' });
  activate(mock);
  const realSetTimeout = global.setTimeout; global.setTimeout = (fn, ms, ...a) => realSetTimeout(fn, ms > 1000 ? 0 : ms, ...a);
  try { await withFetch(async () => { throw new Error('getaddrinfo ENOTFOUND'); }, () => handlers[UNIFIED]()); } finally { global.setTimeout = realSetTimeout; }
  assert.deepStrictEqual(ui.err, []);
  assert.ok(ui.warn.some((m) => /INCOMPLETE/.test(m)));
  const text = ui.out.join('\n');
  assert.match(text, /vulnerability stage is INCOMPLETE/);
  assert.match(text, /STRIDE/);
});

test('command: stored API key is used only as a header and never appears in the report or messages', async () => {
  const { mock, ui, handlers } = mockVscode({ folders: folderFor(oneMapped()), consent: 'Allow' });
  const ctx = activate(mock);
  ctx.secrets.m.set('securityArchitectureAssessment.nvdApiKey', KEY);
  const seen = [];
  await withFetch(async (url, init) => { seen.push({ url, h: init.headers }); return new Response(body([LODASH])); }, () => handlers[UNIFIED]());
  assert.strictEqual(seen[0].h.apiKey, KEY);
  assert.ok(!seen[0].url.includes(KEY));
  assert.ok(!JSON.stringify([ui.out, ui.info, ui.warn, ui.err]).includes(KEY));
});

test('command: no workspace / remote workspace / unreadable workspace are reported cleanly with no request', async () => {
  for (const [folders, re] of [[undefined, /open a workspace/], [[{ name: 'r', uri: { scheme: 'vscode-remote', fsPath: '/x' } }], /only local workspace folders/], [folderFor('/definitely/not/a/real/path-xyz'), /./]]) {
    const { mock, ui, handlers } = mockVscode({ folders });
    activate(mock);
    let n = 0;
    await withFetch(async () => { n++; return new Response(body([])); }, () => handlers[UNIFIED]());
    assert.strictEqual(n, 0);
    assert.ok([...ui.warn, ...ui.err].some((m) => re.test(m)), String(re));
  }
});

test('Analyze Project (V0.6 command) is still offline and unchanged through the new entry point', async () => {
  const { mock, ui, handlers } = mockVscode({ folders: folderFor(oneMapped()) });
  activate(mock);
  let n = 0;
  await withFetch(async () => { n++; throw new Error('no'); }, () => handlers['securityArchitectureAssessment.analyzeProject']());
  assert.strictEqual(n, 0);
  assert.match(ui.out.join('\n'), /Risk assessment completed successfully\./);
  assert.ok(!/Unified security assessment/.test(ui.out.join('\n')));
});

test('hygiene: network code is still confined to nvdClient.ts and no new dependencies were added', () => {
  const fs = require('fs');
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  for (const f of walk(path.join(__dirname, '..', 'src')).filter((x) => x.endsWith('.ts'))) {
    const rel = path.relative(path.join(__dirname, '..', 'src'), f).replace(/\\/g, '/');
    const src = fs.readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    if (rel !== 'vulnerability/nvdClient.ts') assert.ok(!/\bfetch\s*\(|XMLHttpRequest|from ['"]https?['"]/.test(src), `${rel} performs network I/O`);
    assert.ok(!/osv\.dev/i.test(src));
    if (!/^(assessment|vulnerability)\//.test(rel) && rel !== 'main.ts' && rel !== 'index.ts') assert.ok(!/assessment\/|vulnerability\//.test(src), `${rel} must not import backend-integration code`);
  }
  assert.deepStrictEqual(Object.keys(require('../package.json').dependencies), ['smol-toml']);
});
