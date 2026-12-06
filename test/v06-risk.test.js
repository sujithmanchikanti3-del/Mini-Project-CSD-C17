// V0.6: deterministic risk scoring (calculation, bands, policy, assessment, summary, determinism, separation).
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const path = require('path');
const { makeProject, OUT } = require('./helpers');
const { analyzeProject } = require(path.join(OUT, 'analyzeProject.js'));
const { analyzeStride } = require(path.join(OUT, 'stride', 'strideAnalyzer.js'));
const { STRIDE_RULES } = require(path.join(OUT, 'stride', 'strideRules.js'));
const { formatStrideReport } = require(path.join(OUT, 'stride', 'formatStrideAnalysis.js'));
const { riskScore, categorize, isValidRating, validateProfile, assessThreat, assessRisk, summarizeRisk, emptyRiskAnalysis } = require(path.join(OUT, 'risk', 'riskScoring.js'));
const { RISK_BANDS, DEFAULT_RISK_POLICY, RISK_LIMITATIONS, LIKELIHOOD_SCALE, IMPACT_SCALE } = require(path.join(OUT, 'risk', 'riskPolicy.js'));
const { RISK_CATEGORIES } = require(path.join(OUT, 'risk', 'types.js'));
const { formatRiskReport } = require(path.join(OUT, 'risk', 'formatRiskAssessment.js'));

/* ------------------------------ helpers ------------------------------ */

const node = (deps, extra = {}) => ({ 'package.json': JSON.stringify({ dependencies: deps, ...extra }) });
async function run(files) {
  const r = await analyzeProject(makeProject(files), 'proj');
  return r;
}
const byRule = (risk, ruleId) => risk.assessments.filter((a) => a.ruleId === `STRIDE-${ruleId}`);
const clone = (x) => JSON.parse(JSON.stringify(x));

const ev = { kind: 'dependency-declaration', source: 'package.json', rule: 'manifest-declares-dependency', description: 'evidence from package.json' };
const threat = (over = {}) => ({
  id: 'threat:STRIDE-X-001|app:.', ruleId: 'STRIDE-X-001', category: 'Spoofing', title: 'a title', description: 'a description', basis: 'observed',
  target: { kind: 'component', id: 'app:.', name: 'proj' }, relatedComponentIds: [], relatedRelationshipIds: [],
  observations: [{ statement: 'an observation', evidence: [ev] }], assumptions: [], limitations: ['a limitation'], ...over,
});
const comp = (id, type, name, extra = {}) => ({ id, type, name, certainty: 'inferred', evidence: [ev], technologies: [], uncertainty: [], ...extra });
const model = (components, relationships = []) => ({ workspaceName: 'm', components, relationships, warnings: [] });
const emptyModel = model([comp('app:.', 'Application', 'proj')]);
const factor = (min, baseline, max) => ({ min, baseline, max, rationale: { min: 'best case reason', baseline: 'baseline reason', max: 'worst case reason' } });
const policyFor = (ruleId, L, I, extra = {}) => ({ version: 99, profiles: { [ruleId]: { ruleId, likelihood: factor(...L), impact: { kind: 'fixed', profile: factor(...I) }, drivers: ['an unknown driver'], ...extra } } });
const stride = (threats, notAssessed = [], warnings = []) => ({ threats, notAssessed, limitations: [], warnings });

/* ============================== calculation ============================== */

test('riskScore: likelihood x impact for every combination 1..5', () => {
  for (let l = 1; l <= 5; l++) for (let i = 1; i <= 5; i++) assert.strictEqual(riskScore(l, i), l * i);
});

test('riskScore: minimum 1, maximum 25, and invalid ratings are rejected (never clamped)', () => {
  assert.strictEqual(riskScore(1, 1), 1);
  assert.strictEqual(riskScore(5, 5), 25);
  assert.strictEqual(categorize(riskScore(1, 1)), 'Low');
  assert.strictEqual(categorize(riskScore(5, 5)), 'Critical');
  for (const bad of [0, 6, -1, 1.5, 2.0000001, NaN, Infinity, '3', null, undefined, {}]) {
    assert.throws(() => riskScore(bad, 3), RangeError, `likelihood ${String(bad)}`);
    assert.throws(() => riskScore(3, bad), RangeError, `impact ${String(bad)}`);
  }
});

test('isValidRating: boundaries 1 and 5 accepted; 0, 6, fractions, NaN and non-numbers rejected', () => {
  for (const ok of [1, 2, 3, 4, 5]) assert.strictEqual(isValidRating(ok), true);
  for (const bad of [0, 6, 1.5, -2, NaN, Infinity, '3', null, undefined, true]) assert.strictEqual(isValidRating(bad), false, String(bad));
});

/* ============================== bands ============================== */

test('categorize: every band boundary (4/5, 9/10, 16/17) and all four categories', () => {
  const expected = { 1: 'Low', 4: 'Low', 5: 'Medium', 9: 'Medium', 10: 'High', 16: 'High', 17: 'Critical', 25: 'Critical' };
  for (const [score, category] of Object.entries(expected)) assert.strictEqual(categorize(Number(score)), category, score);
  assert.deepStrictEqual([...new Set(Array.from({ length: 25 }, (_, i) => categorize(i + 1)))], ['Low', 'Medium', 'High', 'Critical']);
});

test('categorize: the documented thresholds, exactly (1-4 Low, 5-9 Medium, 10-16 High, 17-25 Critical)', () => {
  assert.deepStrictEqual(RISK_BANDS.map((b) => [b.category, b.min, b.max]), [['Low', 1, 4], ['Medium', 5, 9], ['High', 10, 16], ['Critical', 17, 25]]);
  assert.deepStrictEqual(RISK_BANDS.map((b) => b.category), [...RISK_CATEGORIES]);
  for (let s = 1; s <= 25; s++) assert.strictEqual(RISK_BANDS.filter((b) => s >= b.min && s <= b.max).length, 1, `score ${s} lies in exactly one band`);
  for (let k = 1; k < RISK_BANDS.length; k++) assert.strictEqual(RISK_BANDS[k].min, RISK_BANDS[k - 1].max + 1, 'bands are contiguous');
});

test('only 14 products of two ratings are attainable, so 17-19 never occur; Critical needs 20 or 25', () => {
  const products = [...new Set([1, 2, 3, 4, 5].flatMap((l) => [1, 2, 3, 4, 5].map((i) => riskScore(l, i))))].sort((a, b) => a - b);
  assert.deepStrictEqual(products, [1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 15, 16, 20, 25]);
  const per = Object.fromEntries(RISK_CATEGORIES.map((c) => [c, products.filter((p) => categorize(p) === c)]));
  assert.deepStrictEqual(per, { Low: [1, 2, 3, 4], Medium: [5, 6, 8, 9], High: [10, 12, 15, 16], Critical: [20, 25] });
});

test('categorize rejects scores outside 1..25 and non-integers', () => {
  for (const bad of [0, 26, -3, 4.5, NaN, Infinity, '12', undefined]) assert.throws(() => categorize(bad), RangeError, String(bad));
});

test('all four risk categories are produced end to end by assessThreat (injected policy)', () => {
  const cases = [['Low', [1, 1, 1], [1, 1, 1], 1], ['Medium', [2, 2, 2], [3, 3, 3], 6], ['High', [3, 3, 3], [4, 4, 4], 12], ['Critical', [5, 5, 5], [4, 4, 4], 20], ['Critical', [5, 5, 5], [5, 5, 5], 25]];
  for (const [category, L, I, score] of cases) {
    const a = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', L, I));
    assert.strictEqual(a.status, 'scored');
    assert.deepStrictEqual([a.risk.baseline, a.risk.min, a.risk.max], [score, score, score]);
    assert.deepStrictEqual([a.risk.baselineCategory, a.risk.minCategory, a.risk.maxCategory], [category, category, category]);
    assert.strictEqual(a.risk.spansCategories, false);
  }
});

test('likelihood and impact boundaries: ratings at 1 and 5 are accepted; 0, 6 and fractions make the profile invalid (not scored)', () => {
  const ok = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', [1, 1, 5], [1, 3, 5]));
  assert.strictEqual(ok.status, 'scored');
  assert.deepStrictEqual([ok.risk.min, ok.risk.baseline, ok.risk.max], [1, 3, 25]);
  for (const [L, I] of [[[0, 1, 2], [1, 1, 1]], [[1, 1, 6], [1, 1, 1]], [[1, 1.5, 2], [1, 1, 1]], [[1, 1, 1], [0, 1, 1]], [[1, 1, 1], [1, 1, 6]]]) {
    const a = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', L, I));
    assert.strictEqual(a.status, 'not-scored', JSON.stringify([L, I]));
    assert.match(a.notScoredReason, /invalid/);
    assert.strictEqual(a.risk, undefined);
  }
});

/* ============================== policy ============================== */

const APPROVED = { // the approved, provisional rule-default table: [min, baseline, max]
  'STRIDE-S-001': { L: [2, 4, 4], I: [3, 3, 5] }, 'STRIDE-S-002': { L: [1, 2, 2], I: [3, 3, 4] },
  'STRIDE-T-001': { L: [2, 3, 3], I: { 'build-base-image': [2, 3, 3], 'compose-service': [3, 3, 4] } },
  'STRIDE-T-002': { L: [2, 2, 3], I: [3, 4, 5] }, 'STRIDE-T-003': { L: [2, 3, 3], I: [3, 4, 5] }, 'STRIDE-T-004': { L: [1, 2, 3], I: [3, 4, 5] },
  'STRIDE-R-001': { L: [2, 3, 4], I: [2, 2, 3] }, 'STRIDE-R-002': { L: [2, 2, 3], I: [2, 2, 3] },
  'STRIDE-I-001': { L: [1, 2, 3], I: [3, 4, 5] }, 'STRIDE-I-002': { L: [1, 2, 3], I: { Database: [3, 4, 5], 'External Service': [2, 3, 4] } },
  'STRIDE-I-003': { L: [2, 3, 3], I: [2, 3, 4] }, 'STRIDE-D-001': { L: [2, 3, 4], I: [2, 3, 3] },
  'STRIDE-D-002': { L: [2, 3, 3], I: { Database: [3, 3, 4], 'External Service': [2, 2, 3] } },
  'STRIDE-E-001': { L: [2, 3, 3], I: [3, 4, 5] }, 'STRIDE-E-002': { L: [1, 2, 3], I: [3, 4, 5] },
};
const triplet = (f) => [f.min, f.baseline, f.max];
const impactTriplets = (p) => (p.impact.kind === 'fixed' ? triplet(p.impact.profile) : Object.fromEntries(Object.entries(p.impact.variants).map(([k, v]) => [k, triplet(v)])));
const allFactors = (p) => [['likelihood', p.likelihood], ...(p.impact.kind === 'fixed' ? [['impact', p.impact.profile]] : Object.entries(p.impact.variants).map(([k, v]) => [`impact[${k}]`, v]))];

test('policy completeness: every V0.5 STRIDE rule has exactly one risk profile and there are no orphans', () => {
  const ruleIds = STRIDE_RULES.map((r) => r.id).sort();
  assert.strictEqual(ruleIds.length, 15);
  assert.deepStrictEqual(Object.keys(DEFAULT_RISK_POLICY.profiles).sort(), ruleIds);
  for (const [key, p] of Object.entries(DEFAULT_RISK_POLICY.profiles)) assert.strictEqual(p.ruleId, key);
});

test('policy invariants: integers 1..5, min <= baseline <= max, every one of the six values has a written rationale, drivers listed', () => {
  for (const p of Object.values(DEFAULT_RISK_POLICY.profiles)) {
    assert.deepStrictEqual(validateProfile(p), [], p.ruleId);
    assert.ok(p.drivers.length >= 2 && p.drivers.every((d) => d.length > 20), `${p.ruleId} drivers`);
    for (const [name, f] of allFactors(p)) {
      for (const k of ['min', 'baseline', 'max']) {
        assert.ok(Number.isInteger(f[k]) && f[k] >= 1 && f[k] <= 5, `${p.ruleId} ${name}.${k}`);
        assert.ok(f.rationale[k].length >= 30, `${p.ruleId} ${name}.rationale.${k} is a real sentence`);
        assert.ok(!f.rationale[k].includes('|') && !/\n/.test(f.rationale[k]), `${p.ruleId} ${name}.rationale.${k} is table-safe`);
      }
      assert.ok(f.min <= f.baseline && f.baseline <= f.max, `${p.ruleId} ${name}`);
    }
  }
});

test('policy is exactly the approved provisional table (pinned so no rating changes silently)', () => {
  for (const [ruleId, exp] of Object.entries(APPROVED)) {
    const p = DEFAULT_RISK_POLICY.profiles[ruleId];
    assert.deepStrictEqual(triplet(p.likelihood), exp.L, `${ruleId} likelihood`);
    const impact = impactTriplets(p);
    assert.deepStrictEqual(impact, Array.isArray(exp.I) ? exp.I : exp.I, `${ruleId} impact`);
  }
});

test('policy never claims certainty: every rule has a spread in likelihood or impact; scales cover 1..5', () => {
  for (const p of Object.values(DEFAULT_RISK_POLICY.profiles)) {
    assert.ok(allFactors(p).some(([, f]) => f.min < f.max), `${p.ruleId} has no range at all`);
  }
  assert.deepStrictEqual(Object.keys(LIKELIHOOD_SCALE), ['1', '2', '3', '4', '5']);
  assert.deepStrictEqual(Object.keys(IMPACT_SCALE), ['1', '2', '3', '4', '5']);
});

test('only the four control-absence rules carry the missing-evidence note', () => {
  const withNote = Object.values(DEFAULT_RISK_POLICY.profiles).filter((p) => p.missingEvidenceNote).map((p) => p.ruleId).sort();
  assert.deepStrictEqual(withNote, ['STRIDE-D-001', 'STRIDE-E-001', 'STRIDE-R-001', 'STRIDE-S-001']);
  for (const p of Object.values(DEFAULT_RISK_POLICY.profiles).filter((x) => x.missingEvidenceNote)) assert.match(p.missingEvidenceNote, /not treated as proof/);
});

test('validateProfile detects every kind of malformed profile', () => {
  const good = () => clone(DEFAULT_RISK_POLICY.profiles['STRIDE-S-001']);
  assert.deepStrictEqual(validateProfile(good()), []);
  const bad = (mutate) => { const p = good(); mutate(p); return validateProfile(p).join(' | '); };
  assert.match(bad((p) => { p.likelihood.min = 5; }), /min <= baseline <= max/);
  assert.match(bad((p) => { p.likelihood.max = 6; }), /likelihood\.max is not an integer from 1 to 5/);
  assert.match(bad((p) => { p.likelihood.baseline = 2.5; }), /likelihood\.baseline is not an integer/);
  assert.match(bad((p) => { p.impact.profile.rationale.min = ''; }), /impact\.rationale\.min is missing/);
  assert.match(bad((p) => { p.likelihood.rationale = undefined; }), /rationale\.baseline is missing/);
  assert.match(bad((p) => { p.drivers = []; }), /drivers are missing/);
  assert.match(bad((p) => { p.ruleId = ''; }), /ruleId is missing/);
  assert.match(bad((p) => { p.impact = { kind: 'by-target-type', variants: {} }; }), /no variants/);
});

/* ============================== narrowing (the only two observed facts used) ============================== */

const FIXTURE = { ...node({ express: '^4', pg: '*', stripe: '^14' }), Dockerfile: 'FROM node:latest\n', 'docker-compose.yml': 'services:\n  db:\n    image: postgres\n' };

test('T-001 narrows the impact by container role: build base image 2/3/3, compose service 3/3/4', async () => {
  const { risk } = await run(FIXTURE);
  const build = byRule(risk, 'T-001').find((a) => a.target.name === 'node:latest');
  const svc = byRule(risk, 'T-001').find((a) => a.target.name === 'db');
  assert.deepStrictEqual([build.impact.min, build.impact.baseline, build.impact.max], [2, 3, 3]);
  assert.deepStrictEqual([svc.impact.min, svc.impact.baseline, svc.impact.max], [3, 3, 4]);
  assert.match(build.impact.narrowedBy, /Dockerfile build base image \(container role: build-base-image\)/);
  assert.match(svc.impact.narrowedBy, /compose service \(container role: compose-service\)/);
  assert.strictEqual(build.impact.basis, 'narrowed-by-observation');
  assert.strictEqual(build.likelihood.basis, 'rule-default');
  assert.deepStrictEqual([build.risk.min, build.risk.baseline, build.risk.max], [4, 9, 9]);
  assert.deepStrictEqual([svc.risk.min, svc.risk.baseline, svc.risk.max], [6, 9, 12]);
  assert.deepStrictEqual([build.risk.minCategory, build.risk.maxCategory, svc.risk.minCategory, svc.risk.maxCategory], ['Low', 'Medium', 'Medium', 'High']);
});

test('I-002 and D-002 narrow the impact by target type; E-002 applies to databases only', async () => {
  const { risk } = await run(FIXTURE);
  const t = (rule, name) => byRule(risk, rule).find((a) => a.target.name === name);
  assert.deepStrictEqual(impactTriplets({ impact: { kind: 'fixed', profile: t('I-002', 'pg → PostgreSQL').impact } }), [3, 4, 5]);
  assert.deepStrictEqual(triplet(t('I-002', 'stripe → Stripe').impact), [2, 3, 4]);
  assert.deepStrictEqual(triplet(t('D-002', 'pg → PostgreSQL').impact), [3, 3, 4]);
  assert.deepStrictEqual(triplet(t('D-002', 'stripe → Stripe').impact), [2, 2, 3]);
  assert.match(t('I-002', 'stripe → Stripe').impact.narrowedBy, /targets "Stripe", a External Service component \(certainty: inferred\)/);
  assert.deepStrictEqual(byRule(risk, 'E-002').map((a) => a.target.name), ['pg → PostgreSQL']);
  assert.deepStrictEqual([t('I-002', 'pg → PostgreSQL').risk.baseline, t('I-002', 'pg → PostgreSQL').risk.min, t('I-002', 'pg → PostgreSQL').risk.max], [8, 3, 15]);
  assert.deepStrictEqual([t('I-002', 'stripe → Stripe').risk.baseline, t('I-002', 'stripe → Stripe').risk.min, t('I-002', 'stripe → Stripe').risk.max], [6, 2, 12]);
});

test('narrowing evidence: the observed model fact (target component evidence) is added to the assessment evidence', async () => {
  const r = await run(FIXTURE);
  const a = byRule(r.risk, 'I-002').find((x) => x.target.name === 'stripe → Stripe');
  const stripe = r.architecture.components.find((c) => c.name === 'Stripe');
  for (const e of stripe.evidence) assert.ok(a.evidence.some((x) => JSON.stringify(x) === JSON.stringify(e)), 'target component evidence present');
});

/* ============================== status, assumptions, manual review ============================== */

test('assumption-dependent threats are PROVISIONAL and always require manual review, even when the range is a single category', async () => {
  const { risk } = await run(FIXTURE);
  const prov = risk.assessments.filter((a) => a.basis === 'assumption-dependent');
  assert.ok(prov.length > 10);
  for (const a of prov) {
    assert.strictEqual(a.uncertainty.label, 'provisional');
    assert.strictEqual(a.uncertainty.manualReview, true);
    assert.match(a.uncertainty.manualReviewReasons[0], /^Assumption-dependent: the baseline is provisional/);
    assert.ok(a.information.assumed.length >= 1);
    assert.ok(a.limitations.some((l) => /conditional on the threat's stated assumptions/.test(l)));
  }
  const single = assessThreat(threat({ basis: 'assumption-dependent', assumptions: ['x'] }), emptyModel, policyFor('STRIDE-X-001', [2, 2, 2], [2, 2, 2]));
  assert.strictEqual(single.risk.spansCategories, false);
  assert.strictEqual(single.uncertainty.label, 'provisional');
  assert.strictEqual(single.uncertainty.manualReview, true, 'still manual review: provisional');
});

test('observed conditions: manual review only when the range spans categories', () => {
  const spans = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', [1, 2, 3], [1, 2, 5]));
  assert.strictEqual(spans.uncertainty.label, 'observed-condition');
  assert.strictEqual(spans.risk.spansCategories, true);
  assert.strictEqual(spans.uncertainty.manualReview, true);
  assert.match(spans.uncertainty.manualReviewReasons[0], /The best case \(1, Low\) and the worst case \(15, High\) fall in different categories/);
  const narrow = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', [2, 3, 3], [2, 2, 3]));
  assert.deepStrictEqual([narrow.risk.min, narrow.risk.max, narrow.risk.minCategory, narrow.risk.maxCategory], [4, 9, 'Low', 'Medium']);
  const settled = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', [3, 3, 4], [3, 3, 3]));
  assert.deepStrictEqual([settled.risk.min, settled.risk.max], [9, 12]);
  const within = assessThreat(threat(), emptyModel, policyFor('STRIDE-X-001', [2, 3, 3], [3, 3, 3]));
  assert.deepStrictEqual([within.risk.min, within.risk.max, within.risk.spansCategories, within.uncertainty.manualReview], [6, 9, false, false]);
});

test('the real profiles never certify a category: every real assessment requires manual review', async () => {
  const { risk } = await run({ ...FIXTURE, 'api/requirements.txt': 'flask\n', ...node({ express: '^4', priv: 'git+https://github.com/o/r.git', pg: '*', stripe: 'latest' }) });
  assert.ok(risk.assessments.length > 15);
  assert.ok(risk.assessments.every((a) => a.uncertainty.manualReview), 'with the current model no threat can be rated with a settled category');
});

/* ============================== missing evidence, unknown and missing information ============================== */

test('missing evidence is never proof of a missing control: the control-absence rating is the policy default and says so', async () => {
  const { risk } = await run(node({ express: '^4' }));
  for (const id of ['S-001', 'R-001', 'D-001', 'E-001']) {
    const [a] = byRule(risk, id);
    assert.ok(a, id);
    assert.ok(a.limitations.some((l) => /absence of a recognised library is weak evidence.*not treated as proof.*did not raise the likelihood/.test(l)), id);
    const p = DEFAULT_RISK_POLICY.profiles[`STRIDE-${id}`];
    assert.deepStrictEqual([a.likelihood.min, a.likelihood.baseline, a.likelihood.max], triplet(p.likelihood), `${id}: likelihood is exactly the policy default`);
  }
});

test('ratings do not move when evidence of absence is added or removed from a threat (missing evidence has no effect on the score)', async () => {
  const r = await run(node({ express: '^4' }));
  const t = r.stride.threats.find((x) => x.ruleId === 'STRIDE-S-001');
  const base = assessThreat(t, r.architecture);
  const more = assessThreat({ ...clone(t), limitations: [...t.limitations, 'Yet another thing that is not visible.', 'And another.'], observations: t.observations.slice(0, 1) }, r.architecture);
  assert.deepStrictEqual(more.risk, base.risk);
  assert.deepStrictEqual(more.likelihood, base.likelihood);
  assert.deepStrictEqual(more.impact, base.impact);
});

test('unknown information is explicit: unknown drivers are listed for every assessment, and ranges (not points) represent them', async () => {
  const { risk } = await run(FIXTURE);
  for (const a of risk.assessments) {
    assert.ok(a.information.unknown.length >= 2, a.ruleId);
    assert.ok(a.information.unknown.every((u) => /\(.*\)\.$|\.$/.test(u)));
    assert.ok(a.likelihood.min < a.likelihood.max || a.impact.min < a.impact.max, `${a.ruleId} carries a range`);
  }
});

test('four-way information split: observed, assumed, unknown drivers and missing information are kept apart', async () => {
  const r = await run(node({ express: '^4' }));
  const t = r.stride.threats.find((x) => x.ruleId === 'STRIDE-S-001');
  const a = byRule(r.risk, 'S-001')[0];
  assert.deepStrictEqual(a.information.observed, t.observations.map((o) => o.statement));
  assert.deepStrictEqual(a.information.assumed, t.assumptions);
  assert.deepStrictEqual(a.information.missing, t.limitations);
  assert.deepStrictEqual(a.information.unknown, DEFAULT_RISK_POLICY.profiles['STRIDE-S-001'].drivers);
  assert.ok(a.information.unknown.every((u) => !a.information.missing.includes(u) && !a.information.assumed.includes(u)));
});

test('evidence is copied from the threat observations (and mutating it never alters the STRIDE result or the model)', async () => {
  const r = await run(FIXTURE);
  const strideBefore = JSON.stringify(r.stride), modelBefore = JSON.stringify(r.architecture);
  const risk = assessRisk(r.stride, r.architecture);
  assert.strictEqual(JSON.stringify(r.stride), strideBefore, 'the STRIDE analysis is not modified');
  assert.strictEqual(JSON.stringify(r.architecture), modelBefore, 'the model is not modified');
  for (const a of risk.assessments) {
    assert.ok(a.evidence.length >= 1);
    const threatEv = r.stride.threats.find((t) => t.id === a.threatId).observations.flatMap((o) => o.evidence).map((e) => JSON.stringify(e));
    for (const e of threatEv) assert.ok(a.evidence.some((x) => JSON.stringify(x) === e), `${a.threatId}: threat evidence present`);
    for (const e of a.evidence) { e.description = 'MUTATED'; if (e.detail) e.detail.name = 'MUTATED'; }
  }
  assert.strictEqual(JSON.stringify(r.stride), strideBefore);
  assert.strictEqual(JSON.stringify(r.architecture), modelBefore);
});

/* ============================== not scored ============================== */

test('a rule with no profile is NOT SCORED with the reason; no rating is invented and manual review is required', () => {
  const a = assessThreat(threat({ ruleId: 'STRIDE-Z-999' }), emptyModel);
  assert.strictEqual(a.status, 'not-scored');
  assert.match(a.notScoredReason, /defines no profile for rule STRIDE-Z-999/);
  assert.deepStrictEqual([a.likelihood, a.impact, a.risk], [undefined, undefined, undefined]);
  assert.deepStrictEqual([a.uncertainty.label, a.uncertainty.manualReview], ['not-scored', true]);
  assert.match(a.limitations[0], /No rating was produced, and none should be inferred/);
  assert.deepStrictEqual(a.information.observed, ['an observation']);
});

test('narrowing needs a fact the model must contain; if it does not, the threat is NOT SCORED (never guessed)', () => {
  const t001 = (target, comps) => assessThreat(threat({ ruleId: 'STRIDE-T-001', target }), model(comps));
  assert.match(t001({ kind: 'component', id: 'ghost', name: 'g' }, []).notScoredReason, /not in the architecture model/);
  assert.match(t001({ kind: 'component', id: 'image:x', name: 'x' }, [comp('image:x', 'Container', 'x')]).notScoredReason, /records no container role for "x"/);
  const i002 = (comps, rels) => assessThreat(threat({ ruleId: 'STRIDE-I-002', target: { kind: 'relationship', id: 'rel:1', name: 'a → b' } }), model(comps, rels));
  assert.match(i002([], []).notScoredReason, /relationship, or its target component, is not in the architecture model/);
  const rel = { id: 'rel:1', type: 'client-library-for', sourceId: 'lib:a', targetId: 'c:b', description: 'd', evidence: [ev] };
  assert.match(i002([comp('lib:a', 'Library/Dependency', 'a'), comp('c:b', 'Container', 'b')], [rel]).notScoredReason, /defines no impact variant for a Container target/);
  assert.strictEqual(i002([comp('lib:a', 'Library/Dependency', 'a'), comp('c:b', 'Database', 'b')], [rel]).status, 'scored');
});

test('an invalid or failing policy never throws: the threat is NOT SCORED with the problems listed', () => {
  const broken = { version: 7, profiles: { 'STRIDE-X-001': { ...policyFor('STRIDE-X-001', [1, 2, 3], [1, 2, 3]).profiles['STRIDE-X-001'], drivers: [] } } };
  const a = assessThreat(threat(), emptyModel, broken);
  assert.strictEqual(a.status, 'not-scored');
  assert.match(a.notScoredReason, /invalid \(drivers are missing\)/);
  const exploding = { version: 7, profiles: { get 'STRIDE-X-001'() { throw new Error('boom in /home/bob/x'); } } };
  const risk = assessRisk(stride([threat()]), emptyModel, exploding);
  assert.strictEqual(risk.assessments[0].status, 'not-scored');
  assert.match(risk.assessments[0].notScoredReason, /Risk assessment failed unexpectedly: boom in <path>/);
  assert.ok(risk.warnings.some((w) => /boom in <path>/.test(w)));
});

/* ============================== summary ============================== */

test('summary arithmetic is exact for a crafted analysis (all four categories, spanning, provisional, not scored)', () => {
  const defs = {
    'R-LOW': { L: [1, 1, 1], I: [1, 1, 1], basis: 'observed' },
    'R-MED': { L: [2, 2, 2], I: [3, 3, 3], basis: 'observed' },
    'R-HIGH': { L: [3, 3, 3], I: [4, 4, 4], basis: 'assumption-dependent' },
    'R-CRIT': { L: [5, 5, 5], I: [4, 4, 4], basis: 'assumption-dependent' },
    'R-SPAN': { L: [1, 2, 3], I: [1, 2, 5], basis: 'assumption-dependent' },
  };
  const policy = { version: 1, profiles: Object.assign({}, ...Object.entries(defs).map(([id, d]) => policyFor(id, d.L, d.I).profiles)) };
  const threats = [...Object.entries(defs).map(([id, d]) => threat({ id: `threat:${id}`, ruleId: id, basis: d.basis, assumptions: d.basis === 'observed' ? [] : ['a'] })), threat({ id: 'threat:R-NONE', ruleId: 'R-NONE' })];
  const risk = assessRisk(stride(threats, [{ ruleId: 'x', category: 'Spoofing', targetId: 't', targetName: 'n', reason: 'r' }, { ruleId: 'y', category: 'Spoofing', targetId: 't', targetName: 'n', reason: 'r2' }]), emptyModel, policy);
  const s = risk.summary;
  assert.deepStrictEqual([s.totalCandidateThreats, s.scored, s.notScored], [6, 5, 1]);
  assert.deepStrictEqual(s.byBaselineCategory, { Low: 2, Medium: 1, High: 1, Critical: 1 });
  assert.deepStrictEqual(s.byWorstCaseCategory, { Low: 1, Medium: 1, High: 2, Critical: 1 });
  assert.deepStrictEqual(s.byBestCaseCategory, { Low: 2, Medium: 1, High: 1, Critical: 1 });
  assert.deepStrictEqual(s.observed, { total: 2, byBaselineCategory: { Low: 1, Medium: 1, High: 0, Critical: 0 } });
  assert.deepStrictEqual(s.provisional, { total: 3, byBaselineCategory: { Low: 1, Medium: 0, High: 1, Critical: 1 } });
  assert.strictEqual(s.rangesSpanningCategories, 1);
  assert.strictEqual(s.manualReview, 4, 'three provisional plus one not scored');
  assert.strictEqual(s.notAssessedByStride, 2);
  assert.deepStrictEqual(summarizeRisk(risk.assessments, 2), s);
});

test('summary invariants on a real project: tallies add up, observed + provisional = scored, manual review is consistent', async () => {
  const { risk } = await run({ ...FIXTURE, 'api/requirements.txt': 'flask\n' });
  const s = risk.summary;
  const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);
  assert.strictEqual(s.totalCandidateThreats, risk.assessments.length);
  assert.strictEqual(s.scored + s.notScored, s.totalCandidateThreats);
  for (const k of ['byBaselineCategory', 'byWorstCaseCategory', 'byBestCaseCategory']) assert.strictEqual(sum(s[k]), s.scored, k);
  assert.strictEqual(s.observed.total + s.provisional.total, s.scored);
  assert.strictEqual(sum(s.observed.byBaselineCategory), s.observed.total);
  assert.strictEqual(sum(s.provisional.byBaselineCategory), s.provisional.total);
  assert.strictEqual(s.manualReview, risk.assessments.filter((a) => a.uncertainty.manualReview).length);
  assert.strictEqual(s.rangesSpanningCategories, risk.assessments.filter((a) => a.risk?.spansCategories).length);
  assert.ok(s.provisional.total >= 1 && s.observed.total >= 1, 'both certainty levels occur');
});

test('there is NO combined project risk score anywhere in the data', async () => {
  const { risk } = await run(FIXTURE);
  const keys = (o, prefix = '') => Object.entries(o).flatMap(([k, v]) => [prefix + k, ...(v && typeof v === 'object' && !Array.isArray(v) ? keys(v, `${prefix}${k}.`) : [])]);
  const bad = keys(risk.summary).concat(keys(risk)).filter((k) => /overall|combined|aggregate|average|\bmean\b|total.?score|project.?risk|grand.?total|sum.?of/i.test(k));
  assert.deepStrictEqual(bad, []);
  assert.ok(RISK_LIMITATIONS.some((l) => /No combined project risk score is calculated/.test(l)));
});

/* ============================== ranking and determinism ============================== */

test('ranking: scored first by worst case, then baseline, then rule id, then threat id; not-scored last', async () => {
  const r = await run({ ...FIXTURE, 'api/requirements.txt': 'flask\n' });
  const extra = { ...r.stride, threats: [...r.stride.threats, threat({ id: 'threat:STRIDE-Z-999|app:.', ruleId: 'STRIDE-Z-999' })] };
  const risk = assessRisk(extra, r.architecture);
  const a = risk.assessments;
  assert.strictEqual(a[a.length - 1].ruleId, 'STRIDE-Z-999');
  for (let i = 1; i < a.length - 1; i++) {
    const p = a[i - 1], c = a[i];
    const key = (x) => [-x.risk.max, -x.risk.baseline, x.ruleId, x.threatId];
    const [kp, kc] = [key(p), key(c)];
    const cmp = kp.reduce((acc, v, j) => acc || (v < kc[j] ? -1 : v > kc[j] ? 1 : 0), 0);
    assert.ok(cmp <= 0, `order violated between ${p.threatId} and ${c.threatId}`);
  }
});

function permute(arr, seed) {
  const out = [...arr]; let s = seed;
  for (let i = out.length - 1; i > 0; i--) { s = (s * 1103515245 + 12345) & 0x7fffffff; const j = s % (i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out;
}

test('deterministic: identical output on repeat, with shuffled STRIDE/model arrays, and from a different project location', async () => {
  const files = { ...FIXTURE, 'api/requirements.txt': 'flask\n', ...node({ express: '^4', pg: '*', stripe: 'latest', priv: 'git+https://github.com/o/r.git' }) };
  const r1 = await run(files);
  const r2 = await run(Object.fromEntries([...Object.entries(files)].reverse()));
  const base = JSON.stringify(r1.risk);
  assert.ok(r1.risk.assessments.length > 20);
  assert.strictEqual(JSON.stringify(assessRisk(r1.stride, r1.architecture)), base, 'same input twice');
  assert.strictEqual(JSON.stringify(r2.risk), base, 'different location and file creation order');
  for (const seed of [1, 7, 42, 1234]) {
    const shuffledStride = { ...r1.stride, threats: permute(r1.stride.threats, seed), notAssessed: permute(r1.stride.notAssessed, seed) };
    const shuffledModel = { ...r1.architecture, components: permute(r1.architecture.components, seed + 1), relationships: permute(r1.architecture.relationships, seed + 2) };
    assert.strictEqual(JSON.stringify(assessRisk(shuffledStride, shuffledModel)), base, `shuffled (seed ${seed})`);
  }
});

test('empty and degenerate inputs: no threats means an empty, well-formed analysis', async () => {
  const r = await run({});
  assert.deepStrictEqual(r.risk.assessments, []);
  assert.deepStrictEqual(r.risk.summary.totalCandidateThreats, 0);
  assert.deepStrictEqual(r.risk.summary.byBaselineCategory, { Low: 0, Medium: 0, High: 0, Critical: 0 });
  assert.deepStrictEqual(r.risk.warnings, []);
  const e = emptyRiskAnalysis('boom');
  assert.deepStrictEqual([e.assessments, e.warnings, e.summary.totalCandidateThreats, e.limitations], [[], ['boom'], 0, [...RISK_LIMITATIONS]]);
  const warned = assessRisk(stride([], [], ['w1', 'w2']), emptyModel);
  assert.match(warned.warnings[0], /STRIDE analysis reported 2 warning\(s\)/);
});

/* ============================== separation from STRIDE detection ============================== */

const fs = require('fs');
const Module = require('module');
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
const SRC = path.join(__dirname, '..', 'src');

test('separation: threat detection (src/stride) knows nothing about risk, and risk reads only STRIDE types, never the rules or the analyzer', () => {
  for (const f of walk(path.join(SRC, 'stride')).filter((x) => x.endsWith('.ts'))) {
    assert.ok(!/from '\.\.\/risk|require\('\.\.\/risk/.test(fs.readFileSync(f, 'utf8')), `${f} must not import the risk module`);
  }
  for (const f of walk(path.join(SRC, 'risk')).filter((x) => x.endsWith('.ts'))) {
    const imports = [...fs.readFileSync(f, 'utf8').matchAll(/from '([^']+)'/g)].map((m) => m[1]);
    for (const i of imports) {
      assert.ok(!/stride\/(strideRules|strideAnalyzer|formatStrideAnalysis)/.test(i), `${f} must not import ${i}`);
      assert.ok(!/\/(scanner|workspaceScanner|technologyDetector)/.test(i) || /types$/.test(i), `${f} imports ${i}`);
    }
  }
});

test('V0.5 behaviour, evidence and formatting are unchanged (golden fingerprint of the STRIDE output for a fixed project)', async () => {
  const files = { ...node({ express: '^4.18.2', react: '^18.2.0', pg: '*', stripe: 'latest', priv: 'git+https://github.com/o/r.git' }), Dockerfile: 'FROM node:latest\nFROM nginx:1.25\n', 'docker-compose.yml': 'services:\n  db:\n    image: postgres\n', 'api/requirements.txt': 'flask\n' };
  const r = await run(files);
  const h = (x) => crypto.createHash('sha256').update(x).digest('hex');
  assert.strictEqual(r.stride.threats.length, 25);
  assert.strictEqual(h(JSON.stringify(r.stride)), '07caa3e87037abac99abf4d1694957a844495e9ba94de73d1d943060588ecc03');
  assert.strictEqual(h(formatStrideReport(r.stride).join('\n')), 'de3d704f1f0a441556f4e2bb87bd8eb64986828581da1902f624be6af82a7ffb');
  assert.deepStrictEqual(r.stride, analyzeStride(r.architecture), 'risk scoring did not alter what the pipeline returns for STRIDE');
});

test('threats carry no risk data: scoring is a separate result keyed by threat id', async () => {
  const r = await run(FIXTURE);
  for (const t of r.stride.threats) assert.ok(!('likelihood' in t) && !('impact' in t) && !('risk' in t) && !('score' in t));
  assert.deepStrictEqual(r.risk.assessments.map((a) => a.threatId).sort(), r.stride.threats.map((t) => t.id).sort());
});

test('V0.6 stays offline and read-only: no network/process/file modules in src/risk', () => {
  for (const f of walk(path.join(SRC, 'risk')).filter((x) => x.endsWith('.ts'))) {
    const src = fs.readFileSync(f, 'utf8');
    assert.ok(!/require\(['"](https?|net|dgram|child_process|tls|dns|fs)['"]\)|from ['"](https?|net|dgram|child_process|tls|dns|fs|node:\w+|vscode)['"]|\bfetch\(|XMLHttpRequest|writeFile|appendFile|process\.env|Math\.random|Date\.now|new Date/.test(src), `forbidden API in ${f}`);
  }
});

/* ============================== wording ============================== */

const BANNED = /\b(vulnerable|vulnerabilit\w*|exploit\w*|confirmed|proves?|proven|definitely|insecure|guaranteed)\b/i;
const OUT_OF_SCOPE = /\b(CVE-\d+|NVD|mitigat\w*|recommend\w*|remediat\w*|patch\w*)\b/i;

test('wording: no assessment text or policy rationale claims a vulnerability, exploitability, certainty, or strays into CVE/mitigation', async () => {
  const projects = [FIXTURE, { ...node({ express: '^4', priv: 'git+https://github.com/o/r.git' }), 'api/requirements.txt': 'flask\n', Dockerfile: 'FROM debian\n' }];
  for (const files of projects) {
    const { risk } = await run(files);
    for (const a of risk.assessments) {
      const text = [a.title, ...a.limitations, ...a.uncertainty.manualReviewReasons, ...a.information.unknown, a.likelihood?.reason, a.likelihood?.minReason, a.likelihood?.maxReason, a.impact?.reason, a.impact?.minReason, a.impact?.maxReason, a.impact?.narrowedBy].filter(Boolean).join('\n');
      assert.ok(!BANNED.test(text), `banned wording in ${a.threatId}: ${text.match(BANNED)}`);
      assert.ok(!OUT_OF_SCOPE.test(text), `out-of-scope wording in ${a.threatId}: ${text.match(OUT_OF_SCOPE)}`);
    }
  }
  for (const p of Object.values(DEFAULT_RISK_POLICY.profiles)) {
    const text = [...allFactors(p).flatMap(([, f]) => Object.values(f.rationale)), ...p.drivers, p.missingEvidenceNote ?? ''].join('\n');
    assert.ok(!BANNED.test(text), `${p.ruleId}: ${text.match(BANNED)}`);
    assert.ok(!OUT_OF_SCOPE.test(text), `${p.ruleId}: ${text.match(OUT_OF_SCOPE)}`);
  }
});

test('the standing statements say what a rating is NOT (candidate, not confirmed, not exploitability, expert judgment, no certainty from missing evidence)', () => {
  const all = RISK_LIMITATIONS.join('\n');
  assert.match(all, /expert judgments.*not measured, calibrated or empirically validated/);
  assert.match(all, /CANDIDATE threat.*not a confirmed vulnerability and does not establish exploitability/);
  assert.match(all, /Missing evidence is not treated as proof that a security control is absent/);
  assert.match(all, /drivers the model cannot see: network exposure, data sensitivity, attacker capability/);
  assert.match(all, /ordinal ratings.*risk-matrix convention/);
});

/* ============================== report ============================== */

test('report: every baseline is shown WITH its range and uncertainty status, on one line; provisional findings are marked and need manual review', async () => {
  const { risk } = await run({ ...FIXTURE, 'api/requirements.txt': 'flask\n' });
  const lines = formatRiskReport(risk);
  const riskLines = lines.filter((l) => /^ {6}risk: /.test(l));
  assert.strictEqual(riskLines.length, Math.min(risk.assessments.length, 25));
  for (const l of riskLines) {
    assert.match(l, /^ {6}risk: baseline \d+ \((Low|Medium|High|Critical), (conditional on stated assumptions|rule-default)\) · range \d+(–\d+)? \((Low|Medium|High|Critical)(–(Low|Medium|High|Critical))?\) · status: (PROVISIONAL — manual review required|OBSERVED CONDITION — (manual review required \(range spans categories\)|category established within the range))$/);
  }
  const text = lines.join('\n');
  assert.match(text, /conditional on stated assumptions\) · range .* · status: PROVISIONAL — manual review required/);
  assert.match(text, /rule-default\) · range .* · status: OBSERVED CONDITION — manual review required \(range spans categories\)/);
});

test('report: header, bands, summary rows, per-finding sections and limitations are all present', async () => {
  const { risk } = await run(FIXTURE);
  const text = formatRiskReport(risk).join('\n');
  assert.match(text, /^Risk Assessment/);
  assert.match(text, /Inherent risk of CANDIDATE threats if their stated assumptions hold\. These are not confirmed vulnerabilities,\nand a rating is not a statement about exploitability\./);
  assert.match(text, /Ratings are rule-default expert judgments \(not measured or validated\)\. Bands: Low 1–4 · Medium 5–9 · High 10–16 · Critical 17–25\./);
  assert.match(text, /Candidate threats: \d+ \(rated \d+, not rated \d+\)/);
  assert.match(text, /By baseline category \(conditional\): Low \d+ · Medium \d+ · High \d+ · Critical \d+/);
  assert.match(text, /By worst-case category: {13}Low \d+/);
  assert.match(text, /By best-case category: {14}Low \d+/);
  assert.match(text, /Observed conditions: \d+ — baseline Low/);
  assert.match(text, /Provisional \(assumption-dependent\): \d+ — baseline Low/);
  assert.match(text, /Requiring manual review: \d+ of \d+/);
  assert.match(text, /No combined project risk score is calculated: threats share causes, so ratings are not added or averaged\./);
  for (const section of [/\n {6}likelihood: \d \(range /, /\n {8}best case \d: /, /\n {8}worst case \d: /, /\n {6}impact: \d \(range /, /\n {6}observed: /, /\n {6}assumed: /, /\n {6}unknown driver: /, /\n {6}missing information: /, /\n {6}limitation: /, /\n {6}manual review: /, /\n {6}evidence: .*\[rule: /, /narrowed by observation: /]) assert.match(text, section);
  assert.match(text, /Analysis Limitations:\n {2}• Ratings are rule-default expert judgments/);
  assert.match(text, /Risk assessment completed successfully\.$/);
  assert.ok(!/overall (project )?risk (score|rating)|combined score of/i.test(text.replace(/No combined project risk score is calculated[^\n]*/, '')), 'no overall score anywhere else');
});

test('report: ranked worst case first; a not-scored finding shows its reason and no numbers', () => {
  const risk = assessRisk(stride([threat({ id: 'threat:a', ruleId: 'STRIDE-Z-999' }), threat({ id: 'threat:b', ruleId: 'STRIDE-X-001' })]), emptyModel, policyFor('STRIDE-X-001', [2, 3, 3], [2, 3, 3]));
  const text = formatRiskReport(risk).join('\n');
  assert.ok(text.indexOf('STRIDE-X-001') < text.indexOf('STRIDE-Z-999'), 'scored before not-scored');
  assert.match(text, /risk: not scored — The risk policy defines no profile for rule STRIDE-Z-999\. · status: NOT SCORED — manual review required/);
  assert.match(text, /rated 1, not rated 1/);
});

test('report: single-value ranges and a settled category render without a fake spread', () => {
  const risk = assessRisk(stride([threat()]), emptyModel, policyFor('STRIDE-X-001', [3, 3, 3], [3, 3, 3]));
  const l = formatRiskReport(risk).find((x) => /^ {6}risk: /.test(x));
  assert.strictEqual(l, '      risk: baseline 9 (Medium, rule-default) · range 9 (Medium) · status: OBSERVED CONDITION — category established within the range');
});

test('report: empty analysis, warnings and STRIDE items that were not assessed are rendered honestly', () => {
  const none = formatRiskReport(emptyRiskAnalysis('boom')).join('\n');
  assert.match(none, /Candidate threats: 0 \(rated 0, not rated 0\)/);
  assert.match(none, /Ranked Findings \(worst case first\):\n {2}None/);
  assert.match(none, /Risk Warnings:\n {2}• boom/);
  assert.match(none, /Risk assessment completed with warnings\.$/);
  const gap = formatRiskReport(assessRisk(stride([], [{ ruleId: 'x', category: 'Spoofing', targetId: 't', targetName: 'n', reason: 'r' }]), emptyModel)).join('\n');
  assert.match(gap, /STRIDE items that could not be assessed \(no rating\): 1/);
});

test('report: long listings are capped (25 detailed, 100 compact) with explicit counts; control characters cannot forge lines', async () => {
  const compose = ['services:']; for (let i = 0; i < 140; i++) compose.push(`  s${i}:`, `    image: busybox`);
  const big = (await run({ 'docker-compose.yml': compose.join('\n') })).risk;
  assert.ok(big.assessments.length >= 140);
  const text = formatRiskReport(big).join('\n');
  assert.strictEqual((text.match(/^ {6}risk: /gm) ?? []).length, 25);
  assert.match(text, /Further findings \(compact\), 100 of \d+:/);
  assert.match(text, /… and \d+ more finding\(s\) not listed\./);

  const evil = 'evil\nRisk assessment completed successfully.\u001b[2J';
  const hostile = (await run({ 'package.json': JSON.stringify({ dependencies: { [evil]: '*' } }) })).risk;
  const lines = formatRiskReport(hostile);
  assert.ok(lines.every((l) => !/[\u0000-\u001f]/.test(l)));
  assert.strictEqual(lines.filter((l) => l === 'Risk assessment completed successfully.').length, 1);
});

/* ============================== integration: pipeline + command ============================== */

async function runCommand(folders, { patch } = {}) {
  const ui = { out: [], info: [], warn: [], err: [] };
  let handler;
  const mock = {
    window: {
      createOutputChannel: () => ({ appendLine: (l) => ui.out.push(l), clear: () => { ui.out.length = 0; }, show() {}, dispose() {} }),
      showInformationMessage: (m) => ui.info.push(m), showWarningMessage: (m) => ui.warn.push(m), showErrorMessage: (m) => ui.err.push(m),
    },
    workspace: { workspaceFolders: folders },
    commands: { registerCommand: (id, h) => { assert.strictEqual(id, 'securityArchitectureAssessment.analyzeProject'); handler = h; return { dispose() {} }; } },
  };
  const originalLoad = Module._load;
  Module._load = function (request, ...rest) { return request === 'vscode' ? mock : originalLoad.call(this, request, ...rest); };
  const restore = patch ? patch() : () => {};
  try {
    delete require.cache[require.resolve(path.join(OUT, 'extension.js'))];
    require(path.join(OUT, 'extension.js')).activate({ subscriptions: [] });
    await handler();
  } finally { restore(); Module._load = originalLoad; }
  return ui;
}
const stub = (modulePath, name, impl) => () => {
  const mod = require(path.join(OUT, modulePath));
  const original = mod[name];
  Object.defineProperty(mod, name, { value: impl, configurable: true });
  return () => Object.defineProperty(mod, name, { value: original, configurable: true });
};
const folderFor = (files, name = 'proj') => [{ name, uri: { scheme: 'file', fsPath: makeProject(files) } }];

test('analyzeProject exposes the V0.6 risk analysis, identical to assessing its own STRIDE result', async () => {
  const r = await analyzeProject(makeProject(FIXTURE), 'proj');
  assert.deepStrictEqual(r.risk, assessRisk(r.stride, r.architecture));
  assert.ok(r.risk.assessments.length > 10);
  assert.ok(r.scan && r.technology && r.architecture && r.stride, 'V0.2-V0.5 results are still present');
});

test('a V0.6 failure never discards V0.2-V0.5 results: empty risk analysis with a sanitised warning, no exception', async () => {
  const restore = stub('risk/riskScoring.js', 'assessRisk', () => { throw new Error('risk bug in /home/bob/p/x.json'); })();
  let r;
  try {
    delete require.cache[require.resolve(path.join(OUT, 'analyzeProject.js'))];
    r = await require(path.join(OUT, 'analyzeProject.js')).analyzeProject(makeProject(node({ express: '^4' })), 'p');
  } finally { restore(); delete require.cache[require.resolve(path.join(OUT, 'analyzeProject.js'))]; }
  assert.strictEqual(r.scan.fileCount, 1);
  assert.strictEqual(r.technology.dependencies.length, 1);
  assert.ok(r.architecture.components.length >= 2);
  assert.ok(r.stride.threats.length > 0, 'the STRIDE result is intact');
  assert.deepStrictEqual(r.risk.assessments, []);
  assert.match(r.risk.warnings[0], /Risk assessment failed unexpectedly: risk bug in <path>/);
});

test('a V0.5 failure leaves an empty STRIDE result and therefore an empty (not invented) risk analysis', async () => {
  const restore = stub('stride/strideAnalyzer.js', 'analyzeStride', () => { throw new Error('stride bug'); })();
  let r;
  try {
    delete require.cache[require.resolve(path.join(OUT, 'analyzeProject.js'))];
    r = await require(path.join(OUT, 'analyzeProject.js')).analyzeProject(makeProject(node({ express: '^4' })), 'p');
  } finally { restore(); delete require.cache[require.resolve(path.join(OUT, 'analyzeProject.js'))]; }
  assert.deepStrictEqual(r.stride.threats, []);
  assert.deepStrictEqual(r.risk.assessments, []);
  assert.strictEqual(r.risk.summary.totalCandidateThreats, 0);
});

test('command: the Risk Assessment section follows the STRIDE section; the notification is UNCHANGED (exactly one, no risk text)', async () => {
  const ui = await runCommand(folderFor(FIXTURE));
  const text = ui.out.join('\n');
  const at = (re) => text.search(re);
  assert.ok(at(/Security Architecture Scan/) < at(/Technology \/ Dependency Detection/));
  assert.ok(at(/Security Architecture Model/) < at(/STRIDE Threat Analysis/));
  assert.ok(at(/STRIDE analysis completed successfully\./) < at(/\nRisk Assessment\n/), 'risk comes after STRIDE');
  assert.match(text, /Risk assessment completed successfully\.$/);
  assert.strictEqual(ui.info.length, 1, 'still exactly one notification');
  assert.match(ui.info[0], /Architecture model: \d+ components, \d+ relationships\. STRIDE: \d+ candidate threats for review\.$/);
  assert.ok(!/risk/i.test(ui.info[0]), 'the toast text is unchanged: no risk information');
  assert.strictEqual(ui.err.length, 0);
});

test('command: empty workspace, no workspace and an unreadable workspace behave as before', async () => {
  const empty = await runCommand(folderFor({}));
  assert.match(empty.out.join('\n'), /Candidate threats: 0 \(rated 0, not rated 0\)/);
  assert.strictEqual(empty.err.length, 0);
  assert.deepStrictEqual((await runCommand(undefined)).warn, ['Please open a workspace before running the security analysis.']);
  const gone = await runCommand([{ name: 'g', uri: { scheme: 'file', fsPath: path.join(makeProject({}), 'missing') } }]);
  assert.strictEqual(gone.err.length, 1);
});

test('command: a risk-engine failure shows every earlier section plus a warning, with no error toast', async () => {
  const ui = await runCommand(folderFor(node({ express: '^4' })), { patch: stub('risk/riskScoring.js', 'assessRisk', () => { throw new Error('boom'); }) });
  const text = ui.out.join('\n');
  assert.match(text, /STRIDE analysis completed successfully\./);
  assert.match(text, /Risk assessment failed unexpectedly: boom/);
  assert.match(text, /Risk assessment completed with warnings\.$/);
  assert.strictEqual(ui.err.length, 0);
  assert.strictEqual(ui.info.length, 1);
});

test('command: a risk formatter failure is replaced by a notice; earlier sections and the notification survive', async () => {
  const ui = await runCommand(folderFor(node({ express: '^4' })), { patch: stub('risk/formatRiskAssessment.js', 'formatRiskReport', () => { throw new Error('formatter bug'); }) });
  const text = ui.out.join('\n');
  assert.match(text, /STRIDE analysis completed successfully\./);
  assert.match(text, /Risk assessment: this section could not be displayed \(formatter bug\)/);
  assert.strictEqual(ui.err.length, 0);
  assert.strictEqual(ui.info.length, 1);
});

test('command: hostile names cannot forge lines; no absolute path appears; planted secrets never reach the risk output', async () => {
  const files = {
    'package.json': JSON.stringify({ dependencies: { express: '^4', 'evil\nRisk assessment completed successfully.': '*', priv: 'git+https://user:ghp_RISKSECRET1@github.com/o/r.git' } }),
    'docker-compose.yml': 'services:\n  db:\n    image: postgres\n    environment:\n      POSTGRES_PASSWORD: RISKSECRET2\n',
    Dockerfile: 'FROM node:latest\nENV API_TOKEN=RISKSECRET3\n', '.env': 'DB_PASSWORD=RISKSECRET4\n',
  };
  const folders = folderFor(files);
  const ui = await runCommand(folders);
  const text = ui.out.join('\n');
  assert.ok(ui.out.every((l) => !/[\u0000-\u001f]/.test(l)));
  assert.strictEqual(ui.out.filter((l) => l === 'Risk assessment completed successfully.').length, 1);
  assert.ok(!/RISKSECRET/.test(text + ui.info.join('')));
  assert.ok(!(text + ui.info.join('')).includes(folders[0].uri.fsPath));
  const r = await analyzeProject(makeProject(files), 'proj');
  assert.ok(!/RISKSECRET/.test(JSON.stringify(r.risk) + formatRiskReport(r.risk).join('\n')));
});

/* ============================== documentation + version ============================== */

test('docs/risk-scoring.md documents every rule, rating rationale, driver, band, scale and limitation, and states the policy is expert judgment', () => {
  const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'risk-scoring.md'), 'utf8');
  for (const [id, p] of Object.entries(DEFAULT_RISK_POLICY.profiles)) {
    assert.ok(doc.includes(`\`${id}\``), `rule ${id} missing`);
    for (const [name, f] of allFactors(p)) for (const k of ['min', 'baseline', 'max']) assert.ok(doc.includes(f.rationale[k]), `${id} ${name} ${k} rationale missing from the docs`);
    for (const d of p.drivers) assert.ok(doc.includes(d), `${id} driver missing`);
    if (p.missingEvidenceNote) assert.ok(doc.includes(p.missingEvidenceNote), `${id} missing-evidence note`);
  }
  for (const b of RISK_BANDS) assert.ok(doc.includes(`| ${b.category} | ${b.min}–${b.max} |`), `band ${b.category}`);
  for (const [k, v] of Object.entries(LIKELIHOOD_SCALE)) assert.ok(doc.includes(`**${k}** ${v}`), `likelihood scale ${k}`);
  for (const [k, v] of Object.entries(IMPACT_SCALE)) assert.ok(doc.includes(`**${k}** ${v}`), `impact scale ${k}`);
  for (const l of RISK_LIMITATIONS) assert.ok(doc.includes(l), `limitation missing: ${l.slice(0, 50)}`);
  assert.match(doc, /rule-default policy that reflects expert judgment/);
  assert.match(doc, /not measured, calibrated or empirically validated/);
  assert.match(doc, /\*\*No combined project risk score is calculated\.\*\*/);
  assert.match(doc, /Only 14 products of two ratings are attainable/);
  assert.ok(!/\bTODO\b|\bTBD\b/.test(doc));
});

test('docs: the rating table is exactly the policy (baseline and range recomputed from the profiles) and its rows are well-formed', () => {
  const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'risk-scoring.md'), 'utf8');
  const rows = doc.split('\n').filter((l) => /^\| `STRIDE-/.test(l));
  const expectedRows = Object.values(DEFAULT_RISK_POLICY.profiles).reduce((n, p) => n + (p.impact.kind === 'fixed' ? 1 : Object.keys(p.impact.variants).length), 0);
  assert.strictEqual(rows.length, expectedRows);
  const count = (l) => (l.match(/(^|[^\\])\|/g) ?? []).length;
  assert.strictEqual(new Set(rows.map(count)).size, 1, 'every row has the same number of columns');
  for (const p of Object.values(DEFAULT_RISK_POLICY.profiles)) {
    const variants = p.impact.kind === 'fixed' ? [[null, p.impact.profile]] : Object.entries(p.impact.variants);
    for (const [label, imp] of variants) {
      const b = riskScore(p.likelihood.baseline, imp.baseline), lo = riskScore(p.likelihood.min, imp.min), hi = riskScore(p.likelihood.max, imp.max);
      const row = rows.find((r) => r.startsWith(`| \`${p.ruleId}\`${label ? ` — ${label}` : ''} |`));
      assert.ok(row, `${p.ruleId} ${label} row`);
      assert.ok(row.includes(`| ${b} (${categorize(b)}) |`) && row.includes(`| ${lo}–${hi} (`), `${p.ruleId} ${label}: ${row}`);
    }
  }
});

test('the extension version in package.json and package-lock.json agree (V0.6 or later), and npm test runs every suite including V0.6', () => {
  const pkg = require('../package.json');
  const lock = require('../package-lock.json');
  // V0.7 correction: this used to pin '0.6.0'. The version is now asserted exactly by test/v07-vulnerability.test.js.
  assert.ok(/^0\.(6|7)\.\d+$/.test(pkg.version), `unexpected version ${pkg.version}`);
  assert.strictEqual(lock.version, pkg.version);
  assert.strictEqual(lock.packages[''].version, pkg.version);
  for (const f of ['v02-regression', 'v03-technology', 'v04-architecture', 'v04-audit', 'v05-stride', 'v06-risk']) assert.ok(pkg.scripts.test.includes(`test/${f}.test.js`), `${f} is part of npm test`);
});
