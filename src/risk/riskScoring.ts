import { ArchitectureComponent, ArchitectureEvidence, ArchitectureModel, ArchitectureRelationship } from '../architecture/types';
import { sanitizeErrorMessage } from '../common/sanitize';
import { StrideAnalysis, StrideThreat } from '../stride/types';
import { DEFAULT_RISK_POLICY, RISK_BANDS, RISK_LIMITATIONS } from './riskPolicy';
import {
  FactorAssessment,
  FactorProfile,
  RiskAnalysis,
  RiskAssessment,
  RiskCategory,
  RiskPolicy,
  RiskProfile,
  RiskSummary,
  RiskUncertainty,
  RiskValue,
} from './types';

/**
 * V0.6 risk scoring.
 *
 * Pure and deterministic: (V0.5 STRIDE analysis, V0.4 model, policy) in, assessments out.
 * No filesystem, no network, no `vscode`, no randomness, no timestamps. It never changes the
 * STRIDE analysis or the model it reads, and it never throws for bad input: a threat that cannot
 * be rated reliably is reported as "not scored" with the reason.
 */

const MIN_RATING = 1;
const MAX_RATING = 5;
const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/* =============================================================================================
 * Calculation and banding
 * ========================================================================================== */

/** A rating is an integer from 1 to 5. Nothing is clamped or rounded: invalid values are rejected. */
export function isValidRating(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= MIN_RATING && value <= MAX_RATING;
}

/** Risk score = likelihood x impact (1..25). */
export function riskScore(likelihood: number, impact: number): number {
  if (!isValidRating(likelihood) || !isValidRating(impact)) {
    throw new RangeError(`Ratings must be integers from ${MIN_RATING} to ${MAX_RATING} (got likelihood ${String(likelihood)}, impact ${String(impact)}).`);
  }
  return likelihood * impact;
}

/** The single implementation of the thresholds (see RISK_BANDS). */
export function categorize(score: number): RiskCategory {
  if (typeof score !== 'number' || !Number.isInteger(score)) {
    throw new RangeError(`A risk score must be an integer (got ${String(score)}).`);
  }
  const band = RISK_BANDS.find((b) => score >= b.min && score <= b.max);
  if (!band) {
    throw new RangeError(`A risk score must be from ${RISK_BANDS[0].min} to ${RISK_BANDS[RISK_BANDS.length - 1].max} (got ${score}).`);
  }
  return band.category;
}

/* =============================================================================================
 * Profile validation
 * ========================================================================================== */

function factorProblems(label: string, f: FactorProfile): string[] {
  const problems: string[] = [];
  for (const key of ['min', 'baseline', 'max'] as const) {
    if (!isValidRating(f[key])) problems.push(`${label}.${key} is not an integer from 1 to 5`);
  }
  if (isValidRating(f.min) && isValidRating(f.baseline) && isValidRating(f.max) && !(f.min <= f.baseline && f.baseline <= f.max)) {
    problems.push(`${label} must satisfy min <= baseline <= max`);
  }
  for (const key of ['min', 'baseline', 'max'] as const) {
    if (typeof f.rationale?.[key] !== 'string' || f.rationale[key].trim().length === 0) problems.push(`${label}.rationale.${key} is missing`);
  }
  return problems;
}

/** Returns the problems found in a profile (empty when it is valid). */
export function validateProfile(profile: RiskProfile): string[] {
  const problems: string[] = [];
  if (!profile.ruleId) problems.push('ruleId is missing');
  problems.push(...factorProblems('likelihood', profile.likelihood));
  if (profile.impact.kind === 'fixed') {
    problems.push(...factorProblems('impact', profile.impact.profile));
  } else {
    const entries = Object.entries(profile.impact.variants);
    if (entries.length === 0) problems.push('impact has no variants');
    for (const [key, variant] of entries) problems.push(...factorProblems(`impact[${key}]`, variant as FactorProfile));
  }
  if (!Array.isArray(profile.drivers) || profile.drivers.length === 0) problems.push('drivers are missing');
  return problems;
}

/* =============================================================================================
 * Model index (for the observed facts that narrow the impact)
 * ========================================================================================== */

interface ModelIndex {
  components: Map<string, ArchitectureComponent>;
  relationships: Map<string, ArchitectureRelationship>;
}

const indexCache = new WeakMap<ArchitectureModel, ModelIndex>();

function indexOf(model: ArchitectureModel): ModelIndex {
  let index = indexCache.get(model);
  if (!index) {
    index = {
      components: new Map(model.components.map((c) => [c.id, c])),
      relationships: new Map(model.relationships.map((r) => [r.id, r])),
    };
    indexCache.set(model, index);
  }
  return index;
}

/* =============================================================================================
 * Assessment of one threat
 * ========================================================================================== */

function cloneEvidence(list: readonly ArchitectureEvidence[]): ArchitectureEvidence[] {
  return list.map((e) => ({ ...e, ...(e.detail ? { detail: { ...e.detail } } : {}) }));
}

function uniqueEvidence(list: readonly ArchitectureEvidence[]): ArchitectureEvidence[] {
  const seen = new Set<string>();
  const out: ArchitectureEvidence[] = [];
  for (const e of list) {
    const key = JSON.stringify(e);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(e);
    }
  }
  return out;
}

type ImpactResolution =
  | { ok: true; profile: FactorProfile; narrowedBy?: string; evidence: ArchitectureEvidence[] }
  | { ok: false; problem: string };

/** Choose the impact profile, using only facts that the architecture model really contains. */
function resolveImpact(profile: RiskProfile, threat: StrideThreat, index: ModelIndex): ImpactResolution {
  const impact = profile.impact;
  if (impact.kind === 'fixed') {
    return { ok: true, profile: impact.profile, evidence: [] };
  }

  if (impact.kind === 'by-container-role') {
    const component = index.components.get(threat.target.id);
    if (!component) return { ok: false, problem: 'The threat target is not in the architecture model, so the container role cannot be read.' };
    const role = component.containerRole;
    const variant = role === undefined ? undefined : impact.variants[role];
    if (role === undefined || !variant) {
      return { ok: false, problem: `The model records no container role for "${component.name}", so the impact variant cannot be selected.` };
    }
    return {
      ok: true,
      profile: variant,
      narrowedBy: `"${component.name}" is a ${role === 'build-base-image' ? 'Dockerfile build base image' : 'compose service'} (container role: ${role}).`,
      evidence: cloneEvidence(component.evidence),
    };
  }

  const relationship = index.relationships.get(threat.target.id);
  const target = relationship ? index.components.get(relationship.targetId) : undefined;
  if (!relationship || !target) {
    return { ok: false, problem: 'The threat target relationship, or its target component, is not in the architecture model.' };
  }
  const variant = impact.variants[target.type];
  if (!variant) {
    return { ok: false, problem: `The policy defines no impact variant for a ${target.type} target.` };
  }
  return {
    ok: true,
    profile: variant,
    narrowedBy: `The client library targets "${target.name}", a ${target.type} component (certainty: ${target.certainty}).`,
    evidence: cloneEvidence(target.evidence),
  };
}

function toFactor(profile: FactorProfile, narrowedBy?: string): FactorAssessment {
  return {
    min: profile.min,
    baseline: profile.baseline,
    max: profile.max,
    reason: profile.rationale.baseline,
    minReason: profile.rationale.min,
    maxReason: profile.rationale.max,
    basis: narrowedBy === undefined ? 'rule-default' : 'narrowed-by-observation',
    ...(narrowedBy !== undefined ? { narrowedBy } : {}),
  };
}

function baseAssessment(threat: StrideThreat): Pick<RiskAssessment, 'threatId' | 'ruleId' | 'category' | 'title' | 'basis' | 'target'> {
  return {
    threatId: threat.id,
    ruleId: threat.ruleId,
    category: threat.category,
    title: threat.title,
    basis: threat.basis,
    target: { ...threat.target },
  };
}

function notScored(threat: StrideThreat, reason: string, drivers: string[] = []): RiskAssessment {
  return {
    ...baseAssessment(threat),
    status: 'not-scored',
    notScoredReason: reason,
    uncertainty: { label: 'not-scored', manualReview: true, manualReviewReasons: [`No reliable rating could be established: ${reason}`] },
    information: {
      observed: threat.observations.map((o) => o.statement),
      assumed: [...threat.assumptions],
      unknown: [...drivers],
      missing: [...threat.limitations],
    },
    evidence: uniqueEvidence(threat.observations.flatMap((o) => cloneEvidence(o.evidence))),
    limitations: [`No rating was produced, and none should be inferred: ${reason}`],
  };
}

/** Rate one candidate threat. Never throws for a well-formed threat; unrateable threats are returned as "not scored". */
export function assessThreat(threat: StrideThreat, model: ArchitectureModel, policy: RiskPolicy = DEFAULT_RISK_POLICY): RiskAssessment {
  const profile = policy.profiles[threat.ruleId];
  if (!profile) {
    return notScored(threat, `The risk policy defines no profile for rule ${threat.ruleId}.`);
  }
  const problems = validateProfile(profile);
  if (problems.length > 0) {
    return notScored(threat, `The risk profile for ${threat.ruleId} is invalid (${problems.join('; ')}).`, profile.drivers ?? []);
  }

  const resolved = resolveImpact(profile, threat, indexOf(model));
  if (!resolved.ok) {
    return notScored(threat, resolved.problem, profile.drivers);
  }

  const likelihood = toFactor(profile.likelihood);
  const impact = toFactor(resolved.profile, resolved.narrowedBy);

  const baseline = riskScore(likelihood.baseline, impact.baseline);
  const min = riskScore(likelihood.min, impact.min);
  const max = riskScore(likelihood.max, impact.max);
  const risk: RiskValue = {
    baseline,
    min,
    max,
    baselineCategory: categorize(baseline),
    minCategory: categorize(min),
    maxCategory: categorize(max),
    spansCategories: categorize(min) !== categorize(max),
  };

  const provisional = threat.basis === 'assumption-dependent';
  const reasons: string[] = [];
  if (provisional) {
    reasons.push('Assumption-dependent: the baseline is provisional because it rests on assumptions that the model does not establish.');
  }
  if (risk.spansCategories) {
    reasons.push(
      `The best case (${risk.min}, ${risk.minCategory}) and the worst case (${risk.max}, ${risk.maxCategory}) fall in different categories, so the category cannot be established from the model.`
    );
  }
  const uncertainty: RiskUncertainty = {
    label: provisional ? 'provisional' : 'observed-condition',
    manualReview: reasons.length > 0,
    manualReviewReasons: reasons,
  };

  const limitations: string[] = [
    'The rating is a rule-default expert judgment, not a measured or empirically validated value.',
    provisional
      ? "The baseline is conditional on the threat's stated assumptions; whether they hold is not known and is not reflected in the numbers."
      : 'The triggering condition is observed in the declarations, but the likelihood and impact still range over drivers the model cannot see.',
    ...(profile.missingEvidenceNote ? [profile.missingEvidenceNote] : []),
    ...(impact.narrowedBy ? [`The impact variant was selected from an observed model fact: ${impact.narrowedBy}`] : []),
  ];

  return {
    ...baseAssessment(threat),
    status: 'scored',
    likelihood,
    impact,
    risk,
    uncertainty,
    information: {
      observed: threat.observations.map((o) => o.statement),
      assumed: [...threat.assumptions],
      unknown: [...profile.drivers],
      missing: [...threat.limitations],
    },
    evidence: uniqueEvidence([...threat.observations.flatMap((o) => cloneEvidence(o.evidence)), ...resolved.evidence]),
    limitations,
  };
}

/* =============================================================================================
 * Analysis and summary
 * ========================================================================================== */

function zeroCounts(): Record<RiskCategory, number> {
  return { Low: 0, Medium: 0, High: 0, Critical: 0 };
}

export function summarizeRisk(assessments: readonly RiskAssessment[], notAssessedByStride = 0): RiskSummary {
  const summary: RiskSummary = {
    totalCandidateThreats: assessments.length,
    scored: 0,
    notScored: 0,
    byBaselineCategory: zeroCounts(),
    byWorstCaseCategory: zeroCounts(),
    byBestCaseCategory: zeroCounts(),
    observed: { total: 0, byBaselineCategory: zeroCounts() },
    provisional: { total: 0, byBaselineCategory: zeroCounts() },
    rangesSpanningCategories: 0,
    manualReview: 0,
    notAssessedByStride,
  };
  for (const a of assessments) {
    if (a.uncertainty.manualReview) summary.manualReview++;
    if (a.status === 'not-scored' || !a.risk) {
      summary.notScored++;
      continue;
    }
    summary.scored++;
    summary.byBaselineCategory[a.risk.baselineCategory]++;
    summary.byWorstCaseCategory[a.risk.maxCategory]++;
    summary.byBestCaseCategory[a.risk.minCategory]++;
    const group = a.basis === 'assumption-dependent' ? summary.provisional : summary.observed;
    group.total++;
    group.byBaselineCategory[a.risk.baselineCategory]++;
    if (a.risk.spansCategories) summary.rangesSpanningCategories++;
  }
  return summary;
}

/** Ranking: scored first, by worst-case score, then baseline, then rule id, then threat id; not-scored last. */
function rankOrder(a: RiskAssessment, b: RiskAssessment): number {
  const scoredA = a.status === 'scored' && a.risk ? 0 : 1;
  const scoredB = b.status === 'scored' && b.risk ? 0 : 1;
  return (
    scoredA - scoredB ||
    (b.risk?.max ?? 0) - (a.risk?.max ?? 0) ||
    (b.risk?.baseline ?? 0) - (a.risk?.baseline ?? 0) ||
    compare(a.ruleId, b.ruleId) ||
    compare(a.threatId, b.threatId)
  );
}

/** Rate every candidate threat of a STRIDE analysis. The STRIDE analysis and the model are not modified. */
export function assessRisk(stride: StrideAnalysis, model: ArchitectureModel, policy: RiskPolicy = DEFAULT_RISK_POLICY): RiskAnalysis {
  const warnings: string[] = [];
  if (stride.warnings.length > 0) {
    warnings.push(`The STRIDE analysis reported ${stride.warnings.length} warning(s); only the candidate threats it produced are rated.`);
  }

  const assessments: RiskAssessment[] = [];
  for (const threat of stride.threats) {
    try {
      assessments.push(assessThreat(threat, model, policy));
    } catch (error) {
      const reason = `Risk assessment failed unexpectedly: ${sanitizeErrorMessage(error)}`;
      warnings.push(`${threat.ruleId} for "${threat.target.name}": ${reason}`);
      assessments.push(notScored(threat, reason));
    }
  }
  assessments.sort(rankOrder);

  return {
    assessments,
    summary: summarizeRisk(assessments, stride.notAssessed.length),
    policyVersion: policy.version,
    limitations: [...RISK_LIMITATIONS],
    warnings,
  };
}

/** Analysis for the case where risk scoring itself failed; keeps the pipeline alive. */
export function emptyRiskAnalysis(warning: string): RiskAnalysis {
  return {
    assessments: [],
    summary: summarizeRisk([], 0),
    policyVersion: DEFAULT_RISK_POLICY.version,
    limitations: [...RISK_LIMITATIONS],
    warnings: [warning],
  };
}
