import { ArchitectureEvidence, ComponentType } from '../architecture/types';
import { ContainerRole } from '../architecture/types';
import { StrideCategory, ThreatBasis, ThreatTarget } from '../stride/types';

/**
 * V0.6 — Deterministic risk scoring.
 *
 * The risk engine is SEPARATE from threat detection: it reads the candidate threats produced by
 * the V0.5 STRIDE analysis (and the V0.4 model they refer to) and never changes them.
 *
 * What a rating means: the INHERENT risk of a CANDIDATE threat, if the threat's stated
 * assumptions hold. It is not a confirmed vulnerability and says nothing about exploitability.
 *
 * Ratings come from a documented, rule-default policy that reflects expert judgment. They are not
 * measured or empirically validated. Every rating is shown with its best/worst-case range and an
 * uncertainty status; assumption-dependent threats are always provisional and need manual review.
 */

export const RISK_CATEGORIES = ['Low', 'Medium', 'High', 'Critical'] as const;
export type RiskCategory = (typeof RISK_CATEGORIES)[number];

/** Inclusive score band. The bands are contiguous and cover every possible score 1..25. */
export interface RiskBand {
  category: RiskCategory;
  min: number;
  max: number;
}

/* ------------------------------ policy (data) ------------------------------ */

/** One rated factor (likelihood or impact) of a rule: best case, default, and worst case, each justified. */
export interface FactorProfile {
  /** Integers 1..5 with min <= baseline <= max. */
  min: number;
  baseline: number;
  max: number;
  /** Why each of the three values was chosen. All three are required and non-empty. */
  rationale: { min: string; baseline: string; max: string };
}

/**
 * Impact can depend on a fact the model really contains. Exactly two kinds of narrowing exist:
 *  - by-container-role: a Dockerfile build base image versus a compose service (T-001)
 *  - by-target-type:    whether a client library's target is a Database or an External Service
 */
export type ImpactProfile =
  | { kind: 'fixed'; profile: FactorProfile }
  | { kind: 'by-container-role'; variants: Partial<Record<ContainerRole, FactorProfile>> }
  | { kind: 'by-target-type'; variants: Partial<Record<ComponentType, FactorProfile>> };

export interface RiskProfile {
  /** The V0.5 STRIDE rule this profile rates, e.g. 'STRIDE-S-001'. */
  ruleId: string;
  likelihood: FactorProfile;
  impact: ImpactProfile;
  /** Unknown risk drivers: facts the model cannot establish that would move the rating. Never empty. */
  drivers: string[];
  /**
   * Set for the control-absence rules (authentication, authorization, logging, rate limiting): states that a
   * missing library was not treated as proof that the control is absent and did not raise the likelihood.
   */
  missingEvidenceNote?: string;
}

export interface RiskPolicy {
  version: number;
  profiles: Readonly<Record<string, RiskProfile>>;
}

/* ------------------------------ results ------------------------------ */

export type FactorBasis = 'rule-default' | 'narrowed-by-observation';

export interface FactorAssessment {
  min: number;
  baseline: number;
  max: number;
  /** Reason for the baseline value. */
  reason: string;
  /** Reasons for the best-case and worst-case values. */
  minReason: string;
  maxReason: string;
  basis: FactorBasis;
  /** The observed model fact that selected the variant, when narrowing was applied. */
  narrowedBy?: string;
}

export interface RiskValue {
  baseline: number;
  /** Best case: min likelihood x min impact. */
  min: number;
  /** Worst case: max likelihood x max impact. */
  max: number;
  baselineCategory: RiskCategory;
  minCategory: RiskCategory;
  maxCategory: RiskCategory;
  /** True when the best and worst case fall in different categories, so the category cannot be established. */
  spansCategories: boolean;
}

/**
 * provisional           assumption-dependent threat: the baseline is conditional on assumptions the model does not establish.
 * observed-condition    the triggering condition is itself a declared fact; ratings still carry a range.
 * not-scored            a reliable rating could not be established (see notScoredReason).
 */
export type UncertaintyLabel = 'provisional' | 'observed-condition' | 'not-scored';

export interface RiskUncertainty {
  label: UncertaintyLabel;
  manualReview: boolean;
  manualReviewReasons: string[];
}

/** Four-way separation of what the assessment rests on. */
export interface RiskInformation {
  /** Facts taken from the architecture model (the threat's observations). */
  observed: string[];
  /** What must hold for the threat to apply; NOT established by the model. */
  assumed: string[];
  /** Risk drivers that the model cannot establish and that would move the rating. */
  unknown: string[];
  /** Information the analysis could not see (the threat's limitations). */
  missing: string[];
}

export interface RiskAssessment {
  /** Id of the V0.5 threat this assessment rates. */
  threatId: string;
  ruleId: string;
  category: StrideCategory;
  title: string;
  basis: ThreatBasis;
  target: ThreatTarget;
  status: 'scored' | 'not-scored';
  notScoredReason?: string;
  likelihood?: FactorAssessment;
  impact?: FactorAssessment;
  risk?: RiskValue;
  uncertainty: RiskUncertainty;
  information: RiskInformation;
  /** Evidence copied from the threat's observations (and the narrowing fact's component). */
  evidence: ArchitectureEvidence[];
  /** Caveats about this particular rating. */
  limitations: string[];
}

export interface RiskSummary {
  totalCandidateThreats: number;
  scored: number;
  notScored: number;
  /** Counts of scored assessments by category of the baseline (conditional) score. */
  byBaselineCategory: Record<RiskCategory, number>;
  byWorstCaseCategory: Record<RiskCategory, number>;
  byBestCaseCategory: Record<RiskCategory, number>;
  /** The two certainty levels are tallied separately so they are never mixed. */
  observed: { total: number; byBaselineCategory: Record<RiskCategory, number> };
  provisional: { total: number; byBaselineCategory: Record<RiskCategory, number> };
  rangesSpanningCategories: number;
  manualReview: number;
  /** STRIDE items that could not be assessed and therefore carry no rating. */
  notAssessedByStride: number;
}

export interface RiskAnalysis {
  /** Ranked: scored first by worst-case score, then baseline, then rule id, then threat id; not-scored last. */
  assessments: RiskAssessment[];
  summary: RiskSummary;
  policyVersion: number;
  /** Always the same: what these ratings are and are not. */
  limitations: string[];
  warnings: string[];
}
