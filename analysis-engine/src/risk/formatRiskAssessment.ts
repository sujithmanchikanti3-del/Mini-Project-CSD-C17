import { stripControlCharacters } from '../common/sanitize';
import { RISK_BANDS } from './riskPolicy';
import { FactorAssessment, RISK_CATEGORIES, RiskAnalysis, RiskAssessment, RiskCategory } from './types';

const RULE = '────────────────────────────';
/** Upper bounds on what is shown individually, to keep the Output Channel readable. */
const MAX_DETAILED = 25;
const MAX_COMPACT = 100;
const MAX_OBSERVED_SHOWN = 3;
const MAX_MISSING_SHOWN = 3;
const MAX_EVIDENCE_SHOWN = 3;

/** Multi-line report section for the Output Channel (appended after the STRIDE section). */
export function formatRiskReport(analysis: RiskAnalysis): string[] {
  const s = analysis.summary;
  const bands = RISK_BANDS.map((b) => `${b.category} ${b.min}–${b.max}`).join(' · ');
  const lines: string[] = [
    'Risk Assessment',
    RULE,
    'Inherent risk of CANDIDATE threats if their stated assumptions hold. These are not confirmed vulnerabilities,',
    'and a rating is not a statement about exploitability.',
    `Ratings are rule-default expert judgments (not measured or validated). Bands: ${bands}.`,
    'Every baseline is shown with its best/worst-case range and an uncertainty status.',
    '',
    'Summary:',
    `  Candidate threats: ${s.totalCandidateThreats} (rated ${s.scored}, not rated ${s.notScored})`,
    `  By baseline category (conditional): ${counts(s.byBaselineCategory)}`,
    `  By worst-case category:             ${counts(s.byWorstCaseCategory)}`,
    `  By best-case category:              ${counts(s.byBestCaseCategory)}`,
    `  Observed conditions: ${s.observed.total} — baseline ${counts(s.observed.byBaselineCategory)}`,
    `  Provisional (assumption-dependent): ${s.provisional.total} — baseline ${counts(s.provisional.byBaselineCategory)}`,
    `  Ranges spanning more than one category: ${s.rangesSpanningCategories}`,
    `  Requiring manual review: ${s.manualReview} of ${s.totalCandidateThreats}`,
  ];
  if (s.notAssessedByStride > 0) {
    lines.push(`  STRIDE items that could not be assessed (no rating): ${s.notAssessedByStride}`);
  }
  lines.push('  No combined project risk score is calculated: threats share causes, so ratings are not added or averaged.');

  lines.push('', 'Ranked Findings (worst case first):');
  if (analysis.assessments.length === 0) {
    lines.push('  None');
  }
  analysis.assessments.slice(0, MAX_DETAILED).forEach((a, i) => lines.push(...detailedLines(a, i + 1)));

  const rest = analysis.assessments.slice(MAX_DETAILED);
  if (rest.length > 0) {
    lines.push('', `Further findings (compact), ${Math.min(rest.length, MAX_COMPACT)} of ${rest.length}:`);
    rest.slice(0, MAX_COMPACT).forEach((a, i) => lines.push(`  ${MAX_DETAILED + i + 1}. ${a.ruleId}  ${a.title} — ${compactRisk(a)}`));
    if (rest.length > MAX_COMPACT) {
      lines.push(`  … and ${rest.length - MAX_COMPACT} more finding(s) not listed.`);
    }
  }

  if (analysis.warnings.length > 0) {
    lines.push('', 'Risk Warnings:', ...analysis.warnings.map((w) => `  • ${w}`));
  }
  lines.push('', 'Analysis Limitations:', ...analysis.limitations.map((l) => `  • ${l}`));
  lines.push('', analysis.warnings.length > 0 ? 'Risk assessment completed with warnings.' : 'Risk assessment completed successfully.');

  return lines.map(stripControlCharacters); // names come from the scanned project: no forged lines
}

/* ------------------------------ helpers ------------------------------ */

function counts(c: Record<RiskCategory, number>): string {
  return RISK_CATEGORIES.map((k) => `${k} ${c[k]}`).join(' · ');
}

function span(min: number, max: number): string {
  return min === max ? `${min}` : `${min}–${max}`;
}

function categorySpan(min: RiskCategory, max: RiskCategory): string {
  return min === max ? min : `${min}–${max}`;
}

function statusText(a: RiskAssessment): string {
  if (a.uncertainty.label === 'provisional') return 'PROVISIONAL — manual review required';
  if (a.uncertainty.label === 'observed-condition') {
    return a.uncertainty.manualReview ? 'OBSERVED CONDITION — manual review required (range spans categories)' : 'OBSERVED CONDITION — category established within the range';
  }
  return 'NOT SCORED — manual review required';
}

/** The baseline, its range and the uncertainty status: always together. */
function riskLine(a: RiskAssessment): string {
  if (a.status !== 'scored' || !a.risk) {
    return `risk: not scored — ${a.notScoredReason ?? 'no reliable rating could be established'} · status: ${statusText(a)}`;
  }
  const r = a.risk;
  const how = a.uncertainty.label === 'provisional' ? 'conditional on stated assumptions' : 'rule-default';
  return (
    `risk: baseline ${r.baseline} (${r.baselineCategory}, ${how}) · range ${span(r.min, r.max)} (${categorySpan(r.minCategory, r.maxCategory)}) · status: ${statusText(a)}`
  );
}

function compactRisk(a: RiskAssessment): string {
  if (a.status !== 'scored' || !a.risk) return `not scored · ${statusText(a)}`;
  const r = a.risk;
  return `baseline ${r.baseline} (${r.baselineCategory}) · range ${span(r.min, r.max)} (${categorySpan(r.minCategory, r.maxCategory)}) · ${a.uncertainty.label === 'provisional' ? 'PROVISIONAL' : 'OBSERVED CONDITION'}${a.uncertainty.manualReview ? ', manual review' : ''}`;
}

function factorLines(name: string, f: FactorAssessment): string[] {
  const lines = [
    `      ${name}: ${f.baseline} (range ${span(f.min, f.max)}) — ${f.reason}`,
    `        best case ${f.min}: ${f.minReason}`,
    `        worst case ${f.max}: ${f.maxReason}`,
  ];
  if (f.narrowedBy) lines.push(`        narrowed by observation: ${f.narrowedBy}`);
  return lines;
}

function detailedLines(a: RiskAssessment, rank: number): string[] {
  const lines = [
    `  ${rank}. ${a.ruleId}  ${a.title}`,
    `      target: ${a.target.kind} "${a.target.name}"   threat: ${a.threatId}`,
    `      ${riskLine(a)}`,
  ];
  if (a.likelihood) lines.push(...factorLines('likelihood', a.likelihood));
  if (a.impact) lines.push(...factorLines('impact', a.impact));

  for (const o of a.information.observed.slice(0, MAX_OBSERVED_SHOWN)) lines.push(`      observed: ${o}`);
  if (a.information.observed.length > MAX_OBSERVED_SHOWN) {
    lines.push(`      observed: … and ${a.information.observed.length - MAX_OBSERVED_SHOWN} more observation(s).`);
  }
  for (const x of a.information.assumed) lines.push(`      assumed: ${x}`);
  for (const x of a.information.unknown) lines.push(`      unknown driver: ${x}`);
  for (const x of a.information.missing.slice(0, MAX_MISSING_SHOWN)) lines.push(`      missing information: ${x}`);
  if (a.information.missing.length > MAX_MISSING_SHOWN) {
    lines.push(`      missing information: … and ${a.information.missing.length - MAX_MISSING_SHOWN} more (see the STRIDE section).`);
  }
  for (const x of a.limitations) lines.push(`      limitation: ${x}`);
  for (const x of a.uncertainty.manualReviewReasons) lines.push(`      manual review: ${x}`);
  for (const e of a.evidence.slice(0, MAX_EVIDENCE_SHOWN)) lines.push(`      evidence: ${e.description} [rule: ${e.rule}]`);
  if (a.evidence.length > MAX_EVIDENCE_SHOWN) lines.push(`      evidence: … and ${a.evidence.length - MAX_EVIDENCE_SHOWN} more item(s).`);
  return lines;
}
