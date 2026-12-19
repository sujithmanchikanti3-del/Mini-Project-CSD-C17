import { stripControlCharacters, UnifiedAssessment } from '../../engine';
import { AI_DISCLOSURE, AiAnalysis, AiClient, AiError, AiPriority, AiThreatExplanation, AiVulnerabilityExplanation } from './types';

/**
 * AI stage. The model only EXPLAINS findings the rule-based engine already produced.
 *  - It receives a compact structured summary (see AI_DISCLOSURE), never source code.
 *  - Items are referenced by id. Anything that references an unknown id, or mentions a CVE id that is not in the
 *    assessment, is DISCARDED and counted in `rejectedItems`. The AI cannot create findings or CVE matches.
 *  - Any failure yields status 'unavailable'/'failed' with empty AI content; the rule-based results are unaffected.
 */

const MAX_THREATS = 30;
const MAX_VULNS = 25;
const SYSTEM_PROMPT = `You are a security analyst assistant embedded in a rule-based architecture assessment tool.
Rules you must follow:
- Use ONLY the JSON you are given. Do not invent threats, vulnerabilities, components, versions or CVE identifiers. Only mention a CVE id that appears in the input.
- Refer to items ONLY by the "ref" values supplied (T1, T2, ... and V1, V2, ...). Do not create new refs.
- Threats with basis "assumption-dependent" are candidate threats that depend on stated assumptions; say so and do not describe them as confirmed.
- Vulnerabilities marked "POSSIBLY_AFFECTED" are not confirmed matches; say so. Never claim exploitation has occurred.
- Be concise, concrete and practical. Give mitigations a developer can act on.
Respond with ONE JSON object and nothing else (no markdown fences), exactly in this shape:
{"summary": string,
 "threats": [{"ref": string, "explanation": string, "impact": string, "mitigations": [{"action": string, "priority": "high"|"medium"|"low"}]}],
 "vulnerabilities": [{"ref": string, "explanation": string, "impact": string, "remediation": string}],
 "priorities": [{"ref": string, "rank": number, "rationale": string}]}`;

const SEVERITY: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
const clip = (s: string, n: number) => stripControlCharacters(String(s ?? '')).replace(/\s+/g, ' ').trim().slice(0, n);

export interface AiRequestContext {
  payload: unknown;
  /** Opaque reference sent to the model (T1, T2, ...) -> real STRIDE threat id. Real ids embed file and directory names, so they are never sent. */
  threatRefs: Map<string, { id: string }>;
  vulnRefs: Map<string, { cveId: string; dependency: string }>;
  knownCves: Set<string>;
  coverage: NonNullable<AiAnalysis['coverage']>;
}

export function buildAiContext(u: UnifiedAssessment): AiRequestContext {
  const { local } = u;
  const riskById = new Map(local.risk.assessments.map((a) => [a.threatId, a]));
  const threatsSorted = [...local.stride.threats].sort((a, b) => (riskById.get(b.id)?.risk?.baseline ?? 0) - (riskById.get(a.id)?.risk?.baseline ?? 0));
  const threats = threatsSorted.slice(0, MAX_THREATS);
  const threatRefs = new Map(threats.map((t, i) => [`T${i + 1}`, { id: t.id }]));
  const refOf = new Map(threats.map((t, i) => [t.id, `T${i + 1}`]));

  const findings = (u.vulnerability.assessment?.dependencies ?? []).flatMap((d) => d.findings.map((f) => ({ d, f })));
  findings.sort((a, b) =>
    (b.f.classification === 'AFFECTED' ? 1 : 0) - (a.f.classification === 'AFFECTED' ? 1 : 0) ||
    (SEVERITY[(b.f.cvss?.severity ?? '').toUpperCase()] ?? 0) - (SEVERITY[(a.f.cvss?.severity ?? '').toUpperCase()] ?? 0));
  const picked = findings.slice(0, MAX_VULNS);
  const vulnRefs = new Map<string, { cveId: string; dependency: string }>();
  const vulnerabilities = picked.map(({ d, f }, i) => {
    const ref = `V${i + 1}`;
    vulnRefs.set(ref, { cveId: f.cveId, dependency: `${d.name}${d.declaredVersion ? `@${d.declaredVersion}` : ''}` });
    return {
      ref, cveId: f.cveId, dependency: d.name, declaredVersion: d.declaredVersion, ecosystem: d.ecosystem,
      classification: f.classification, confidence: f.confidence, cvss: f.cvss, affectedRange: f.matchedRange,
      nvdDescription: clip(f.summary, 400), matchNotes: f.reasons.slice(0, 3).map((r) => clip(r, 200)),
    };
  });

  const payload = {
    technologies: local.technology.technologies.slice(0, 40).map((t) => ({ name: t.name, ecosystem: t.ecosystem })),
    threats: threats.map((t) => {
      const r = riskById.get(t.id);
      return {
        ref: refOf.get(t.id), category: t.category, title: t.title, description: clip(t.description, 400), basis: t.basis,
        target: t.target.name, assumptions: t.assumptions.slice(0, 3).map((a) => clip(a, 200)),
        riskCategory: r?.risk?.baselineCategory ?? 'not scored',
      };
    }),
    vulnerabilities,
    // Includes deterministic website observations (for URL assessments) and scanner limitations.
    assessmentNotes: local.scan.warnings.slice(0, 40).map((warning) => clip(warning, 300)),
  };
  const knownCves = new Set(findings.map((x) => x.f.cveId));
  return {
    payload, threatRefs, vulnRefs, knownCves,
    coverage: { threatsSent: threats.length, threatsTotal: local.stride.threats.length, vulnerabilitiesSent: picked.length, vulnerabilitiesTotal: findings.length },
  };
}

const empty = (status: AiAnalysis['status'], reason: string, extra: Partial<AiAnalysis> = {}): AiAnalysis => ({
  source: 'ai-generated', status, reason, threats: [], vulnerabilities: [], priorities: [], rejectedItems: 0, disclosure: [...AI_DISCLOSURE], ...extra,
});

export const skippedAnalysis = (reason: string): AiAnalysis => empty('skipped', reason);

export async function analyzeWithAi(u: UnifiedAssessment, client: AiClient | null, now: () => Date = () => new Date()): Promise<AiAnalysis> {
  if (!client) return empty('skipped', 'No AI provider is configured (set GROQ_API_KEY on the server). Rule-based results are complete.');
  const ctx = buildAiContext(u);
  if (ctx.threatRefs.size === 0 && ctx.vulnRefs.size === 0) return empty('skipped', 'There were no findings to explain.', { model: client.model });

  let raw: string;
  try {
    raw = await client.complete(SYSTEM_PROMPT, JSON.stringify(ctx.payload));
  } catch (error) {
    return empty('unavailable', `The AI service could not be reached: ${error instanceof AiError ? error.message : 'unexpected error'}. Rule-based results are unaffected.`, { model: client.model, coverage: ctx.coverage });
  }
  try {
    return validate(raw, ctx, client.model, now);
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'unknown validation error';

    return empty(
      'failed',
      `The AI response could not be validated: ${detail}. Rule-based results are unaffected.`,
      { model: client.model, coverage: ctx.coverage }
    );
  }
}

function extractJson(raw: string): unknown {
  const text = raw.trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '');
  const start = text.indexOf('{');
  const end = text.lastIndexOf('}');
  if (start < 0 || end <= start) throw new Error('no JSON object');
  return JSON.parse(text.slice(start, end + 1));
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

export function validate(raw: string, ctx: AiRequestContext, model: string, now: () => Date): AiAnalysis {
  const j = extractJson(raw);
  if (!isObj(j)) throw new Error('not an object');
  let rejected = 0;
  /** True if the text only mentions CVE ids that exist in the assessment. */
  const cveSafe = (...texts: string[]) => texts.every((t) => (t.match(/CVE-\d{4}-\d{4,}/gi) ?? []).every((id) => ctx.knownCves.has(id.toUpperCase())));

  const threats: AiThreatExplanation[] = [];
  const seenT = new Set<string>();
  for (const t of Array.isArray(j.threats) ? j.threats : []) {
    const real = isObj(t) && typeof t.ref === 'string' ? ctx.threatRefs.get(t.ref) : undefined;
    if (!isObj(t) || !real || seenT.has(t.ref as string) || typeof t.explanation !== 'string') { rejected++; continue; }
    const explanation = clip(t.explanation, 900);
    const impact = clip(typeof t.impact === 'string' ? t.impact : '', 500);
    const mitigations = (Array.isArray(t.mitigations) ? t.mitigations : []).filter(isObj).slice(0, 5)
      .map((m) => ({ action: clip(String(m.action ?? ''), 300), priority: (['high', 'medium', 'low'].includes(String(m.priority)) ? m.priority : 'medium') as 'high' | 'medium' | 'low' }))
      .filter((m) => m.action.length > 0);
    if (!cveSafe(explanation, impact, ...mitigations.map((m) => m.action))) { rejected++; continue; }
    seenT.add(t.ref as string);
    threats.push({ threatId: real.id, explanation, impact, mitigations });
  }

  const vulnerabilities: AiVulnerabilityExplanation[] = [];
  const seenV = new Set<string>();
  for (const v of Array.isArray(j.vulnerabilities) ? j.vulnerabilities : []) {
    const target = isObj(v) && typeof v.ref === 'string' ? ctx.vulnRefs.get(v.ref) : undefined;
    if (!isObj(v) || !target || seenV.has(v.ref as string) || typeof v.explanation !== 'string') { rejected++; continue; }
    const explanation = clip(v.explanation, 900);
    const impact = clip(typeof v.impact === 'string' ? v.impact : '', 500);
    const remediation = clip(typeof v.remediation === 'string' ? v.remediation : '', 500);
    if (!cveSafe(explanation, impact, remediation)) { rejected++; continue; }
    seenV.add(v.ref as string);
    vulnerabilities.push({ ref: v.ref as string, cveId: target.cveId, dependency: target.dependency, explanation, impact, remediation });
  }

  const priorities: AiPriority[] = [];
  const seenP = new Set<string>();
  for (const p of Array.isArray(j.priorities) ? j.priorities : []) {
    if (!isObj(p) || typeof p.ref !== 'string' || seenP.has(p.ref)) { rejected++; continue; }
    const rank = Number(p.rank);
    const rationale = clip(typeof p.rationale === 'string' ? p.rationale : '', 300);
    const vuln = ctx.vulnRefs.get(p.ref);
    const threat = ctx.threatRefs.get(p.ref);
    if (!Number.isFinite(rank) || !cveSafe(rationale) || (!threat && !vuln)) { rejected++; continue; }
    seenP.add(p.ref);
    priorities.push(vuln ? { kind: 'vulnerability', id: vuln.cveId, dependency: vuln.dependency, rank, rationale } : { kind: 'threat', id: (threat as { id: string }).id, rank, rationale });
  }
  priorities.sort((a, b) => a.rank - b.rank);

  const summaryRaw = typeof j.summary === 'string' ? clip(j.summary, 800) : '';
  const summary = summaryRaw && cveSafe(summaryRaw) ? summaryRaw : undefined;
  if (summaryRaw && !summary) rejected++;

  const usable = threats.length + vulnerabilities.length;
  if (usable === 0) throw new Error('no usable items');
  return {
    source: 'ai-generated', status: rejected > 0 ? 'partial' : 'completed',
    ...(rejected > 0 ? { reason: `${rejected} item(s) from the AI response were discarded because they referenced unknown findings or CVE identifiers.` } : {}),
    model, generatedAt: now().toISOString(), ...(summary ? { summary } : {}),
    threats, vulnerabilities, priorities, rejectedItems: rejected, disclosure: [...AI_DISCLOSURE], coverage: ctx.coverage,
  };
}
