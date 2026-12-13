import { analyzeProject, ProjectAnalysisResult } from '../analyzeProject';
import { StrideThreat } from '../stride/types';
import { RiskCategory } from '../risk/types';
import { sanitizeErrorMessage } from '../common/sanitize';
import { AssessOptions, assessVulnerabilities } from '../vulnerability/vulnerabilityAssessment';
import { DependencyAssessment, VulnerabilityAssessment, VulnerabilityFinding } from '../vulnerability/types';
import { TechnologyInventory } from '../scanner/technology/types';

/**
 * Unified security assessment: connects the existing results WITHOUT merging them.
 *
 *   local (always, offline)  : V0.2 scan -> V0.3 technology -> V0.4 architecture -> V0.5 STRIDE -> V0.6 risk   (analyzeProject, unchanged)
 *   vulnerability (optional) : V0.7 NVD dependency assessment                                                   (assessVulnerabilities, unchanged)
 *   cross-references         : for each dependency with CVE findings, the architecture component it corresponds to
 *                              and the STRIDE threats / V0.6 risk ratings that refer to that SAME component.
 *
 * Meaning is preserved: STRIDE threats are candidate threats from declared architecture, V0.6 ratings are the inherent
 * risk of those candidates, CVE findings are NVD version-range matches. There is NO combined score, no field that adds
 * them up, and nothing is copied: cross-references hold ids plus references to the original finding objects, so
 * nothing can be counted twice. A failure or absence of the vulnerability stage never changes or removes the local result.
 * Independent of the `vscode` module so it can be tested directly.
 */

export type VulnerabilityStageStatus = 'completed' | 'incomplete' | 'not-run' | 'failed';

export interface VulnerabilityStage {
  status: VulnerabilityStageStatus;
  /** Why the stage did not run / fail, or what made it incomplete. */
  reason?: string;
  assessment?: VulnerabilityAssessment;
}

export interface RelatedThreatRef {
  threatId: string;
  category: StrideThreat['category'];
  title: string;
  basis: StrideThreat['basis'];
  /** How the threat relates to the dependency (the model's own relationships; nothing is inferred beyond them). */
  via: 'the dependency component itself' | 'a component identified by this library (built-with)' | 'a service this library is a client for (client-library-for)';
  /** The V0.6 rating for that threat, referenced read-only. 'unavailable' if risk scoring produced nothing for it. */
  riskStatus: 'scored' | 'not-scored' | 'unavailable';
  baselineCategory?: RiskCategory;
}

export interface CveCrossReference {
  dependency: Pick<DependencyAssessment, 'name' | 'declaredVersion' | 'ecosystem' | 'source' | 'category'>;
  /** Architecture component id of the library, or null if the model has no matching component. */
  componentId: string | null;
  /** Names of the project modules that declare the dependency (from `declares-dependency` relationships). */
  declaredBy: string[];
  /** The ORIGINAL finding objects from the vulnerability assessment (same references, not copies). */
  findings: ReadonlyArray<VulnerabilityFinding>;
  relatedThreats: RelatedThreatRef[];
  note?: string;
}

export interface UnifiedAssessment {
  generatedAt: string;
  local: ProjectAnalysisResult;
  vulnerability: VulnerabilityStage;
  crossReferences: CveCrossReference[];
  warnings: string[];
}

/** Same identifier the V0.4 architecture builder gives to a dependency's library component. */
export function libraryComponentId(dep: { ecosystem: string; source: string; category: string; name: string }): string {
  return `lib:${dep.ecosystem}|${dep.source}|${dep.category}|${dep.name}`;
}

/** Run the V0.7 stage. Never throws: a failure becomes a 'failed' stage and the local results stay intact. */
export async function runVulnerabilityStage(
  inventory: TechnologyInventory,
  workspaceName: string,
  nvd: AssessOptions | null,
  notRunReason?: string
): Promise<VulnerabilityStage> {
  if (!nvd) return { status: 'not-run', reason: notRunReason ?? 'Vulnerability intelligence was not requested.' };
  try {
    const assessment = await assessVulnerabilities(inventory, workspaceName, nvd);
    const reason = assessment.aborted ?? (assessment.incomplete ? 'Some dependencies could not be fully looked up in NVD.' : undefined);
    return { status: assessment.incomplete ? 'incomplete' : 'completed', ...(reason ? { reason } : {}), assessment };
  } catch (error) {
    return { status: 'failed', reason: `The NVD stage failed unexpectedly: ${sanitizeErrorMessage(error)}` };
  }
}

/** Combine an already computed local analysis with a vulnerability stage. Pure: reads both, changes neither. */
export function assembleUnifiedAssessment(local: ProjectAnalysisResult, vulnerability: VulnerabilityStage, now: () => Date = () => new Date()): UnifiedAssessment {
  const warnings: string[] = [];
  let crossReferences: CveCrossReference[] = [];
  try {
    crossReferences = vulnerability.assessment ? buildCrossReferences(local, vulnerability.assessment) : [];
  } catch (error) {
    warnings.push(`Cross-references could not be built: ${sanitizeErrorMessage(error)}. The individual results are unaffected.`);
  }
  return { generatedAt: now().toISOString(), local, vulnerability, crossReferences, warnings };
}

/** Whole workflow in one call (used by tests and by callers that already hold NVD options). */
export async function runUnifiedAssessment(
  rootPath: string,
  workspaceName: string | undefined,
  options: { nvd: AssessOptions | null; notRunReason?: string; now?: () => Date }
): Promise<UnifiedAssessment> {
  const local = await analyzeProject(rootPath, workspaceName); // offline; WorkspaceScanError propagates exactly as for Analyze Project
  const stage = await runVulnerabilityStage(local.technology, local.scan.workspaceName, options.nvd, options.notRunReason);
  return assembleUnifiedAssessment(local, stage, options.now);
}

function buildCrossReferences(local: ProjectAnalysisResult, vuln: VulnerabilityAssessment): CveCrossReference[] {
  const { architecture, stride, risk } = local;
  const componentIds = new Set(architecture.components.map((c) => c.id));
  const nameOf = new Map(architecture.components.map((c) => [c.id, c.name]));
  const relationships = new Map(architecture.relationships.map((r) => [r.id, r]));
  const riskByThreat = new Map(risk.assessments.map((a) => [a.threatId, a]));
  const out: CveCrossReference[] = [];

  for (const dep of vuln.dependencies) {
    if (dep.findings.length === 0) continue;
    const id = libraryComponentId(dep);
    const linked = componentIds.has(id);
    const ref: CveCrossReference = {
      dependency: { name: dep.name, declaredVersion: dep.declaredVersion, ecosystem: dep.ecosystem, source: dep.source, category: dep.category },
      componentId: linked ? id : null,
      declaredBy: [],
      findings: dep.findings,
      relatedThreats: [],
    };
    if (!linked) {
      ref.note = 'The architecture model has no component for this dependency, so no STRIDE threat can be linked to it.';
      out.push(ref);
      continue;
    }
    ref.declaredBy = architecture.relationships
      .filter((r) => r.type === 'declares-dependency' && r.targetId === id)
      .map((r) => nameOf.get(r.sourceId) ?? r.sourceId)
      .sort();

    // Components the V0.4 model itself ties to this library: the library, components identified from it, services it is a client for.
    const associated = new Map<string, RelatedThreatRef['via']>([[id, 'the dependency component itself']]);
    for (const r of architecture.relationships) {
      if (r.type === 'built-with' && r.targetId === id && !associated.has(r.sourceId)) associated.set(r.sourceId, 'a component identified by this library (built-with)');
      if (r.type === 'client-library-for' && r.sourceId === id && !associated.has(r.targetId)) associated.set(r.targetId, 'a service this library is a client for (client-library-for)');
    }
    const viaRelationship = (relId: string): RelatedThreatRef['via'] | undefined => {
      const r = relationships.get(relId);
      return r && (r.targetId === id || r.sourceId === id) ? 'the dependency component itself' : undefined;
    };
    for (const t of stride.threats) {
      const via =
        associated.get(t.target.id) ??
        t.relatedComponentIds.map((c) => associated.get(c)).find((v) => v !== undefined) ??
        (t.target.kind === 'relationship' ? viaRelationship(t.target.id) : undefined) ??
        t.relatedRelationshipIds.map(viaRelationship).find((v) => v !== undefined);
      if (!via) continue;
      const a = riskByThreat.get(t.id);
      ref.relatedThreats.push({
        threatId: t.id, category: t.category, title: t.title, basis: t.basis, via,
        riskStatus: !a ? 'unavailable' : a.status,
        ...(a?.risk ? { baselineCategory: a.risk.baselineCategory } : {}),
      });
    }
    if (ref.relatedThreats.length === 0) ref.note = 'No STRIDE threat currently refers to this component. That says nothing about the CVE findings, which stand on their own.';
    out.push(ref);
  }
  return out;
}
