// Subset of the backend JSON (see backend/src/services/storage/types.ts and the engine's result types).
export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type StageState = 'pending' | 'running' | 'done' | 'skipped' | 'failed';
export interface Stage { name: 'upload' | 'extraction' | 'analysis' | 'nvd' | 'ai'; state: StageState; detail?: string }

export interface Component { id: string; type: string; name: string; certainty: string }
export interface Relationship { id: string; type: string; sourceId: string; targetId: string }
export interface Technology { name: string; version: string | null; ecosystem: string; source: string }
export interface Dependency { name: string; version: string | null; ecosystem: string; category: string; source: string }
export interface Threat {
  id: string; ruleId: string; category: string; title: string; description: string; basis: 'observed' | 'assumption-dependent';
  target: { kind: string; id: string; name: string }; assumptions: string[]; limitations: string[];
  observations: Array<{ statement: string; evidence: Array<{ source: string; description: string }> }>;
}
export interface RiskItem {
  threatId: string; title: string; status: 'scored' | 'not-scored';
  likelihood?: { baseline: number; min: number; max: number; reason: string };
  impact?: { baseline: number; min: number; max: number; reason: string };
  risk?: { baseline: number; min: number; max: number; baselineCategory: Severity; minCategory: Severity; maxCategory: Severity };
  uncertainty: { label: string; manualReview: boolean; manualReviewReasons: string[] };
}
export interface Finding {
  cveId: string; classification: 'AFFECTED' | 'POSSIBLY_AFFECTED'; confidence: 'High' | 'Medium' | 'Low'; reasons: string[]; matchedRange: string;
  cvss: { version: string; score: number; severity: string | null } | null; published: string | null; summary: string;
}
export interface DepAssessment {
  name: string; declaredVersion: string | null; ecosystem: string; source: string; status: string; cpeProducts: string[]; findings: Finding[]; notes: string[];
}
export interface CrossRef {
  dependency: { name: string; declaredVersion: string | null; ecosystem: string };
  componentId: string | null; declaredBy: string[]; findings: Finding[]; note?: string;
  relatedThreats: Array<{ threatId: string; category: string; title: string; basis: string; via: string; riskStatus: string; baselineCategory?: Severity }>;
}
export interface Unified {
  generatedAt: string;
  local: {
    scan: { fileCount: number; configurationFiles: string[]; warnings: string[] };
    technology: { technologies: Technology[]; dependencies: Dependency[] };
    architecture: { components: Component[]; relationships: Relationship[]; warnings: string[] };
    stride: { threats: Threat[]; notAssessed: unknown[] };
    risk: { assessments: RiskItem[]; summary: { byBaselineCategory: Record<Severity, number>; notScored: number; scored: number } };
  };
  vulnerability: {
    status: 'completed' | 'incomplete' | 'not-run' | 'failed'; reason?: string;
    assessment?: { dependencies: DepAssessment[]; warnings: string[]; stats: { requestsMade: number; cacheHits: number; usedApiKey: boolean } };
  };
  crossReferences: CrossRef[];
}
export interface Ai {
  source: 'ai-generated'; status: 'completed' | 'partial' | 'skipped' | 'unavailable' | 'failed'; reason?: string; model?: string; summary?: string;
  threats: Array<{ threatId: string; explanation: string; impact: string; mitigations: Array<{ action: string; priority: 'high' | 'medium' | 'low' }> }>;
  vulnerabilities: Array<{ ref: string; cveId: string; dependency: string; explanation: string; impact: string; remediation: string }>;
  priorities: Array<{ kind: 'threat' | 'vulnerability'; id: string; dependency?: string; rank: number; rationale: string }>;
  rejectedItems: number; disclosure: string[];
  coverage?: { threatsSent: number; threatsTotal: number; vulnerabilitiesSent: number; vulnerabilitiesTotal: number };
}
export interface AssessmentRecord {
  id: string; projectName: string; createdAt: string; finishedAt?: string; status: 'queued' | 'running' | 'completed' | 'failed';
  stages: Stage[]; options: { useNvd: boolean; useAi: boolean }; error?: string;
  extraction?: { fileCount: number; totalBytes: number; skipped: Array<{ name: string; reason: string }> };
  result?: { unified: Unified; ai: Ai };
}
export interface Summary {
  id: string; projectName: string; createdAt: string; status: AssessmentRecord['status']; options: { useNvd: boolean; useAi: boolean };
  counts?: { threats: number; affected: number; possible: number; criticalCve: number; risk: Record<string, number> };
  nvdStatus?: string; aiStatus?: string;
}
export interface Stats {
  assessments: { total: number; completed: number }; threats: number; cve: { affected: number; possible: number; critical: number };
  risk: Record<Severity, number>; recent: Summary[];
}
export interface ServerConfig { limits: { maxUploadBytes: number; maxExtractedBytes: number; maxFiles: number }; nvdKeyConfigured: boolean; aiConfigured: boolean; aiModel: string | null }
