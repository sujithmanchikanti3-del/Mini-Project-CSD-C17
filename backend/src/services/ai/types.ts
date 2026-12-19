/**
 * AI-assisted analysis result. EVERYTHING in here is AI-generated text attached to rule-based findings by id;
 * it never adds findings. `source` is a constant so the UI and report can always label it.
 */
export type AiStatus = 'completed' | 'partial' | 'skipped' | 'unavailable' | 'failed';

export interface AiMitigation {
  action: string;
  priority: 'high' | 'medium' | 'low';
}

export interface AiThreatExplanation {
  /** STRIDE threat id from the rule-based analysis. */
  threatId: string;
  explanation: string;
  impact: string;
  mitigations: AiMitigation[];
}

export interface AiVulnerabilityExplanation {
  /** Reference "V<n>" given in the request; resolved to the CVE and dependency below. */
  ref: string;
  cveId: string;
  dependency: string;
  explanation: string;
  impact: string;
  remediation: string;
}

export interface AiPriority {
  kind: 'threat' | 'vulnerability';
  /** Threat id or CVE id. */
  id: string;
  dependency?: string;
  rank: number;
  rationale: string;
}

export interface AiAnalysis {
  source: 'ai-generated';
  status: AiStatus;
  reason?: string;
  model?: string;
  generatedAt?: string;
  summary?: string;
  threats: AiThreatExplanation[];
  vulnerabilities: AiVulnerabilityExplanation[];
  priorities: AiPriority[];
  /** Items the model returned that were discarded because they referenced unknown ids or unknown CVEs. */
  rejectedItems: number;
  /** What was sent to the external provider (categories of data, not the data itself). */
  disclosure: string[];
  /** How many findings were included in the request (the rest were not analysed by AI). */
  coverage?: { threatsSent: number; threatsTotal: number; vulnerabilitiesSent: number; vulnerabilitiesTotal: number };
}

export interface AiClient {
  readonly model: string;
  /** Returns the model's raw text. Throws AiError on any failure. */
  complete(system: string, user: string): Promise<string>;
}

export class AiError extends Error {
  constructor(message: string, public readonly retryable = false) {
    super(message);
    this.name = 'AiError';
  }
}

export const AI_DISCLOSURE: ReadonlyArray<string> = [
  'STRIDE threat titles, descriptions, categories, assumptions, target component names and their rule-based risk category',
  'Detected dependency names, declared versions and ecosystems for dependencies that have CVE findings',
  'CVE identifiers, CVSS scores, affected version ranges and the public NVD description text of matched CVEs',
  'Names of detected technologies',
  'For URL assessments only: public website response security-header and transport observations, plus scan coverage limitations',
  'NOT sent: source code, file contents, file names or paths, the project or archive name, secrets, or your API keys',
];
