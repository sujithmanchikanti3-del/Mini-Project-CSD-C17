import { formatArchitectureReport } from '../architecture/formatArchitectureModel';
import { sanitizeErrorMessage, stripControlCharacters } from '../common/sanitize';
import { formatRiskReport } from '../risk/formatRiskAssessment';
import { formatStrideReport } from '../stride/formatStrideAnalysis';
import { formatVulnerabilityReport } from '../vulnerability/formatVulnerabilityReport';
import { UnifiedAssessment } from './unifiedAssessment';

/**
 * Text report for the unified assessment. Sections are produced by the EXISTING formatters, in order:
 * architecture -> STRIDE -> risk -> vulnerabilities, followed by the cross-reference. Nothing is summed or merged.
 */
export function formatUnifiedReport(u: UnifiedAssessment): string[] {
  const { local, vulnerability: v } = u;
  const lines: string[] = [];
  const section = (title: string, build: () => string[]) => {
    try {
      lines.push(...build());
    } catch (error) {
      lines.push(`${title}: this section could not be displayed (${sanitizeErrorMessage(error)}).`);
    }
    lines.push('');
  };

  lines.push(
    '=== Unified security assessment ===',
    `Workspace: ${local.scan.workspaceName}`,
    `Generated: ${u.generatedAt}`,
    '',
    'HOW TO READ THIS REPORT',
    '- Four separate results are shown, each with its own meaning. They are NOT merged into one score and nothing is counted twice.',
    '  1. Architecture: what the scanned files declare (no runtime facts).',
    '  2. STRIDE: candidate threats derived from that architecture. Not confirmed vulnerabilities.',
    '  3. Risk: the inherent risk of those candidate threats (V0.6 policy). Not a measure of exploitability.',
    '  4. Vulnerabilities: NVD CVE matches for dependency versions. A version-range match, not proof of exploitability.',
    '- The cross-reference only points from a vulnerable dependency to STRIDE threats that mention the same component.',
    ''
  );

  const sev = (cat: string) => local.risk.summary.byBaselineCategory[cat as keyof typeof local.risk.summary.byBaselineCategory] ?? 0;
  const findings = (v.assessment?.dependencies ?? []).flatMap((d) => d.findings);
  const affected = findings.filter((f) => f.classification === 'AFFECTED').length;
  lines.push(
    'Overview (each line is a separate count from a separate source)',
    `- Architecture components: ${local.architecture.components.length}; relationships: ${local.architecture.relationships.length}`,
    `- STRIDE candidate threats: ${local.stride.threats.length}`,
    `- Risk ratings (V0.6, baseline): Critical ${sev('Critical')}, High ${sev('High')}, Medium ${sev('Medium')}, Low ${sev('Low')}; ${local.risk.summary.notScored} not scored`,
    `- CVE findings (NVD): ${v.assessment ? `${affected} affected, ${findings.length - affected} possibly affected` : 'not available'}`,
    `- Vulnerability stage: ${v.status.toUpperCase()}${v.reason ? ` — ${v.reason}` : ''}`,
    ''
  );
  if (v.status !== 'completed') {
    lines.push(
      v.status === 'incomplete'
        ? 'WARNING: the vulnerability stage is INCOMPLETE. Missing CVE results do not mean the dependencies are free of vulnerabilities.'
        : 'NOTE: the vulnerability stage did not produce results. The local assessment below is complete and unaffected; no CVE conclusion can be drawn.',
      ''
    );
  }
  for (const w of u.warnings) lines.push(`Warning: ${w}`);
  if (u.warnings.length) lines.push('');

  section('Architecture model', () => formatArchitectureReport(local.architecture));
  section('STRIDE threat analysis', () => formatStrideReport(local.stride));
  section('Risk assessment', () => formatRiskReport(local.risk));

  if (v.assessment) {
    section('Dependency vulnerability assessment', () => formatVulnerabilityReport(v.assessment!));
  } else {
    lines.push('Dependency vulnerability assessment (NVD): NOT AVAILABLE', `  ${v.reason ?? 'Not run.'}`, '');
  }

  lines.push('Cross-reference: vulnerable dependencies and the STRIDE threats that mention the same component');
  if (u.crossReferences.length === 0) {
    lines.push('  (no dependency has CVE findings, or the vulnerability stage produced none)');
  }
  for (const x of u.crossReferences) {
    lines.push(`* ${x.dependency.name}${x.dependency.declaredVersion ? `@${x.dependency.declaredVersion}` : ''} (${x.dependency.ecosystem}) — ${x.findings.length} CVE finding(s): ${x.findings.map((f) => `${f.cveId} [${f.classification === 'AFFECTED' ? 'affected' : 'possible'}]`).join(', ')}`);
    lines.push(`    Architecture component: ${x.componentId ?? 'none'}${x.declaredBy.length ? `; declared by ${x.declaredBy.join(', ')}` : ''}`);
    for (const t of x.relatedThreats) {
      const rating = t.riskStatus === 'scored' ? `V0.6 baseline risk ${t.baselineCategory}` : `V0.6 ${t.riskStatus}`;
      lines.push(`    STRIDE ${t.category}: ${t.title} (${t.threatId}; ${t.basis}; ${rating}) — related via ${t.via}`);
    }
    if (x.note) lines.push(`    ${x.note}`);
  }
  lines.push(
    '',
    'Recommendations',
    '- The current rule engine does not define mitigation recommendations; none are shown. (They are planned for the AI-assistance phase.) CVE entries state NVD affected ranges; check the NVD record for the fixed version.',
    ''
  );
  return lines.map((l) => stripControlCharacters(l));
}

export function formatUnifiedSummary(u: UnifiedAssessment): string {
  const findings = (u.vulnerability.assessment?.dependencies ?? []).flatMap((d) => d.findings);
  const affected = findings.filter((f) => f.classification === 'AFFECTED').length;
  const cve = u.vulnerability.assessment
    ? `${affected} affected / ${findings.length - affected} possibly affected CVE finding(s)${u.vulnerability.status === 'incomplete' ? ' (INCOMPLETE)' : ''}`
    : `CVE lookup ${u.vulnerability.status}`;
  return `Unified assessment: ${u.local.stride.threats.length} STRIDE candidate threat(s), ${u.local.risk.summary.scored} risk-rated, ${cve}. Results are shown separately, not combined.`;
}
