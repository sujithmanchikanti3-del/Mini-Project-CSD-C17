import { AssessmentRecord } from '../storage/types';
import { createZip } from './zipWriter';

/**
 * ODT (OpenDocument Text 1.2) report generator. Writes the package by hand (zip + XML), so there is no office-library
 * dependency. Every value comes from the stored assessment; nothing is invented. AI text is always inside a box labelled
 * "AI-generated" and kept apart from rule-based findings.
 */

const NS =
  'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" ' +
  'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" ' +
  'xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" ' +
  'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"';

/** Escape text for XML 1.0 and drop characters XML cannot carry. */
export function esc(value: unknown): string {
  return String(value ?? '')
    .replace(/[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd]/g, '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

const p = (text: unknown, style = 'Body') => `<text:p text:style-name="${style}">${esc(text)}</text:p>`;
const h = (level: 1 | 2 | 3, text: string) => `<text:h text:style-name="Heading_20_${level}" text:outline-level="${level}">${esc(text)}</text:h>`;

const SEVERITY_STYLE: Record<string, string> = { critical: 'CellCritical', high: 'CellHigh', medium: 'CellMedium', low: 'CellLow' };
const TOTAL_CM = 17;

let tableCounter = 0;
interface Cell { text: string; severity?: string }
function table(autoStyles: string[], headers: string[], widths: number[], rows: Array<Array<string | Cell>>): string {
  const n = ++tableCounter;
  const sum = widths.reduce((a, b) => a + b, 0);
  const cm = widths.map((w) => ((w / sum) * TOTAL_CM).toFixed(3));
  autoStyles.push(`<style:style style:name="Tbl${n}" style:family="table"><style:table-properties style:width="${TOTAL_CM}cm" table:align="margins"/></style:style>`);
  cm.forEach((w, i) => autoStyles.push(`<style:style style:name="Tbl${n}.C${i}" style:family="table-column"><style:table-column-properties style:column-width="${w}cm"/></style:style>`));
  const cell = (c: string | Cell, head: boolean) => {
    const text = typeof c === 'string' ? c : c.text;
    const sev = typeof c === 'string' ? undefined : SEVERITY_STYLE[(c.severity ?? '').toLowerCase()];
    const style = head ? 'CellHead' : sev ?? 'CellBody';
    return `<table:table-cell table:style-name="${style}" office:value-type="string"><text:p text:style-name="${head ? 'CellHeadText' : 'CellText'}">${esc(text)}</text:p></table:table-cell>`;
  };
  return (
    `<table:table table:name="Table${n}" table:style-name="Tbl${n}">` +
    cm.map((_, i) => `<table:table-column table:style-name="Tbl${n}.C${i}"/>`).join('') +
    `<table:table-header-rows><table:table-row>${headers.map((x) => cell(x, true)).join('')}</table:table-row></table:table-header-rows>` +
    rows.map((r) => `<table:table-row>${r.map((c) => cell(c, false)).join('')}</table:table-row>`).join('') +
    `</table:table>` + p('', 'Spacer')
  );
}

const cap = <T>(list: T[], n: number): { shown: T[]; note: string | null } =>
  list.length > n ? { shown: list.slice(0, n), note: `Showing the first ${n} of ${list.length}. The dashboard lists all of them.` } : { shown: list, note: null };

const sevLabel = (s: string | null | undefined) => (s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : 'Unrated');
const dateStr = (iso: string) => new Date(iso).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');

export function buildContentXml(rec: AssessmentRecord): string {
  tableCounter = 0;
  // Table-cell styles must be automatic styles of the content for LibreOffice to apply them.
  const auto: string[] = [
    cell('CellHead', '#0b3d5c'), cell('CellBody', null), cell('CellCritical', '#fecaca'), cell('CellHigh', '#fed7aa'), cell('CellMedium', '#fef08a'), cell('CellLow', '#bbf7d0'),
  ];
  const body: string[] = [];
  const res = rec.result;
  if (!res) throw new Error('The assessment has no results yet.');
  const u = res.unified;
  const ai = res.ai;
  const { local } = u;
  const vuln = u.vulnerability.assessment;
  const findings = (vuln?.dependencies ?? []).flatMap((d) => d.findings.map((f) => ({ d, f })));
  const affected = findings.filter((x) => x.f.classification === 'AFFECTED').length;
  const rb = local.risk.summary.byBaselineCategory;

  body.push(`<text:p text:style-name="Title">Security Assessment Report</text:p>`, p(rec.projectName, 'Subtitle'), p(`Assessment date: ${dateStr(rec.createdAt)}`, 'Subtitle'));

  // 1
  body.push(h(1, '1. Project information'));
  body.push(table(auto, ['Item', 'Value'], [1, 2.4], [
    ['Project (archive name)', rec.projectName], ['Assessment ID', rec.id], ['Assessment date', dateStr(rec.createdAt)],
    ['Files analysed', String(rec.extraction?.fileCount ?? local.scan.fileCount)],
    ['NVD vulnerability lookup', `${u.vulnerability.status}${u.vulnerability.reason ? ` — ${u.vulnerability.reason}` : ''}`],
    ['AI-assisted explanations', `${ai.status}${ai.reason ? ` — ${ai.reason}` : ''}`],
  ]));

  // 2
  body.push(h(1, '2. Executive summary'));
  body.push(p(`The scan identified ${local.architecture.components.length} architecture components and ${local.technology.dependencies.length} declared dependencies. The rule-based STRIDE analysis produced ${local.stride.threats.length} candidate threats. Their inherent risk (rule-based policy, baseline values) is: ${rb.Critical} Critical, ${rb.High} High, ${rb.Medium} Medium, ${rb.Low} Low${local.risk.summary.notScored ? `, ${local.risk.summary.notScored} not scored` : ''}.`));
  body.push(p(vuln
    ? `The NVD lookup ${u.vulnerability.status === 'completed' ? 'completed' : 'is INCOMPLETE'}: ${affected} CVE finding(s) are version-range matches (affected) and ${findings.length - affected} are possible matches. ${u.vulnerability.status !== 'completed' ? 'Missing results do not mean the dependencies are free of vulnerabilities. ' : ''}A match means the declared version lies in a vulnerable range listed by NVD; it does not show that the code is exploitable.`
    : `No NVD lookup results are available (${u.vulnerability.reason ?? 'not run'}). No conclusion about known vulnerabilities can be drawn.`));
  body.push(table(auto, ['Result', 'Count', 'Source'], [2.2, 0.8, 2.4], [
    ['STRIDE candidate threats', String(local.stride.threats.length), 'Rule-based (verified from project files)'],
    [{ text: 'Risk: Critical (baseline)', severity: 'critical' }, String(rb.Critical), 'Rule-based risk policy'],
    [{ text: 'Risk: High (baseline)', severity: 'high' }, String(rb.High), 'Rule-based risk policy'],
    [{ text: 'Risk: Medium (baseline)', severity: 'medium' }, String(rb.Medium), 'Rule-based risk policy'],
    [{ text: 'Risk: Low (baseline)', severity: 'low' }, String(rb.Low), 'Rule-based risk policy'],
    ['CVE findings: affected', String(affected), 'NVD data, version-range match'],
    ['CVE findings: possibly affected', String(findings.length - affected), 'NVD data, uncertain match'],
  ]));
  body.push(p('These counts come from separate analyses. They are not added together and no combined score is produced.', 'Note'));

  // 3
  body.push(h(1, '3. Assessment methodology'));
  for (const t of [
    'The uploaded archive was extracted into a temporary directory under size, file-count and path-safety limits; no uploaded file was executed. The directory was deleted after the assessment.',
    'Manifests (package.json, requirements.txt, pom.xml, go.mod, Cargo.toml, Dockerfile, docker-compose) were parsed to identify technologies and dependencies, and a deterministic architecture model was built from what the files declare.',
    'STRIDE threats are candidates derived by fixed rules from that model. Each states whether it is observed in the files or depends on assumptions. They are not confirmed vulnerabilities.',
    'Risk is the inherent risk of each candidate threat (likelihood x impact, 1-25) from a documented rule-default policy with best/worst-case ranges. It is not a measure of exploitability.',
    'Vulnerabilities come from the U.S. National Vulnerability Database. Dependencies are mapped to CPE products through a curated table; only mappings verified on nvd.nist.gov can produce an "affected" result, all others are at most "possibly affected". Version ranges are compared locally.',
    ai.status === 'completed' || ai.status === 'partial'
      ? `Explanations and recommendations in sections 10 and 11 were generated by an AI model (${ai.model ?? 'unknown'}) from a structured summary of the findings above. They are not verified findings and were checked only to ensure they reference existing findings and CVE identifiers.`
      : 'No AI-generated content is included in this report.',
  ]) body.push(p(`• ${t}`, 'Bullet'));

  // 4
  body.push(h(1, '4. Project architecture overview'));
  body.push(p(`${local.architecture.components.length} components and ${local.architecture.relationships.length} declared relationships. The model describes what files declare; it does not describe runtime behaviour.`));
  const comps = cap(local.architecture.components.filter((c) => c.type !== 'Library/Dependency'), 60);
  body.push(table(auto, ['Component', 'Type', 'Certainty'], [3, 1.4, 1], comps.shown.map((c) => [c.name, c.type, c.certainty])));
  if (comps.note) body.push(p(comps.note, 'Note'));
  const libs = local.architecture.components.filter((c) => c.type === 'Library/Dependency').length;
  body.push(p(`${libs} library components (declared dependencies) are listed in section 5.`));
  for (const w of local.architecture.warnings.slice(0, 10)) body.push(p(`Warning: ${w}`, 'Note'));

  // 5
  body.push(h(1, '5. Detected technologies and dependencies'));
  const techs = cap(local.technology.technologies, 60);
  body.push(table(auto, ['Technology', 'Version', 'Ecosystem', 'Source'], [2, 1.2, 1.2, 1.8], techs.shown.map((t) => [t.name, t.version ?? '—', t.ecosystem, t.source])));
  if (techs.note) body.push(p(techs.note, 'Note'));
  const deps = cap(local.technology.dependencies, 150);
  body.push(p(`${local.technology.dependencies.length} declared dependencies:`));
  body.push(table(auto, ['Dependency', 'Declared version', 'Ecosystem', 'Category'], [2.4, 1.4, 1.1, 1.3], deps.shown.map((d) => [d.name, d.version ?? '—', d.ecosystem, d.category])));
  if (deps.note) body.push(p(deps.note, 'Note'));

  // 6
  body.push(h(1, '6. STRIDE threat assessment'));
  body.push(p('Rule-based candidate threats. "Observed" means the triggering condition is a declared fact; "assumption-dependent" means the threat applies only if stated assumptions hold.'));
  const byCat = new Map<string, number>();
  for (const t of local.stride.threats) byCat.set(t.category, (byCat.get(t.category) ?? 0) + 1);
  body.push(table(auto, ['STRIDE category', 'Candidate threats'], [2, 1], [...byCat.entries()].map(([k, v]) => [k, String(v)])));
  const riskBy = new Map(local.risk.assessments.map((a) => [a.threatId, a]));
  body.push(table(auto, ['Category', 'Threat', 'Target', 'Basis', 'Risk (baseline)'], [1.4, 3, 1.6, 1.2, 1],
    local.stride.threats.map((t) => {
      const r = riskBy.get(t.id)?.risk;
      return [t.category, t.title, t.target.name, t.basis, r ? { text: r.baselineCategory, severity: r.baselineCategory } : 'not scored'];
    })));
  if (local.stride.notAssessed.length) body.push(p(`${local.stride.notAssessed.length} rule check(s) could not be assessed because required information was missing.`, 'Note'));

  // 7
  body.push(h(1, '7. NVD vulnerability findings'));
  body.push(p(`Vulnerability stage status: ${u.vulnerability.status.toUpperCase()}${u.vulnerability.reason ? ` — ${u.vulnerability.reason}` : ''}.`));
  if (!vuln) body.push(p('No NVD results are available for this assessment.', 'Note'));
  else {
    const f = cap(findings, 200);
    body.push(f.shown.length
      ? table(auto, ['Dependency', 'CVE', 'Match', 'Confidence', 'CVSS', 'Affected range'], [2, 1.4, 1.3, 0.9, 1.2, 1.5],
          f.shown.map(({ d, f: x }) => [`${d.name}${d.declaredVersion ? `@${d.declaredVersion}` : ''}`, x.cveId, x.classification === 'AFFECTED' ? 'Affected' : 'Possibly affected', x.confidence,
            x.cvss ? { text: `${x.cvss.score} ${sevLabel(x.cvss.severity)}`, severity: x.cvss.severity ?? undefined } : 'n/a', x.matchedRange]))
      : p('No dependency matched a CVE in the data that was retrieved. This is not evidence that the dependencies are safe.', 'Note'));
    if (f.note) body.push(p(f.note, 'Note'));
    const st = new Map<string, number>();
    for (const d of vuln.dependencies) st.set(d.status, (st.get(d.status) ?? 0) + 1);
    body.push(p('Dependency coverage (every dependency has exactly one status; none is declared "safe"):'));
    body.push(table(auto, ['Status', 'Dependencies'], [2, 1], [...st.entries()].map(([k, v]) => [k, String(v)])));
    for (const w of vuln.warnings) body.push(p(`Warning: ${w}`, 'Note'));
  }

  // 8
  body.push(h(1, '8. CVE details and CVSS information'));
  if (findings.length === 0) body.push(p('No CVE findings to detail.'));
  for (const { d, f } of cap(findings, 100).shown) {
    body.push(h(3, `${f.cveId} — ${d.name}${d.declaredVersion ? `@${d.declaredVersion}` : ''}`));
    body.push(p(`Classification: ${f.classification === 'AFFECTED' ? 'Affected (declared version is inside the NVD range)' : 'Possibly affected (uncertain match)'}; confidence ${f.confidence}. ${f.cvss ? `CVSS v${f.cvss.version} base score ${f.cvss.score} (${sevLabel(f.cvss.severity)}).` : 'No CVSS score published yet.'} Published: ${f.published ?? 'unknown'}. Matched range: ${f.matchedRange}.`));
    body.push(p(`NVD description: ${f.summary || 'not available'}`));
    for (const r of f.reasons) body.push(p(`• ${r}`, 'Bullet'));
  }

  // 9
  body.push(h(1, '9. Risk assessment'));
  body.push(p('Inherent risk of the candidate STRIDE threats (likelihood x impact on 1-5 scales; bands: 1-4 Low, 5-9 Medium, 10-16 High, 17-25 Critical). Ranges show the best and worst case; provisional ratings need manual review.'));
  body.push(table(auto, ['Threat', 'L', 'I', 'Baseline', 'Range', 'Status'], [3.4, 0.4, 0.4, 1.2, 1.2, 1.4],
    local.risk.assessments.map((a) => a.risk && a.likelihood && a.impact
      ? [a.title, String(a.likelihood.baseline), String(a.impact.baseline), { text: `${a.risk.baseline} ${a.risk.baselineCategory}`, severity: a.risk.baselineCategory }, `${a.risk.min}-${a.risk.max}`, a.uncertainty.label]
      : [a.title, '—', '—', 'not scored', '—', a.uncertainty.label])));
  body.push(p('CVE findings (section 7) are reported separately and are not part of these ratings.', 'Note'));

  // 10 + 11
  const aiBox = (t: string) => p(t, 'AiBox');
  body.push(h(1, '10. AI-assisted threat explanations'));
  if (ai.status === 'completed' || ai.status === 'partial') {
    body.push(p(`AI-GENERATED CONTENT (model: ${ai.model}). Not verified findings. ${ai.reason ?? ''}`, 'AiLabel'));
    if (ai.summary) body.push(aiBox(`Summary: ${ai.summary}`));
    const tById = new Map(local.stride.threats.map((t) => [t.id, t]));
    for (const e of ai.threats) {
      const t = tById.get(e.threatId);
      body.push(h(3, t ? `${t.category}: ${t.title}` : e.threatId));
      body.push(aiBox(`Explanation: ${e.explanation}`));
      if (e.impact) body.push(aiBox(`Potential impact: ${e.impact}`));
    }
    for (const v of ai.vulnerabilities) {
      body.push(h(3, `${v.cveId} — ${v.dependency}`));
      body.push(aiBox(`Explanation: ${v.explanation}`));
      if (v.impact) body.push(aiBox(`Potential impact: ${v.impact}`));
    }
    if (ai.coverage) body.push(p(`AI coverage: ${ai.coverage.threatsSent} of ${ai.coverage.threatsTotal} threats and ${ai.coverage.vulnerabilitiesSent} of ${ai.coverage.vulnerabilitiesTotal} CVE findings were sent for explanation.`, 'Note'));
  } else body.push(p(`No AI-generated explanations are included (${ai.status}${ai.reason ? `: ${ai.reason}` : ''}). All findings above are rule-based and unaffected.`));

  body.push(h(1, '11. Mitigation recommendations'));
  if (ai.status === 'completed' || ai.status === 'partial') {
    body.push(p('AI-GENERATED RECOMMENDATIONS. Review before acting; they were not produced by the rule engine.', 'AiLabel'));
    if (ai.priorities.length) {
      body.push(h(2, 'Prioritised order'));
      body.push(table(auto, ['Rank', 'Item', 'Rationale (AI)'], [0.6, 2.4, 3.4], ai.priorities.map((x) => [String(x.rank), x.kind === 'vulnerability' ? `${x.id} (${x.dependency})` : (local.stride.threats.find((t) => t.id === x.id)?.title ?? x.id), x.rationale])));
    }
    const tById = new Map(local.stride.threats.map((t) => [t.id, t]));
    for (const e of ai.threats.filter((x) => x.mitigations.length)) {
      body.push(h(3, tById.get(e.threatId)?.title ?? e.threatId));
      for (const m of e.mitigations) body.push(aiBox(`[${m.priority.toUpperCase()}] ${m.action}`));
    }
    for (const v of ai.vulnerabilities.filter((x) => x.remediation)) {
      body.push(h(3, `${v.cveId} — ${v.dependency}`));
      body.push(aiBox(`Remediation: ${v.remediation}`));
    }
  } else body.push(p('No recommendations are included because AI analysis was not available. The rule engine does not define mitigations.'));

  // 12
  body.push(h(1, '12. Conclusion'));
  body.push(p(`This assessment identified ${local.stride.threats.length} candidate architectural threats and ${findings.length} CVE finding(s) (${affected} affected, ${findings.length - affected} possible) for the uploaded project. ${u.vulnerability.status === 'completed' ? '' : 'Vulnerability coverage was incomplete or not performed. '}Findings are leads for review, based on declared files and public NVD data; they do not prove that the software is or is not exploitable.`));
  body.push(p('Limitations: lock files and transitive dependencies are not read; only packages in the curated CPE table are looked up; NVD data may lag new disclosures; source code behaviour is not analysed.', 'Note'));
  body.push(h(2, 'Data sent to external services'));
  body.push(p(`NVD: ${rec.options.useNvd ? 'CPE product names of recognised dependencies (for example "lodash:lodash") were sent to services.nvd.nist.gov. Versions and source code were not sent.' : 'not requested; nothing was sent.'}`));
  body.push(p(`AI provider: ${rec.options.useAi ? ai.disclosure.join(' | ') : 'not requested; nothing was sent.'}`));

  return (
    `<?xml version="1.0" encoding="UTF-8"?>\n<office:document-content ${NS} office:version="1.2">` +
    `<office:automatic-styles>${auto.join('')}</office:automatic-styles><office:body><office:text>${body.join('')}</office:text></office:body></office:document-content>`
  );
}

function cell(name: string, bg: string | null): string {
  return `<style:style style:name="${name}" style:family="table-cell"><style:table-cell-properties fo:padding="0.08cm" fo:border="0.5pt solid #9aa4b2"${bg ? ` fo:background-color="${bg}"` : ''}/></style:style>`;
}

const STYLES_XML =
  `<?xml version="1.0" encoding="UTF-8"?>\n<office:document-styles ${NS} office:version="1.2">` +
  `<office:styles>` +
  `<style:default-style style:family="paragraph"><style:paragraph-properties fo:margin-bottom="0.2cm"/><style:text-properties style:font-name="Liberation Sans" fo:font-size="10.5pt"/></style:default-style>` +
  `<style:style style:name="Standard" style:family="paragraph"/>` +
  `<style:style style:name="Body" style:family="paragraph" style:parent-style-name="Standard"><style:paragraph-properties fo:text-align="justify" fo:margin-bottom="0.22cm" fo:line-height="125%"/></style:style>` +
  `<style:style style:name="Bullet" style:family="paragraph" style:parent-style-name="Body"><style:paragraph-properties fo:margin-left="0.5cm" fo:text-indent="-0.4cm"/></style:style>` +
  `<style:style style:name="Note" style:family="paragraph" style:parent-style-name="Body"><style:text-properties fo:font-style="italic" fo:color="#4a5568" fo:font-size="9.5pt"/></style:style>` +
  `<style:style style:name="Spacer" style:family="paragraph"><style:paragraph-properties fo:margin-bottom="0.15cm"/><style:text-properties fo:font-size="4pt"/></style:style>` +
  `<style:style style:name="Title" style:family="paragraph"><style:paragraph-properties fo:margin-top="3cm" fo:margin-bottom="0.4cm"/><style:text-properties fo:font-size="28pt" fo:font-weight="bold" fo:color="#0b3d5c"/></style:style>` +
  `<style:style style:name="Subtitle" style:family="paragraph"><style:text-properties fo:font-size="13pt" fo:color="#4a5568"/></style:style>` +
  `<style:style style:name="Heading_20_1" style:display-name="Heading 1" style:family="paragraph" style:default-outline-level="1"><style:paragraph-properties fo:margin-top="0.6cm" fo:margin-bottom="0.25cm" fo:keep-with-next="always" fo:border-bottom="0.75pt solid #0b3d5c" fo:padding-bottom="0.08cm"/><style:text-properties fo:font-size="16pt" fo:font-weight="bold" fo:color="#0b3d5c"/></style:style>` +
  `<style:style style:name="Heading_20_2" style:display-name="Heading 2" style:family="paragraph" style:default-outline-level="2"><style:paragraph-properties fo:margin-top="0.4cm" fo:margin-bottom="0.15cm" fo:keep-with-next="always"/><style:text-properties fo:font-size="13pt" fo:font-weight="bold" fo:color="#1f5f8b"/></style:style>` +
  `<style:style style:name="Heading_20_3" style:display-name="Heading 3" style:family="paragraph" style:default-outline-level="3"><style:paragraph-properties fo:margin-top="0.3cm" fo:margin-bottom="0.1cm" fo:keep-with-next="always"/><style:text-properties fo:font-size="11pt" fo:font-weight="bold" fo:color="#2d3748"/></style:style>` +
  `<style:style style:name="AiLabel" style:family="paragraph" style:parent-style-name="Body"><style:text-properties fo:font-weight="bold" fo:color="#6b21a8"/></style:style>` +
  `<style:style style:name="AiBox" style:family="paragraph" style:parent-style-name="Body"><style:paragraph-properties fo:background-color="#f3e8ff" fo:border-left="2.5pt solid #7e22ce" fo:padding="0.15cm" fo:margin-left="0.2cm"/></style:style>` +
  `<style:style style:name="CellText" style:family="paragraph"><style:paragraph-properties fo:margin-bottom="0cm"/><style:text-properties fo:font-size="9pt"/></style:style>` +
  `<style:style style:name="CellHeadText" style:family="paragraph" style:parent-style-name="CellText"><style:text-properties fo:font-weight="bold" fo:color="#ffffff"/></style:style>` +
  `</office:styles><office:automatic-styles>` +
  `<style:page-layout style:name="pm1"><style:page-layout-properties fo:page-width="21cm" fo:page-height="29.7cm" fo:margin-top="2cm" fo:margin-bottom="1.5cm" fo:margin-left="2cm" fo:margin-right="2cm"/><style:footer-style><style:header-footer-properties fo:min-height="0.6cm"/></style:footer-style></style:page-layout>` +
  `</office:automatic-styles><office:master-styles><style:master-page style:name="Standard" style:page-layout-name="pm1"><style:footer><text:p text:style-name="Note">AI Threat Assistance — Security Assessment Report — page <text:page-number text:select-page="current"/></text:p></style:footer></style:master-page></office:master-styles></office:document-styles>`;

export function buildOdt(rec: AssessmentRecord, now: Date = new Date()): Buffer {
  const content = buildContentXml(rec);
  const meta =
    `<?xml version="1.0" encoding="UTF-8"?>\n<office:document-meta ${NS} office:version="1.2"><office:meta>` +
    `<dc:title>Security Assessment Report — ${esc(rec.projectName)}</dc:title><meta:generator>AI Threat Assistance</meta:generator><meta:creation-date>${now.toISOString().replace(/\.\d+Z$/, '')}</meta:creation-date></office:meta></office:document-meta>`;
  const manifest =
    `<?xml version="1.0" encoding="UTF-8"?>\n<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2">` +
    `<manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="application/vnd.oasis.opendocument.text"/>` +
    ['content.xml', 'styles.xml', 'meta.xml'].map((f) => `<manifest:file-entry manifest:full-path="${f}" manifest:media-type="text/xml"/>`).join('') + `</manifest:manifest>`;
  return createZip([
    { name: 'mimetype', data: Buffer.from('application/vnd.oasis.opendocument.text'), store: true }, // must be first and uncompressed
    { name: 'META-INF/manifest.xml', data: Buffer.from(manifest) },
    { name: 'content.xml', data: Buffer.from(content) },
    { name: 'styles.xml', data: Buffer.from(STYLES_XML) },
    { name: 'meta.xml', data: Buffer.from(meta) },
  ], now);
}
