const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { OUT, mockNvdFetch, startServer, upload, waitDone, projectZip } = require('./helpers');
const { buildOdt, buildContentXml, esc } = require(path.join(OUT, 'services/reports/odtReport.js'));

async function record(opts) {
  const s = await startServer({ overrides: { fetchImpl: mockNvdFetch(), aiClient: opts.ai ?? null } });
  try { return await waitDone(s.base, (await upload(s.base, projectZip(), { useNvd: true, useAi: !!opts.ai })).body.id); } finally { await s.close(); }
}
const aiClient = { model: 'mock-model', complete: async (s, u) => { const c = JSON.parse(u); return JSON.stringify({ summary: 'Summary text.', threats: [{ ref: c.threats[0].ref, explanation: 'AI explains the threat.', impact: 'AI impact.', mitigations: [{ action: 'AI mitigation action', priority: 'high' }] }], vulnerabilities: [{ ref: 'V1', explanation: 'AI explains CVE-2021-23337.', impact: '', remediation: 'AI remediation' }], priorities: [{ ref: 'V1', rank: 1, rationale: 'AI rationale' }] }); } };

/** Parse every XML part with Python's strict parser and check package rules. */
function validatePackage(buf) {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ata-odt-')), 'r.odt');
  fs.writeFileSync(f, buf);
  return execFileSync('python3', ['-c', `
import zipfile, sys, xml.dom.minidom as m
z = zipfile.ZipFile(sys.argv[1])
names = z.namelist()
assert names[0] == 'mimetype', names
assert z.getinfo('mimetype').compress_type == 0, 'mimetype must be stored'
assert z.read('mimetype') == b'application/vnd.oasis.opendocument.text'
for n in ['content.xml','styles.xml','meta.xml','META-INF/manifest.xml']:
    m.parseString(z.read(n))
assert z.testzip() is None
print(z.read('content.xml').decode('utf8'))
`, f], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
}
const text = (xml) => xml.replace(/<[^>]+>/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ');

test('ODT package is valid: mimetype first and stored, all XML parts well-formed, all 12 sections present', async () => {
  const content = validatePackage(buildOdt(await record({ ai: aiClient })));
  const t = text(content);
  for (const h of ['1. Project information', '2. Executive summary', '3. Assessment methodology', '4. Project architecture overview', '5. Detected technologies and dependencies', '6. STRIDE threat assessment', '7. NVD vulnerability findings', '8. CVE details and CVSS information', '9. Risk assessment', '10. AI-assisted threat explanations', '11. Mitigation recommendations', '12. Conclusion']) assert.ok(t.includes(h), h);
  assert.ok(t.includes('CVE-2021-23337') && t.includes('lodash@4.17.20') && t.includes('9.8 Critical'));
  assert.ok(content.includes('CellCritical'), 'severity cells are coloured');
});

test('AI content is labelled and kept in AI boxes; without AI no AI text appears and the report says so', async () => {
  const withAi = validatePackage(buildOdt(await record({ ai: aiClient })));
  assert.ok(withAi.includes('AI-GENERATED CONTENT') && withAi.includes('AI-GENERATED RECOMMENDATIONS'));
  assert.ok(/text:style-name="AiBox">[^<]*AI explains the threat/.test(withAi));
  assert.ok(/text:style-name="AiBox">\[HIGH\] AI mitigation action/.test(withAi));
  assert.ok(!/text:style-name="Body">[^<]*AI explains the threat/.test(withAi), 'AI text never appears in a rule-based paragraph');
  const without = text(validatePackage(buildOdt(await record({ ai: null }))));
  assert.ok(!without.includes('AI explains') && !without.includes('AI mitigation'));
  assert.ok(/No AI-generated explanations are included/.test(without) && /No recommendations are included/.test(without));
});

test('report content is the stored data: counts match, nothing fabricated, no combined score', async () => {
  const rec = await record({ ai: aiClient });
  const t = text(validatePackage(buildOdt(rec)));
  const n = rec.result.unified.local.stride.threats.length;
  assert.ok(t.includes(`produced ${n} candidate threats`));
  for (const th of rec.result.unified.local.stride.threats) assert.ok(t.includes(th.title.slice(0, 40).replace(/&/g, '&')), th.title);
  assert.ok(/not added together and no combined score/.test(t));
  assert.ok(!/overall risk score|combined risk score/i.test(t));
  assert.ok(t.includes('Assessment date:') && t.includes(rec.createdAt.slice(0, 10)));
});

test('hostile text (control characters, XML metacharacters, markup) cannot break or inject into the document', async () => {
  const rec = await record({ ai: aiClient });
  const evil = '<text:p>INJECT</text:p>&amp;\u0000\u0001\u001b[31m\u2028"\'</office:text>';
  rec.projectName = `evil ${evil}`;
  rec.result.unified.local.technology.dependencies.push({ name: evil, version: evil, ecosystem: 'Node.js', category: 'dependencies', source: evil });
  rec.result.unified.local.stride.threats[0].title = evil;
  rec.result.ai.threats[0].explanation = evil;
  const content = validatePackage(buildOdt(rec));
  assert.ok(!content.includes('<text:p>INJECT'), 'markup in data is escaped, not interpreted');
  assert.ok(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(content));
  assert.strictEqual(esc('a<b>&"\'\u0000'), 'a&lt;b&gt;&amp;&quot;&apos;');
});

test('refuses to build a report without results; large inputs are capped with a note', async () => {
  const rec = await record({ ai: null });
  assert.throws(() => buildContentXml({ ...rec, result: undefined }), /no results/);
  const big = structuredClone(rec);
  big.result.unified.local.technology.dependencies = Array.from({ length: 800 }, (_, i) => ({ name: `dep${i}`, version: '1.0.0', ecosystem: 'Node.js', category: 'dependencies', source: 'package.json' }));
  const t = text(validatePackage(buildOdt(big)));
  assert.ok(t.includes('Showing the first 150 of 800'));
});
