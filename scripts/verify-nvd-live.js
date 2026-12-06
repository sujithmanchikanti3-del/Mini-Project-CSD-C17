// Controlled LIVE check of the NVD integration. NOT part of `npm test` (it needs the network).
//   npm run compile && node scripts/verify-nvd-live.js
// Optional: set NVD_API_KEY in the environment (never printed). Without a key it makes 1-2 requests, 6 s apart.
const { NvdClient, describeNvdError } = require('../out/vulnerability/nvdClient.js');
const { findCpeMapping, virtualMatchStringFor } = require('../out/vulnerability/cpeMappings.js');
const { matchCve, reduceCveForProducts } = require('../out/vulnerability/nvdMatcher.js');

(async () => {
  const client = new NvdClient({ apiKey: process.env.NVD_API_KEY || null, timeoutMs: 60000 });
  const mapping = findCpeMapping('Node.js', 'lodash');
  const prod = mapping.products[0];
  const checks = [];
  const check = (name, ok, detail) => { checks.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`); };
  try {
    const r = await client.fetchAllForCpe(virtualMatchStringFor(prod));
    console.log(`live query ${virtualMatchStringFor(prod)}: ${r.cves.length} of ${r.totalResults} records, complete=${r.complete}, unreadable=${r.unreadableRecords}, requests=${client.stats.requestsMade}, key=${client.usesApiKey ? 'used' : 'not used'}`);
    check('response parsed with no unreadable records', r.unreadableRecords === 0);
    check('lookup complete (all pages)', r.complete === true);
    const cve = r.cves.find((c) => c.id === 'CVE-2021-23337');
    check('known CVE CVE-2021-23337 is present', !!cve);
    if (cve) {
      check('CVSS metric extracted', !!cve.metric, cve.metric ? `v${cve.metric.version} ${cve.metric.baseScore} ${cve.metric.severity}` : '');
      const reduced = reduceCveForProducts(cve, mapping.products);
      const at = (v) => matchCve(reduced, { ecosystem: 'Node.js', resolution: { kind: 'exact', version: v, declared: v, reason: '' }, mapping });
      check('lodash 4.17.20 matches (fixed in 4.17.21)', at('4.17.20')?.classification === 'AFFECTED');
      check('lodash 4.17.21 does not match', at('4.17.21') === null);
    }
  } catch (e) {
    console.log(`FAIL  live NVD request failed: ${e.kind ?? 'error'} — ${describeNvdError(e, process.env.NVD_API_KEY)}`);
    checks.push(false);
  }
  const ok = checks.length > 0 && checks.every(Boolean);
  console.log(ok ? 'LIVE CHECK PASSED' : 'LIVE CHECK FAILED OR NOT RUN TO COMPLETION (this is not evidence either way about the integration)');
  process.exit(ok ? 0 : 1);
})();
