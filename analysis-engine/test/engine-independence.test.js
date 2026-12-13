const test = require('node:test');
const assert = require('node:assert');
const { execFileSync } = require('child_process');
const path = require('path');

test('the engine public API loads in a plain Node process: no vscode module is needed on the web execution path', () => {
  const out = execFileSync(process.execPath, ['-e', `
    const e = require(${JSON.stringify(path.join(__dirname, '..', 'out', 'index.js'))});
    const need = ['analyzeProject','runVulnerabilityStage','assembleUnifiedAssessment','assessVulnerabilities','NvdClient','NvdCache','CPE_MAPPINGS'];
    const missing = need.filter((n) => !e[n]);
    if (missing.length) throw new Error('missing exports: ' + missing);
    if (Object.keys(require.cache).some((k) => /vscode/.test(k) && !/security-architecture|analysis-engine/.test(k))) throw new Error('vscode loaded');
    console.log('ok');
  `], { encoding: 'utf8' });
  assert.strictEqual(out.trim(), 'ok');
});
