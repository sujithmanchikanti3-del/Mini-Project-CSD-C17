const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { OUT, createZip, walk } = require('./helpers');
const { extractZip, ExtractionError, checkEntryName } = require(path.join(OUT, 'services/extraction/zipExtractor.js'));

const LIMITS = { maxFiles: 100, maxEntryBytes: 1024 * 1024, maxTotalBytes: 4 * 1024 * 1024, maxCompressionRatio: 100 };
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'ata-ex-'));
async function run(entries, limits = LIMITS) {
  const base = tmp();
  const zip = path.join(base, 'in.zip');
  fs.writeFileSync(zip, Buffer.isBuffer(entries) ? entries : createZip(entries));
  const dest = path.join(base, 'dest', 'x');
  try { return { base, dest, result: await extractZip(zip, dest, limits) }; }
  catch (error) { return { base, dest, error }; }
}
const f = (name, data = 'x', extra = {}) => ({ name, data: Buffer.from(data), ...extra });
/** Nothing outside dest may be created by an extraction. */
const outside = (base) => walk(base).filter((p) => !p.includes(path.join(base, 'dest')) && !p.endsWith('in.zip'));

test('a normal project extracts, a single top-level folder becomes the project root', async () => {
  const r = await run([f('proj/package.json', '{}'), f('proj/src/a.js', 'a')]);
  assert.ok(!r.error, r.error && r.error.message);
  assert.strictEqual(path.basename(r.result.projectRoot), 'proj');
  assert.strictEqual(r.result.fileCount, 2);
  assert.ok(fs.existsSync(path.join(r.result.projectRoot, 'src', 'a.js')));
});

test('Zip Slip: traversal, absolute, drive-letter, backslash and NUL names reject the archive and write nothing outside', async () => {
  for (const bad of ['../evil.txt', 'a/../../evil.txt', '/etc/evil.txt', 'C:/evil.txt', 'a\\..\\evil.txt', 'ok/..', 'x\u0000.txt']) {
    const r = await run([f('good.txt'), f(bad)]);
    assert.ok(r.error instanceof ExtractionError, `${JSON.stringify(bad)} must be rejected`);
    assert.strictEqual(r.error.code, 'unsafe-path');
    assert.deepStrictEqual(outside(r.base), [], `${JSON.stringify(bad)} wrote outside the destination`);
  }
  assert.throws(() => checkEntryName('a/../b'), ExtractionError);
  assert.strictEqual(checkEntryName('./a//b/./c.txt'), 'a/b/c.txt');
});

test('symlinks are never created (skipped and reported); other special files too', async () => {
  const r = await run([f('p/package.json', '{}'), f('p/link', '../../../../etc/passwd', { unixMode: 0o120777 }), f('p/dev', '', { unixMode: 0o060644 })]);
  assert.ok(!r.error);
  assert.ok(!fs.existsSync(path.join(r.dest, 'p', 'link')));
  assert.ok(!fs.existsSync(path.join(r.dest, 'p', 'dev')));
  assert.ok(r.result.skipped.some((s) => /symbolic link/.test(s.reason)) && r.result.skipped.some((s) => /special file/.test(s.reason)));
  assert.ok(walk(r.dest).every((p) => !fs.lstatSync(p).isSymbolicLink()));
});

test('extracted files are never executable, whatever the archive says', async () => {
  const r = await run([f('p/run.sh', '#!/bin/sh\necho pwned', { unixMode: 0o100755 }), f('p/a.txt')]);
  assert.ok(!r.error);
  for (const p of walk(r.dest)) assert.strictEqual(fs.statSync(p).mode & 0o111, 0, `${p} is executable`);
});

test('zip bomb: a high compression ratio is rejected before extraction', async () => {
  const r = await run([f('bomb.bin', Buffer.alloc(8 * 1024 * 1024, 0).toString('latin1'))], { ...LIMITS, maxEntryBytes: 64 * 1024 * 1024, maxTotalBytes: 64 * 1024 * 1024 });
  assert.ok(r.error instanceof ExtractionError && r.error.code === 'limit-exceeded' && /compression ratio/.test(r.error.message), r.error && r.error.message);
  assert.ok(!fs.existsSync(path.join(r.dest, 'bomb.bin')));
});

test('size limits: per-entry, total and file-count are enforced', async () => {
  const noise = (n) => require('crypto').randomBytes(n).toString('latin1');
  let r = await run([f('big.bin', noise(300 * 1024))], { ...LIMITS, maxEntryBytes: 100 * 1024 });
  assert.match(r.error.message, /larger than/);
  r = await run([f('a.bin', noise(300 * 1024)), f('b.bin', noise(300 * 1024))], { ...LIMITS, maxTotalBytes: 500 * 1024 });
  assert.match(r.error.message, /more than/);
  r = await run(Array.from({ length: 12 }, (_, i) => f(`f${i}.txt`)), { ...LIMITS, maxFiles: 10 });
  assert.match(r.error.message, /more than 10 files/);
});

test('duplicate names (also differing only by case) are rejected', async () => {
  const r = await run([f('a.txt', '1'), f('A.txt', '2')]);
  assert.ok(r.error instanceof ExtractionError && /duplicate/.test(r.error.message));
});

test('node_modules, .git and __MACOSX are not extracted', async () => {
  const r = await run([f('p/package.json', '{}'), f('p/node_modules/x/index.js', 'x'), f('p/.git/config', 'x'), f('__MACOSX/p/._a', 'x')]);
  assert.ok(!r.error);
  assert.strictEqual(r.result.fileCount, 1);
  assert.ok(!fs.existsSync(path.join(r.dest, 'p', 'node_modules')));
});

test('not-a-zip, truncated zip and empty zip are rejected with clear errors', async () => {
  let r = await run(Buffer.from('this is definitely not a zip file at all'));
  assert.ok(r.error instanceof ExtractionError && r.error.code === 'invalid-archive');
  r = await run(createZip([f('a.txt', 'hello world')]).subarray(0, 40));
  assert.ok(r.error instanceof ExtractionError);
  r = await run([]);
  assert.ok(r.error instanceof ExtractionError);
  r = await run([f('onlydir/', '', { unixMode: 0o040755 })]);
  assert.match(r.error.message, /no files/);
});
