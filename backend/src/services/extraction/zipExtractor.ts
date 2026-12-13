import * as fs from 'fs';
import * as path from 'path';
import { Transform } from 'stream';
import { pipeline } from 'stream/promises';
import * as yauzl from 'yauzl';

/**
 * Safe extraction of an UNTRUSTED zip archive. Nothing in it is ever executed.
 *
 * Defences:
 *  - Zip Slip: entry names with "..", absolute paths, drive letters, backslashes or NUL bytes reject the whole archive;
 *    every output path is also re-checked to resolve inside the destination.
 *  - Symlinks and other special files are never created (skipped and reported). Files are written with mode 0644,
 *    so nothing extracted is executable.
 *  - Zip bombs: limits on file count, per-entry size, total size and compression ratio, checked against the DECLARED sizes
 *    first and then against the bytes ACTUALLY written (declared sizes can lie).
 *  - Encrypted entries and duplicate names are rejected/skipped. Existing files are never overwritten ('wx').
 *  - node_modules/.git/__MACOSX are not extracted (not needed for analysis; dependencies come from manifests).
 */

export interface ExtractionLimits {
  maxFiles: number;
  maxEntryBytes: number;
  maxTotalBytes: number;
  maxCompressionRatio: number;
}

export class ExtractionError extends Error {
  constructor(message: string, public readonly code: 'invalid-archive' | 'unsafe-path' | 'limit-exceeded' | 'unsupported') {
    super(message);
    this.name = 'ExtractionError';
  }
}

export interface ExtractionResult {
  /** Directory that contains the project (the single top-level folder if the zip has exactly one). */
  projectRoot: string;
  fileCount: number;
  totalBytes: number;
  skipped: Array<{ name: string; reason: string }>;
}

const SKIPPED_DIRS = new Set(['node_modules', '.git', '__MACOSX']);
const MAX_SKIPPED_REPORTED = 50;

/** Returns the normalised POSIX relative path, or throws ExtractionError('unsafe-path'). */
export function checkEntryName(raw: string): string {
  if (raw.includes('\0') || raw.includes('\\') || raw.length === 0 || raw.length > 1024) throw new ExtractionError(`Unsafe entry name in archive.`, 'unsafe-path');
  if (raw.startsWith('/') || /^[A-Za-z]:/.test(raw)) throw new ExtractionError('Archive contains an absolute path.', 'unsafe-path');
  const parts = raw.split('/').filter((p) => p !== '' && p !== '.');
  if (parts.some((p) => p === '..')) throw new ExtractionError('Archive contains a path-traversal entry ("..").', 'unsafe-path');
  if (parts.length === 0) throw new ExtractionError('Archive contains an empty entry name.', 'unsafe-path');
  return parts.join('/');
}

const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const S_IFREG = 0o100000;
const S_IFDIR = 0o040000;

export async function extractZip(zipPath: string, destDir: string, limits: ExtractionLimits): Promise<ExtractionResult> {
  const dest = path.resolve(destDir);
  await fs.promises.mkdir(dest, { recursive: true, mode: 0o700 });
  const zip = await new Promise<yauzl.ZipFile>((resolve, reject) =>
    yauzl.open(zipPath, { lazyEntries: true, autoClose: true, strictFileNames: false, validateEntrySizes: true, decodeStrings: true }, (err, z) =>
      err || !z ? reject(new ExtractionError('The file is not a valid ZIP archive.', 'invalid-archive')) : resolve(z)
    )
  );
  if (zip.entryCount > limits.maxFiles * 2) {
    zip.close();
    throw new ExtractionError(`Archive has too many entries (${zip.entryCount}).`, 'limit-exceeded');
  }

  const skipped: ExtractionResult['skipped'] = [];
  const skip = (name: string, reason: string) => { if (skipped.length < MAX_SKIPPED_REPORTED) skipped.push({ name: name.slice(0, 200), reason }); };
  const seen = new Set<string>();
  const topLevel = new Set<string>();
  let fileCount = 0;
  let declaredTotal = 0;
  let writtenTotal = 0;

  const handle = async (entry: yauzl.Entry): Promise<void> => {
    const rel = checkEntryName(entry.fileName);
    const mode = (entry.externalFileAttributes >>> 16) & 0xffff;
    const type = mode & S_IFMT;
    const isDir = entry.fileName.endsWith('/') || type === S_IFDIR;

    if (rel.split('/').some((p) => SKIPPED_DIRS.has(p))) return;
    if (type === S_IFLNK) return skip(rel, 'symbolic link not extracted');
    if (type !== 0 && type !== S_IFREG && type !== S_IFDIR) return skip(rel, 'special file not extracted');
    if (entry.isEncrypted()) return skip(rel, 'encrypted entry not extracted');

    const key = rel.toLowerCase();
    if (seen.has(key)) throw new ExtractionError('Archive contains duplicate entry names.', 'invalid-archive');
    seen.add(key);

    const target = path.resolve(dest, ...rel.split('/'));
    if (target !== dest && !target.startsWith(dest + path.sep)) throw new ExtractionError('Archive entry resolves outside the extraction directory.', 'unsafe-path');
    topLevel.add(rel.split('/')[0]);

    if (isDir) {
      await fs.promises.mkdir(target, { recursive: true, mode: 0o700 });
      return;
    }

    fileCount++;
    if (fileCount > limits.maxFiles) throw new ExtractionError(`Archive contains more than ${limits.maxFiles} files.`, 'limit-exceeded');
    if (entry.uncompressedSize > limits.maxEntryBytes) throw new ExtractionError(`A file in the archive is larger than ${mb(limits.maxEntryBytes)}.`, 'limit-exceeded');
    declaredTotal += entry.uncompressedSize;
    if (declaredTotal > limits.maxTotalBytes) throw new ExtractionError(`Archive would extract to more than ${mb(limits.maxTotalBytes)}.`, 'limit-exceeded');
    if (entry.uncompressedSize > 1024 * 1024 && entry.uncompressedSize / Math.max(entry.compressedSize, 1) > limits.maxCompressionRatio) {
      throw new ExtractionError('Archive has a suspiciously high compression ratio (possible zip bomb).', 'limit-exceeded');
    }

    await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    const read = await new Promise<NodeJS.ReadableStream>((resolve, reject) =>
      zip.openReadStream(entry, (err, s) => (err || !s ? reject(new ExtractionError('Could not read an entry of the archive.', 'invalid-archive')) : resolve(s)))
    );
    let entryBytes = 0;
    const counter = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        entryBytes += chunk.length;
        writtenTotal += chunk.length;
        if (entryBytes > limits.maxEntryBytes || writtenTotal > limits.maxTotalBytes) {
          cb(new ExtractionError('Extracted data exceeds the size limits (declared sizes were inaccurate).', 'limit-exceeded'));
        } else cb(null, chunk);
      },
    });
    try {
      await pipeline(read, counter, fs.createWriteStream(target, { flags: 'wx', mode: 0o644 }));
    } catch (error) {
      await fs.promises.rm(target, { force: true });
      if (error instanceof ExtractionError) throw error;
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new ExtractionError('Archive contains duplicate entry names.', 'invalid-archive');
      throw new ExtractionError('Could not extract an entry of the archive.', 'invalid-archive');
    }
  };

  await new Promise<void>((resolve, reject) => {
    let failed = false;
    const fail = (e: unknown) => { if (!failed) { failed = true; zip.close(); reject(e); } };
    zip.on('error', (e) => {
      if (e instanceof ExtractionError) return fail(e);
      // yauzl itself refuses traversal/absolute/backslash names while reading the directory; report those as unsafe paths.
      const unsafe = /relative path|absolute path|invalid characters/i.test(e instanceof Error ? e.message : '');
      fail(unsafe ? new ExtractionError('Archive contains an unsafe path (traversal or absolute).', 'unsafe-path') : new ExtractionError('The ZIP archive is corrupt.', 'invalid-archive'));
    });
    zip.on('end', () => { if (!failed) resolve(); });
    zip.on('entry', (entry: yauzl.Entry) => {
      handle(entry).then(() => { if (!failed) zip.readEntry(); }, fail);
    });
    zip.readEntry();
  });

  if (fileCount === 0) throw new ExtractionError('The archive contains no files to analyse.', 'invalid-archive');

  // If the archive has exactly one top-level directory, that directory is the project.
  let projectRoot = dest;
  if (topLevel.size === 1) {
    const only = path.join(dest, [...topLevel][0]);
    if ((await fs.promises.stat(only)).isDirectory()) projectRoot = only;
  }
  return { projectRoot, fileCount, totalBytes: writtenTotal, skipped };
}

const mb = (n: number) => `${Math.round(n / 1024 / 1024)} MB`;
