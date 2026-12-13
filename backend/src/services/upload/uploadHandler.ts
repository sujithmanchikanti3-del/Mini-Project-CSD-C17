import * as fs from 'fs';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { IncomingMessage } from 'http';
import Busboy from 'busboy';
import { AssessmentOptions } from '../storage/types';

export class UploadError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message);
    this.name = 'UploadError';
  }
}

export interface ReceivedUpload {
  id: string;
  zipPath: string;
  originalName: string;
  bytes: number;
  options: AssessmentOptions;
}

/** Display-only name: base name, no control characters, bounded length. Never used to build a path. */
export function safeDisplayName(raw: string): string {
  const base = raw.replace(/\\/g, '/').split('/').pop() ?? '';
  const cleaned = base.replace(/[\u0000-\u001f\u007f\u2028\u2029<>"'`]/g, '').trim().slice(0, 100);
  return cleaned || 'project.zip';
}

/**
 * Streams ONE multipart file field ("project") to a private temp file under `uploadDir` with a hard size limit,
 * then checks that it is a ZIP by its signature. The client-supplied filename and content type are not trusted.
 */
export function receiveUpload(req: IncomingMessage, uploadDir: string, maxBytes: number): Promise<ReceivedUpload> {
  return new Promise((resolve, reject) => {
    const ctype = req.headers['content-type'] ?? '';
    if (!/^multipart\/form-data/i.test(ctype)) return reject(new UploadError('Send the project as multipart/form-data with a "project" file field.', 415));
    let bb: Busboy.Busboy;
    try {
      bb = Busboy({ headers: req.headers, limits: { files: 1, fileSize: maxBytes, fields: 5, fieldSize: 64, parts: 8 } });
    } catch {
      return reject(new UploadError('Malformed multipart request.', 400));
    }
    const id = randomUUID();
    const zipPath = path.join(uploadDir, `${id}.zip`);
    const options: AssessmentOptions = { useNvd: false, useAi: false };
    let originalName = '';
    let bytes = 0;
    let gotFile = false;
    let settled = false;
    let writing: Promise<void> | null = null;

    const fail = (e: UploadError) => {
      if (settled) return;
      settled = true;
      req.unpipe(bb);
      fs.promises.rm(zipPath, { force: true }).finally(() => reject(e));
    };

    bb.on('field', (name, value) => {
      if (name === 'useNvd') options.useNvd = value === 'true';
      if (name === 'useAi') options.useAi = value === 'true';
    });
    bb.on('file', (field, stream, info) => {
      if (field !== 'project' || gotFile) {
        stream.resume();
        return fail(new UploadError('Unexpected file field. Upload exactly one file in the "project" field.', 400));
      }
      gotFile = true;
      originalName = safeDisplayName(info.filename || '');
      if (!/\.zip$/i.test(originalName)) {
        stream.resume();
        return fail(new UploadError('Only .zip files are accepted.', 415));
      }
      const out = fs.createWriteStream(zipPath, { flags: 'wx', mode: 0o600 });
      stream.on('data', (c: Buffer) => { bytes += c.length; });
      stream.on('limit', () => { out.destroy(); fail(new UploadError(`The file is larger than the ${Math.round(maxBytes / 1024 / 1024)} MB upload limit.`, 413)); });
      writing = new Promise<void>((res, rej) => { out.on('finish', res); out.on('error', rej); });
      stream.pipe(out);
    });
    bb.on('filesLimit', () => fail(new UploadError('Upload exactly one file.', 400)));
    bb.on('error', () => fail(new UploadError('Malformed multipart request.', 400)));
    bb.on('close', async () => {
      if (settled) return;
      if (!gotFile) return fail(new UploadError('No file received. Upload a .zip in the "project" field.', 400));
      try {
        await writing;
        if (settled) return;
        const fd = await fs.promises.open(zipPath, 'r');
        const head = Buffer.alloc(4);
        await fd.read(head, 0, 4, 0);
        await fd.close();
        const sig = head.readUInt32LE(0);
        if (bytes < 22 || (sig !== 0x04034b50 && sig !== 0x06054b50)) return fail(new UploadError('The file is not a ZIP archive.', 415));
        settled = true;
        resolve({ id, zipPath, originalName, bytes, options });
      } catch {
        fail(new UploadError('Could not store the upload.', 500));
      }
    });
    req.on('aborted', () => fail(new UploadError('Upload aborted.', 400)));
    req.pipe(bb);
  });
}
