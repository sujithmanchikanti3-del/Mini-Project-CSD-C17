
import * as fs from 'fs';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { IncomingMessage } from 'http';
import { Readable } from 'stream';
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

/**
 * Display-only filename. Never used to construct a filesystem path.
 */
export function safeDisplayName(raw: string): string {
  const base = raw.replace(/\\/g, '/').split('/').pop() ?? '';

  const cleaned = base
    .replace(/[\u0000-\u001f\u007f\u2028\u2029<>"'`]/g, '')
    .trim()
    .slice(0, 100);

  return cleaned || 'project.zip';
}

/**
 * Receives exactly one ZIP file in the multipart "project" field.
 * Rejects invalid files and removes partially written uploads.
 */
export function receiveUpload(
  req: IncomingMessage,
  uploadDir: string,
  maxBytes: number
): Promise<ReceivedUpload> {
  return new Promise((resolve, reject) => {
    const contentType = req.headers['content-type'] ?? '';

    if (!/^multipart\/form-data/i.test(contentType)) {
      reject(
        new UploadError(
          'Send the project as multipart/form-data with a "project" file field.',
          415
        )
      );
      return;
    }

    let bb: Busboy.Busboy;

    try {
      bb = Busboy({
        headers: req.headers,
        limits: {
          files: 1,
          fileSize: maxBytes,
          fields: 5,
          fieldSize: 64,
          parts: 8
        }
      });
    } catch {
      reject(new UploadError('Malformed multipart request.', 400));
      return;
    }

    const id = randomUUID();
    const zipPath = path.join(uploadDir, `${id}.zip`);

    const options: AssessmentOptions = {
      useNvd: false,
      useAi: false
    };

    let originalName = '';
    let bytes = 0;
    let gotFile = false;
    let settled = false;

    let writing: Promise<void> | null = null;
    let outStream: fs.WriteStream | null = null;
    let activeFileStream: Readable | null = null;

    /**
     * Wait for the output stream to close and remove the partial file.
     */
    const cleanup = async (): Promise<void> => {
      const output = outStream;

      if (output && !output.closed) {
        await new Promise<void>((resolveClose) => {
          output.once('close', resolveClose);

          if (!output.destroyed) {
            output.destroy();
          }
        });
      }

      // Important: writing must also settle on stream close.
      await writing?.catch(() => undefined);

      await fs.promises.rm(zipPath, { force: true });
    };

    /**
     * Reject once, drain the incoming file stream, and clean up.
     */
    const fail = (error: UploadError): void => {
      if (settled) return;

      settled = true;

      // Stop writing the incoming data to disk.
      if (activeFileStream && outStream) {
        activeFileStream.unpipe(outStream);
      }

      // Destroy the output file stream.
      if (outStream && !outStream.destroyed) {
        outStream.destroy();
      }

      // Continue consuming the request so Busboy can finish parsing.
      activeFileStream?.resume();

      void cleanup().then(
        () => reject(error),
        () => reject(error)
      );
    };

    bb.on('field', (name, value) => {
      if (settled) return;

      if (name === 'useNvd') {
        options.useNvd = value === 'true';
      }

      if (name === 'useAi') {
        options.useAi = value === 'true';
      }
    });

    bb.on('file', (field, stream, info) => {
      activeFileStream = stream;

      if (settled) {
        stream.resume();
        return;
      }

      if (field !== 'project' || gotFile) {
        stream.resume();

        fail(
          new UploadError(
            'Unexpected file field. Upload exactly one file in the "project" field.',
            400
          )
        );
        return;
      }

      gotFile = true;
      originalName = safeDisplayName(info.filename || '');

      if (!/\.zip$/i.test(originalName)) {
        stream.resume();

        fail(
          new UploadError('Only .zip files are accepted.', 415)
        );
        return;
      }

      const output = fs.createWriteStream(zipPath, {
        flags: 'wx',
        mode: 0o600
      });

      outStream = output;

      /**
       * Resolve on finish.
       * Reject on error OR premature close.
       *
       * This prevents cleanup from waiting forever when
       * an oversized upload destroys the output stream.
       */
      writing = new Promise<void>((res, rej) => {
        let finished = false;

        output.once('finish', () => {
          finished = true;
          res();
        });

        output.once('error', rej);

        output.once('close', () => {
          if (!finished) {
            rej(new Error('Upload output stream closed before finishing.'));
          }
        });
      });

      stream.on('data', (chunk: Buffer) => {
        bytes += chunk.length;
      });

      stream.on('limit', () => {
        fail(
          new UploadError(
            `The file is larger than ${Math.round(maxBytes / 1024 / 1024)} MB upload limit.`,
            413
          )
        );
      });

      stream.pipe(output);
    });

    bb.on('filesLimit', () => {
      fail(new UploadError('Upload exactly one file.', 400));
    });

    bb.on('fieldsLimit', () => {
      fail(new UploadError('Too many form fields.', 400));
    });

    bb.on('partsLimit', () => {
      fail(new UploadError('Too many multipart parts.', 400));
    });

    bb.on('error', () => {
      fail(new UploadError('Malformed multipart request.', 400));
    });

    bb.on('close', async () => {
      if (settled) return;

      if (!gotFile) {
        fail(
          new UploadError(
            'No file received. Upload a .zip in the "project" field.',
            400
          )
        );
        return;
      }

      try {
        await writing;

        if (settled) return;

        const fd = await fs.promises.open(zipPath, 'r');

        let signature: number;

        try {
          const head = Buffer.alloc(4);
          await fd.read(head, 0, 4, 0);
          signature = head.readUInt32LE(0);
        } finally {
          await fd.close();
        }

        if (
          bytes < 22 ||
          (signature !== 0x04034b50 &&
            signature !== 0x06054b50)
        ) {
          fail(
            new UploadError('The file is not a ZIP archive.', 415)
          );
          return;
        }

        if (settled) return;

        settled = true;

        resolve({
          id,
          zipPath,
          originalName,
          bytes,
          options
        });
      } catch {
        fail(
          new UploadError('Could not store the upload.', 500)
        );
      }
    });

    req.on('aborted', () => {
      fail(new UploadError('Upload aborted.', 400));
    });

    req.on('error', () => {
      fail(new UploadError('Upload request failed.', 400));
    });

    req.pipe(bb);
  });
}
