import { createHash } from 'crypto';
import { NextFunction, Request, Response } from 'express';

const HEADER = 'x-anonymous-device-id';
const DEVICE_ID = /^[A-Za-z0-9_-]{43}$/;

/** Validates a 256-bit browser bearer token and exposes only its SHA-256 hash to handlers. */
export function requireAnonymousDevice(req: Request, res: Response, next: NextFunction): void {
  const raw = req.header(HEADER);
  if (!raw || !DEVICE_ID.test(raw)) {
    res.status(400).json({ error: 'A valid anonymous browser identity is required. Refresh the dashboard and try again.' });
    return;
  }

  try {
    const decoded = Buffer.from(raw, 'base64url');
    if (decoded.length !== 32 || decoded.toString('base64url') !== raw) {
      res.status(400).json({ error: 'The anonymous browser identity is invalid. Refresh the dashboard and try again.' });
      return;
    }
    res.locals.anonymousDeviceHash = createHash('sha256').update(decoded).digest('hex');
    next();
  } catch {
    res.status(400).json({ error: 'The anonymous browser identity is invalid. Refresh the dashboard and try again.' });
  }
}
