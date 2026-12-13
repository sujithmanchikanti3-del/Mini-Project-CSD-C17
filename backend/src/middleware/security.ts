import { NextFunction, Request, Response } from 'express';
import { UploadError } from '../services/upload/uploadHandler';

export function securityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
  next();
}

/** Tiny in-memory fixed-window limiter (per IP) for the expensive endpoint. */
export function rateLimit(max: number, windowMs: number) {
  const hits = new Map<string, { n: number; reset: number }>();
  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = req.ip ?? 'unknown';
    const h = hits.get(key);
    if (!h || h.reset < now) hits.set(key, { n: 1, reset: now + windowMs });
    else if (++h.n > max) {
      res.status(429).json({ error: 'Too many assessments started. Wait a minute and try again.' });
      return;
    }
    if (hits.size > 1000) for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
    next();
  };
}

export function errorHandler(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  if (err instanceof UploadError) { res.status(err.status).json({ error: err.message }); return; }
  console.error('[server] unhandled error:', err instanceof Error ? err.message : 'unknown');
  res.status(500).json({ error: 'Internal server error.' });
}
