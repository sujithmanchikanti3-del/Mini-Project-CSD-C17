import { RequestHandler, Router } from 'express';
import { createController } from '../controllers/assessmentController';
import { requireAnonymousDevice } from '../middleware/anonymousDevice';
import { rateLimit } from '../middleware/security';

const asyncHandler = (handler: RequestHandler): RequestHandler => (req, res, next) => {
  Promise.resolve(handler(req, res, next)).catch(next);
};

export function createAssessmentRoutes(c: ReturnType<typeof createController>): Router {
  const r = Router();
  r.get('/stats', requireAnonymousDevice, asyncHandler(c.stats));
  r.get('/assessments', requireAnonymousDevice, asyncHandler(c.list));
  r.post('/assessments', requireAnonymousDevice, rateLimit(10, 60_000), c.create);
  r.delete('/assessments', requireAnonymousDevice, asyncHandler(c.clear));
  r.get('/assessments/:id', requireAnonymousDevice, asyncHandler(c.get));
  r.get('/assessments/:id/report.odt', requireAnonymousDevice, asyncHandler(c.report));
  r.delete('/assessments/:id', requireAnonymousDevice, asyncHandler(c.remove));
  return r;
}
