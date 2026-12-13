import { Router } from 'express';
import { createController } from '../controllers/assessmentController';
import { rateLimit } from '../middleware/security';

export function createAssessmentRoutes(c: ReturnType<typeof createController>): Router {
  const r = Router();
  r.get('/stats', c.stats);
  r.get('/assessments', c.list);
  r.post('/assessments', rateLimit(10, 60_000), c.create);
  r.get('/assessments/:id', c.get);
  r.get('/assessments/:id/report.odt', c.report);
  r.delete('/assessments/:id', c.remove);
  return r;
}
