import { RequestHandler, Router } from 'express';
import { createWebsiteAssessmentController } from '../controllers/websiteAssessmentController';
import { AppContext } from '../app';
import { requireAnonymousDevice } from '../middleware/anonymousDevice';
import { rateLimit } from '../middleware/security';

const asyncHandler = (handler: RequestHandler): RequestHandler => (req, res, next) => {
  Promise.resolve(handler(req, res, next)).catch(next);
};

export function createWebsiteAssessmentRoutes(ctx: AppContext): Router {
  const router = Router();
  router.post('/assessments/url', requireAnonymousDevice, rateLimit(5, 60_000), asyncHandler(createWebsiteAssessmentController(ctx)));
  return router;
}
