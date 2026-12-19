# Application URL input — incremental patch

This patch adds an Application URL option to the existing Upload page. ZIP upload continues to use the original upload route and original ZIP pipeline.

## Files added
- `backend/src/services/website/urlAcquisition.ts`
- `backend/src/services/analysis/urlPipeline.ts`
- `backend/src/controllers/websiteAssessmentController.ts`
- `backend/src/routes/websiteAssessmentRoutes.ts`

## Existing files minimally modified
- `backend/src/app.ts` — registers the URL route.
- `backend/src/services/storage/types.ts` — adds optional input-origin metadata.
- `backend/src/services/ai/aiService.ts` — includes deterministic URL scan observations in the same AI context.
- `backend/src/services/ai/types.ts` — documents the additional AI disclosure.
- `frontend/src/lib/api.ts` — adds `startUrl`.
- `frontend/src/pages/UploadPage.tsx` — adds ZIP / Application URL toggle.

## Apply
Copy the `backend` and `frontend` folders from this patch into the matching folders of your project, allowing the listed existing files to be replaced. Keep a backup or commit your current work first.

Then run:
```bash
cd backend
npm install
npm test
```
In another terminal:
```bash
cd frontend
npm install
npm run build
```

## Scope and limitations
- The URL mode fetches the public HTML landing page and up to 20 same-origin JS/CSS resources, each with strict size and timeout limits.
- It records several response security-header checks in the existing scan warnings and then runs the existing static assessment, NVD option, AI explanation, result, report and history flow.
- It cannot inspect server-side source code, authenticated pages, private APIs, or hidden application routes through a public URL.
- This is not a full DAST scanner and does not claim to prove the application secure.
- Network requests reject localhost, private/reserved IPs, nonstandard ports, credential-bearing URLs and unsafe redirects. For production deployments, additionally enforce outbound network egress controls at the hosting/container level to defend against DNS rebinding and infrastructure-specific metadata endpoints.
- Only scan websites you own or are authorized to assess.
