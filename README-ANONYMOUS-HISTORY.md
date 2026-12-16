# Anonymous Analysis History — Incremental Patch

This patch adds browser-scoped anonymous assessment history and PostgreSQL persistence. It does not replace the analysis engine, NVD mappings, Groq integration, ZIP extraction, or ODT report generator.

## Files in this patch

The ZIP preserves paths relative to the repository root. Extract it into the existing `AI-Threat-Assistance` folder and allow replacement only for the listed files.

### Modified existing files

- `backend/package.json` — adds the `pg` PostgreSQL driver.
- `backend/src/config.ts` — reads `DATABASE_URL`.
- `backend/src/app.ts` — selects PostgreSQL storage when configured; otherwise uses isolated local JSON storage for development.
- `backend/src/server.ts` — waits for database schema initialization before listening.
- `backend/src/controllers/assessmentController.ts` — scopes upload, history, statistics, detail, report and deletion operations to the requesting browser.
- `backend/src/routes/assessmentRoutes.ts` — validates anonymous identity and adds clear-history endpoint.
- `backend/src/services/analysis/pipeline.ts` — carries ownership through all asynchronous assessment saves.
- `backend/src/services/storage/assessmentStore.ts` — partitions local development records by device hash and retains the NVD cache implementation.
- `backend/src/services/storage/types.ts` — adds the repository contract.
- `frontend/src/App.tsx` — labels the existing Reports navigation as Analysis History.
- `frontend/src/lib/api.ts` — sends the browser identity on private API requests and downloads reports through authenticated-by-token fetch.
- `frontend/src/pages/AssessmentPage.tsx` — downloads ODT reports using the identity header.
- `frontend/src/pages/ReportsPage.tsx` — adds the Analysis History presentation, individual deletion and clear-all action.
- `backend/test/api.test.js` and `backend/test/helpers.js` — pass a valid test browser identity to the existing API tests.

### New files

- `backend/src/middleware/anonymousDevice.ts` — validates the browser token and derives its SHA-256 hash.
- `backend/src/services/storage/postgresAssessmentStore.ts` — PostgreSQL repository and idempotent schema initialization.
- `frontend/src/lib/device.ts` — generates and stores the random browser token.
- `backend/test/history.test.js` — identity, ownership isolation, deletion, clearing and database-error tests.

## Installation and local verification

The backend now needs the `pg` package. From the repository root, run this once after extracting the patch:

```bash
npm install --prefix backend
```

This also updates `backend/package-lock.json` to match the new dependency. Keep that generated lockfile in Git. Then run:

```bash
npm run setup
npm run build
npm test
```

For local development without PostgreSQL, leave `DATABASE_URL` unset. The JSON fallback is partitioned by anonymous browser hash and is for development only; it is not durable on Render's free web service filesystem.

## Render PostgreSQL setup

1. In the Render dashboard, choose **New → PostgreSQL**.
2. Create the database in the same Render region as the existing web service.
3. For durable history, choose a paid database plan. Render's Free PostgreSQL database is limited to 1 GB and expires 30 days after creation; it is not suitable for permanent user history.
4. Open the database's **Info / Connections** section and copy its **Internal Database URL**. Use the internal URL when the web service and database are in the same Render region.
5. Open the existing `ai-threat-assisstance` web service, go to **Environment**, and add:

   - Key: `DATABASE_URL`
   - Value: the Internal Database URL copied from the PostgreSQL database

6. Save the environment variable and deploy the existing service. Do not put the URL in source code, `.env.example`, GitHub, or screenshots.
7. On startup, the backend creates `ata_schema_migrations`, `ata_assessments`, and the required indexes with idempotent `CREATE ... IF NOT EXISTS` statements. No manual destructive migration is needed. Startup fails closed if database initialization fails.

Keep the existing Render build and start commands unless they need the one-time backend dependency installation. Commit the generated `backend/package-lock.json` before relying on `npm ci` in deployment.

## Database contents

`ata_assessments` stores:

- UUID assessment ID and SHA-256 browser-token hash;
- project name, creation time and status;
- threat and vulnerability counts and risk-severity distribution;
- the complete assessment record as JSONB, including STRIDE findings, risk assessments, NVD/CVE data, AI explanations and recommendations, stage information, and data needed to regenerate ODT reports.

Uploaded ZIP files are not stored in PostgreSQL. The existing pipeline deletes the upload and extracted workspace after analysis. ODT reports are regenerated from the stored assessment result.

All SQL values use PostgreSQL parameters. Reads, updates and deletes include both assessment ID (where applicable) and the browser-token hash. Indexes support per-browser history and status queries.

## Anonymous privacy limitations

The browser stores a random 256-bit bearer token in `localStorage`. The backend validates its format and stores only its SHA-256 hash. This is not login or strong user authentication:

- Anyone who obtains the raw token can act as that browser and access its history.
- Clearing browser storage, changing browsers, using another browser profile, or losing the device loses access to the old history.
- The token is not bound to hardware, a person, an IP address, or a browser fingerprint.
- XSS or malicious browser extensions could potentially read browser storage. Keep the dashboard dependencies and deployment secured and use HTTPS.
- There is no recovery mechanism if the token is lost.

The old JSON history has no owner identity. It is intentionally not imported into any new browser's history because doing so could expose records belonging to another visitor. The old local JSON files are left untouched by this patch.

## API changes

All private assessment endpoints require `X-Anonymous-Device-ID` containing the 43-character base64url representation of a 32-byte random value. The frontend adds it automatically.

- `GET /api/assessments` — this browser's history summaries
- `GET /api/assessments/:id` — this browser's full assessment
- `GET /api/assessments/:id/report.odt` — regenerate and download this browser's ODT report
- `DELETE /api/assessments/:id` — delete one completed/failed assessment owned by this browser
- `DELETE /api/assessments` — clear this browser's history; rejected while one of its assessments is running
- `GET /api/stats` — statistics for this browser only

`GET /api/config` and `GET /api/health` remain public and do not disclose device identity or database credentials.

## Risk score display

The existing analysis engine deliberately does not calculate a single combined risk score. The history therefore shows the existing Critical / High / Medium / Low risk distribution and highest populated severity instead of inventing a score or changing the engine's risk model.

## Persistence verification

After deployment:

1. Open the dashboard in browser profile A and run an assessment.
2. Confirm it appears under Analysis History and its ODT report downloads.
3. Open the dashboard in a separate browser profile B. It should show an empty history.
4. Return to profile A and confirm the original assessment is still present.
5. Restart or redeploy the Render web service and confirm profile A's record remains.
6. Delete one record, then clear the remaining history and verify it is no longer returned.

For a real PostgreSQL persistence test, verify the row count in the Render database as well as the UI. Do not use the free database for long-term records because it expires after 30 days.
