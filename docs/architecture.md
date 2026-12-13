# Architecture

```
Browser (React + TypeScript + Tailwind, frontend/)
   │  HTTP/JSON, multipart upload            same origin in production, Vite proxy in development
   ▼
Express backend (backend/src)
   routes → controllers → services
   ├─ upload/      streaming multipart receive, size limit, ZIP signature check
   ├─ extraction/  Zip-Slip / symlink / zip-bomb-safe extraction (yauzl) into a private temp directory
   ├─ analysis/    pipeline: extract → analyze → NVD → AI → store → ALWAYS delete temp files
   ├─ ai/          AI explanations (provider interface + Anthropic client) with output validation
   ├─ reports/     ODT writer (hand-built OpenDocument package, no office library)
   └─ storage/     JSON file per assessment + NVD response cache (no database)
   ▼
analysis-engine/ (the verified V0.7.1 TypeScript modules, unchanged algorithms)
   scanner → technology → architecture → STRIDE → risk        analyzeProject()      offline
   vulnerability (NVD client, CPE table, matcher, cache)      runVulnerabilityStage()  opt-in network
   assessment (unified cross-references)                      assembleUnifiedAssessment()
```

## Data flow of one assessment
1. `POST /api/assessments` (multipart: `project` file, `useNvd`, `useAi`) → streamed to `data/uploads/<id>.zip` (private, 0600), limited to `MAX_UPLOAD_BYTES`, must start with a ZIP signature. Returns `202 {id}`.
2. Extraction into `data/tmp/<id>` under file-count, per-entry, total-size and compression-ratio limits. Nothing is executed.
3. `analyzeProject` (offline): scan → technologies → architecture → STRIDE → risk.
4. If `useNvd`: `runVulnerabilityStage` queries NVD by CPE product (cache first, rate-limited, retried, early stop on outage).
5. `assembleUnifiedAssessment` links CVE findings to components and STRIDE threats by id. No combined score.
6. If `useAi`: structured summary → AI → validated explanations (unknown ids and invented CVEs discarded).
7. Absolute paths are scrubbed, the result is stored, the temp directory and the uploaded zip are deleted, and only then is the status set to `completed`/`failed`.
8. The UI polls `GET /api/assessments/:id`; `GET /api/assessments/:id/report.odt` builds the report on demand.

## Decisions that differ from the proposed layout (and why)
| Decision | Reason |
|---|---|
| The whole V0.7.1 project lives in `analysis-engine/`, including its VS Code adapter files (`extension.ts`, `main.ts`, two `*Command.ts`). | Moving the adapters out would have required rewriting the 332 engine tests. The web path imports only `src/index.ts`, which has no `vscode` dependency (a test proves it loads in plain Node). |
| No `routes/`-heavy framework, no ORM, no database. | One file per assessment is enough for a demo and keeps the project small. |
| ZIP reading uses `yauzl`; ZIP/ODT writing is a 60-line in-repo writer. | Reading untrusted archives deserves a maintained library; writing needs none. |
| AI refs are opaque (`T1`, `V1`), not the engine's ids. | Engine threat ids embed file and directory names, which must not leave the server. |
| Scan file lists are dropped from stored results. | They are large and not needed by the dashboard or report. |
| `nvd-cache.json` stores public CVE data only. | Reduces NVD requests across assessments. |
