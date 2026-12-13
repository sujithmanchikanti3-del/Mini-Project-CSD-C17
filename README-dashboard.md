# AI Threat Assistance — web dashboard

Upload a software project as a ZIP. The server safely extracts it (never executing anything), identifies technologies, builds an architecture model, derives **STRIDE** candidate threats, rates their inherent **risk**, optionally matches dependencies to **NVD CVEs**, optionally adds **AI-generated** explanations and recommendations, shows everything in a dashboard and exports an editable **ODT** report.

The analysis itself is the verified V0.7.1 TypeScript engine (`analysis-engine/`), reused unchanged. Rule-based findings, CVE findings, risk ratings and AI text are always kept separate: there is **no combined score**.

## Requirements
- Node.js 20 or newer (developed and tested on 22.x) and npm
- Optional: LibreOffice (only to open the `.odt` report), an NVD API key, an Anthropic API key

## Setup
```bash
npm run setup          # npm ci in analysis-engine, backend and frontend
npm run build          # compiles engine + backend, builds the React app (frontend/dist)
cp backend/.env.example backend/.env    # optional; edit to add keys
npm start              # http://127.0.0.1:3001  (serves the dashboard and the API)
```
Open http://127.0.0.1:3001, go to **Upload**, choose a project `.zip`.

Development with hot reload: `npm run dev:backend` (port 3001) and `npm run dev:frontend` (port 5173, proxies `/api`).

## Configuration (`backend/.env`, all optional)
| Variable | Default | Purpose |
|---|---|---|
| `HOST`, `PORT` | `127.0.0.1`, `3001` | listen address |
| `DATA_DIR` | `./data` | stored assessments, NVD cache, temp files |
| `MAX_UPLOAD_BYTES` | 50 MB | upload limit |
| `MAX_EXTRACTED_BYTES`, `MAX_ENTRY_BYTES`, `MAX_FILES`, `MAX_COMPRESSION_RATIO` | 200 MB, 25 MB, 10000, 100 | zip-bomb limits |
| `NVD_API_KEY` | — | raises NVD rate limit from 5 to 50 requests / 30 s |
| `ANTHROPIC_API_KEY`, `AI_MODEL` | —, `claude-haiku-5-5` | enables AI explanations. Without a key the AI option is disabled in the UI and rule-based results are complete |

Secrets come from the environment only; they are never returned by the API or stored.

## Using it
1. **Upload**: drop a ZIP. Tick *NVD lookup* and/or *AI explanations* only if you accept what each sends (shown on the page and in `docs/security.md`).
2. Progress is shown per stage; on completion you land on **Assessment** (architecture, STRIDE, vulnerabilities, risk).
3. **AI Analysis** shows the AI-generated explanations, mitigations and priorities, clearly labelled and separate.
4. **Reports** downloads the `.odt` report (also a button on the Assessment page).

## Tests
```bash
npm test               # engine (332 tests) + backend (30 tests) + frontend type-check
npm run verify:nvd     # LIVE NVD check — needs internet, makes real requests, prints no key
# optional browser end-to-end (needs Python Playwright + Chromium; uses MOCKED NVD and AI):
npm run build && node e2e/e2e-server.js &   python3 e2e/e2e.py
```
All NVD and AI interactions in the automated tests use **mocked** responses. Live NVD and live AI have not been exercised by the automated tests; use `npm run verify:nvd` and a real key to check them on your machine.

## Layout
```
analysis-engine/  verified V0.7.1 engine (+ its VS Code adapter files and original tests)
backend/          Express API: upload, secure extraction, pipeline, AI, ODT, storage
frontend/         React + TypeScript + Tailwind dashboard (Vite)
docs/             architecture.md, security.md
e2e/              optional browser end-to-end fixture and script
```
The original VS Code extension still builds from `analysis-engine/` (`npx @vscode/vsce package` there) and is unchanged.

## Known limitations
- Single-user local demo: no authentication.
- Only dependencies in the curated CPE table are looked up; 39 of 63 mappings are unverified and can only produce “possibly affected”.
- Lock files and transitive dependencies are not read. NVD data lags new disclosures.
- AI explanations are generated text, validated only for referencing existing findings and CVEs; review them before acting.
