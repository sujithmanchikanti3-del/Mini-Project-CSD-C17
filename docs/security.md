# Security notes

## Uploaded projects are untrusted
- Never executed: no `npm install`, no scripts, no build, no `require` of uploaded files. Only manifests and Dockerfiles are parsed as text.
- ZIP: names containing `..`, absolute paths, drive letters, backslashes or NUL are rejected; symlinks and special files are never created; files are written `0644` (never executable) with `wx` (no overwrite); duplicate names rejected; per-entry, total size, file count and compression ratio limits are enforced on declared sizes and again on bytes actually written.
- `node_modules`, `.git` and `__MACOSX` are not extracted.
- Temp directory `data/tmp/<id>` (0700) and the uploaded zip are deleted before the final status is published.
- Stored results contain no absolute paths and no source code.

## External services (both opt-in per assessment)
| Service | What is sent | What is never sent |
|---|---|---|
| NVD (services.nvd.nist.gov) | CPE product names such as `lodash:lodash`; optional `NVD_API_KEY` in an HTTP header | dependency versions, source code, file names, project name |
| AI provider (Anthropic API) | threat titles/descriptions/categories/assumptions, target component names, rule-based risk category; names, declared versions and ecosystem of dependencies **that have CVE findings**; CVE ids, CVSS, affected ranges, public NVD text; names of detected technologies | source code, file contents, file names or paths, project/archive name, secrets, API keys |

## AI guardrails
- The model receives only the structured summary and must reference items by opaque refs.
- Output is parsed and validated: unknown refs and any text naming a CVE that is not in the assessment are discarded and counted; if nothing usable remains the AI stage is `failed`, never an empty "completed".
- AI text is stored and rendered separately (`source: "ai-generated"`), labelled in the UI and in the ODT report, and never alters rule-based findings.
- If the AI service is down, misconfigured or declines, all rule-based results and the report are unaffected.

## Secrets
`NVD_API_KEY` and `ANTHROPIC_API_KEY` come from environment variables or an untracked `backend/.env`. They are never returned by the API (`/api/config` returns booleans), never written to stored results or the cache, and never included in error messages. `.env` is git-ignored; `.env.example` has no secrets.

## Server hardening
Binds to `127.0.0.1` by default; security headers (CSP, `nosniff`, frame deny, no-referrer); per-IP rate limit on uploads; bounded concurrency (503 when busy); ids validated as UUIDs before any file access; `x-powered-by` disabled. There is no authentication: this is a single-user local demo and must not be exposed to the internet as is.
