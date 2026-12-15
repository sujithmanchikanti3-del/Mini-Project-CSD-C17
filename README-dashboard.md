# AI Threat Assistance — Dashboard

The dashboard accepts a software-project ZIP, safely extracts it without executing uploaded files, identifies technologies, derives STRIDE candidate threats, calculates risk, optionally queries NVD for dependencies with curated CPE mappings, optionally adds Groq AI explanations, and exports an editable ODT report.

Rule-based threats, risk ratings, NVD vulnerability findings and AI-generated text remain separate. There is no combined risk score.

## Requirements
- Node.js 20 or newer and npm
- Optional: an NVD API key for higher NVD request limits
- Optional: a Groq API key for AI explanations
- Optional: LibreOffice to open ODT reports

## Setup
From the repository root:

```bash
npm run setup
npm run build
```

Copy `backend/.env.example` to `backend/.env`, then add your own keys if desired:

```bash
cp backend/.env.example backend/.env
```

Start the application:

```bash
npm start
```

Open `http://127.0.0.1:3001`.

For development, use the scripts documented in the root `package.json`.

## Configuration
All settings are optional unless your local deployment requires otherwise.

| Variable | Purpose |
|---|---|
| `HOST`, `PORT` | Backend bind address and port |
| `DATA_DIR` | Local assessment/cache storage |
| `MAX_UPLOAD_BYTES` | Maximum uploaded ZIP size |
| `MAX_EXTRACTED_BYTES`, `MAX_ENTRY_BYTES`, `MAX_FILES`, `MAX_COMPRESSION_RATIO` | ZIP extraction safety limits |
| `NVD_API_KEY` | Optional NVD API key; increases the NVD request allowance |
| `GROQ_API_KEY` | Optional Groq key; enables AI explanations |
| `AI_MODEL` | Groq model name; defaults to `llama-3.3-70b-versatile` |

**Secret handling:** keep real keys only in `backend/.env` or your deployment secret manager. Never put keys in `.env.example`, source files, screenshots, Git commits, or issue reports. Ensure `backend/.env` is ignored by Git. If a real key was ever committed or shared, revoke it and create a replacement.

## Vulnerability matching: important limitation
NVD records vulnerabilities against CPE products, while project dependencies use ecosystem package identifiers. This project therefore uses a curated package-to-CPE mapping table and does not guess CPE vendor/product names.

- A dependency marked **No CPE mapping** was not queried through NVD. This does **not** mean it is safe or vulnerability-free.
- A completed lookup with no matching records means only that no matching NVD records were found for the mapped product and assessed version.
- Only mappings with direct NVD evidence may produce a confirmed **Affected** result. Third-party-only or uncertain mappings must remain qualified (for example, **Possibly affected**).
- A CPE mapping's existence does not guarantee complete NVD coverage.
- Lockfiles and transitive dependencies may not be included in the inventory; check the current scanner limitations before interpreting results.

Do not add a mapping solely because a package name resembles a CPE product. Verify the exact vendor/product on NVD, document the evidence, add a focused mapping test, and review the effect on version matching before merging.

## External-service privacy
NVD lookup is opt-in per assessment. It sends only the recognised CPE product identifiers required for the lookup; it does not send uploaded source code. AI analysis is separately opt-in and sends the structured assessment summary described in the upload page. Review the UI's current consent text and `docs/security.md` before using the service with sensitive projects.

## Validation before release
Run the repository's documented test and build scripts from the root. Also perform a manual assessment with:
1. a small ZIP containing a dependency with a known curated CPE mapping;
2. a ZIP containing dependencies with no mapping;
3. NVD disabled, then NVD enabled;
4. AI disabled, then AI enabled if a Groq key is configured;
5. ODT report generation.

Check that unmapped packages are clearly described as **not queried**, not as safe. Check that NVD failures are not reported as clean results. Automated tests may mock external services; a successful test suite alone does not prove live NVD or Groq connectivity.

## Known limitations
- CPE coverage is limited to the curated mapping table.
- NVD data and CPE records may lag disclosures or omit ecosystem packages.
- A dependency inventory may not include every transitive dependency or lockfile-resolved version.
- AI explanations are generated text and should be reviewed before acting on recommendations.
- Do not deploy a public instance until authentication, authorization, rate limiting, storage isolation, and production secret management have been reviewed.
