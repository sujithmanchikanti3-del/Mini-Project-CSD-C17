# V0.7 review and validation status

Independent audit of `Mini-Project-CSD-C17-V0.7-reviewed.zip` (SHA-256 `395bd159ecc2cd511ce8396bb1c16776bbd6b7d151556ae120683ca5e4c222a0`), 2026-12-06.
Environment: Node.js v22.23.5, npm 10.9.9, TypeScript 5.9.3 (from the lockfile).

## Why the earlier validation failed

The shipped ZIP contained a `node_modules/` tree whose package directories (`typescript`, `smol-toml`, `@types/node`,
`@types/vscode`, `undici-types`) were **empty**: the leftovers of an interrupted install. They were the cause of the
"missing Node/VS Code types", "missing smol-toml" and "6 test files failed to load" reports. They were not source defects,
and `package.json` / `package-lock.json` were consistent. A clean `npm ci` against the unmodified lockfile succeeds.
`node_modules/` and `out/` should not be shipped in a source archive; this release ZIP omits them.

## Results

| Check | Result |
|---|---|
| `npm ci` (unmodified lockfile) | Succeeded, 5 packages |
| `npm run compile` (`tsc -p ./`) | 0 errors |
| `npm test` | 302 tests: 302 passed, 0 failed, 0 skipped, 0 cancelled |
| VSIX build (`vsce package`) | Succeeded; runtime dependency `smol-toml` is bundled |
| CPE mapping table (V0.7 audit) | 55 mappings: 15 verified on nvd.nist.gov pages, 1 third-party-only, 39 uncertain (re-counted from the compiled table) |

## NOT verified

* **Live NVD API behaviour is unverified.** `services.nvd.nist.gov` was unreachable from the audit environment (proxy
  refused the connection), so `npm run verify:nvd` failed with a network error. That result is not evidence either way.
  All NVD client behaviour (paging, retries, rate limiting, timeouts, cancellation, parsing) is verified only by unit
  and mocked tests. Run `npm run verify:nvd` on a machine with internet access before relying on it.
* The NVD developer pages render client-side and could not be read here; endpoint, parameter and rate-limit details
  were not re-checked against the official pages in this audit.
* No CPE mapping has been verified through the live NVD CPE API.
* The extension was activated against a mocked `vscode` module (as the test suite does), not inside a real VS Code instance.

## Corrections made in this audit

* `scripts/generate-cpe-validation-report.js` told maintainers to add evidence to a table named `VERIFIED`; the table
  in `cpeMappings.ts` is `DIRECT`. Fixed, and `docs/cpe-mapping-validation.md` regenerated.
* This status document replaced (it described the failed earlier validation).

## Known remaining items

* No `LICENSE` file (vsce warns).
* 40 mappings remain uncertain (V0.7.1); they are capped at POSSIBLY AFFECTED by the matcher and cannot yield AFFECTED.

## V0.7.1 mapping coverage update (2026-12-06)

Mappings: 55 -> 63 (18 verified on nvd.nist.gov pages, 5 third-party-only, 40 uncertain). Only `src/vulnerability/cpeMappings.ts` changed in `src/`.
Added: `vite`, `postcss`, `react` (verified); `eslint`, `typescript`, `firebase`, `leaflet` (third-party-only); `react-dom` (uncertain, shares the verified `facebook:react` product).
Evidence for "verified" is the title of an NVD CPE-dictionary page found by web search; nvd.nist.gov renders client-side, so CVE configurations
and page bodies could not be read, and the NVD CPE API was unreachable. More mappings means more packages are *looked up*, not that coverage of
their vulnerabilities is complete. Not-found is not safe.

Deliberately unmapped (no defensible NVD CPE found): `@supabase/supabase-js` (NVD has Supabase Auth, a different product), `react-router-dom`
(the only React Router CPE found is vendor `shopify`, a different project), `tailwindcss`, `lucide-react`, `react-leaflet`, `autoprefixer`, `globals`,
`@vitejs/plugin-react`, `@eslint/js`, `typescript-eslint`, the two ESLint plugins and the `@types/*` packages (plugins and type packages must not
inherit their parent product's CPE). "Not found" here means no evidence was found, not that NVD has no entry.

Test fixture change: the report test used `react` as its example of an unmapped package; it now uses `tailwindcss` (assertions unchanged).

## Backend integration milestone (unified assessment)

See `docs/backend-integration.md`. Added the unified-assessment command, NVD-outage early stop, and 25 integration tests
(all with a MOCKED NVD; none talks to the real API). `scripts/verify-nvd-live.js` now also pushes real NVD data through the
unified pipeline when run on a networked machine. Live NVD verification remains unperformed in the build environment.
