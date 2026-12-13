# Backend integration: unified security assessment

There is no separate backend server. The "backend" is the set of pure TypeScript modules (no `vscode` import) that the
commands call. This milestone connects them without changing any of them.

## Data flow

```
workspace folder
  └─ analyzeProject()                 V0.2 scan → V0.3 technology → V0.4 architecture → V0.5 STRIDE → V0.6 risk   (offline, unchanged)
       └─ local result ───────────────────────────────────────────────────────────────┐
  └─ runVulnerabilityStage()          V0.7 NVD dependency assessment (consent + cache + rate limit)   (optional)   │
       └─ vulnerability stage: completed | incomplete | not-run | failed                                          │
  └─ assembleUnifiedAssessment()  ◄────────────────────────────────────────────────────────────────────────────┘
       └─ cross-references: dependency with CVE findings → architecture component → STRIDE threats → V0.6 rating
  └─ formatUnifiedReport()            architecture → STRIDE → risk → vulnerabilities → cross-reference
```

Command: **Security Architecture: Run Unified Assessment (STRIDE + Risk + NVD)** (`securityArchitectureAssessment.runUnifiedAssessment`).
Output channel: "Security Architecture: Unified Assessment". The V0.6 *Analyze Project* and the V0.7 *Assess Dependency
Vulnerabilities* commands are unchanged and still work on their own.

New files: `src/assessment/unifiedAssessment.ts`, `formatUnifiedReport.ts`, `unifiedCommand.ts`.
Changed: `src/main.ts` (registers the command), `src/vulnerability/vulnerabilityAssessment.ts` (outage early-stop and the
`hasQueryableDependencies` helper), `src/vulnerability/vulnerabilityCommands.ts` (uses that helper; behaviour unchanged).

## How the results are connected, and kept apart

* A dependency finding is linked to its architecture component by the component id the V0.4 builder gives every
  dependency: `lib:<ecosystem>|<source>|<category>|<name>` (a test checks every detected dependency has one).
* STRIDE threats are attached when they target that component, list it as related, or target a component the model ties
  to the library through its own relationships: *built-with* (a Backend identified by `express`) or *client-library-for*
  (a database driver and its database). Each link states which of these applied. Nothing is inferred beyond the model.
* The V0.6 rating shown beside a threat is read from the V0.6 result, not recomputed.
* There is **no combined score**. Cross-references hold ids and the original finding objects, never copies or sums, and
  the result type has no score field. Tests assert the local results are identical with and without NVD.

## Failure behaviour

| Situation | Result |
|---|---|
| NVD stage not requested / consent declined / no mappable dependency | Stage `not-run`; full local assessment shown; reason stated |
| NVD unreachable | Failed lookups reported; after 2 consecutive failures the remaining lookups are skipped and labelled; stage `incomplete`; local results unaffected |
| Unexpected exception in the NVD stage | Stage `failed`; local results unaffected |
| Cross-reference cannot be built | Warning; individual sections still shown |
| No internet | Local assessment works fully (it never uses the network) |

## Not included

AI-assisted explanations and mitigation recommendations (next phase). The rule engine defines no recommendations, so the
report says none are shown. Live NVD verification still requires `npm run verify:nvd` on a machine with internet access.
