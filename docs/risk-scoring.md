# Risk scoring (V0.6)

This document describes the deterministic risk scoring added in V0.6. It is generated from, and kept consistent with, the policy in `src/risk/riskPolicy.ts` (a test fails if a rule, a rating rationale, a band or a scale is missing here).

## What a rating is, and is not

- A rating describes the **inherent risk of a candidate threat if its stated assumptions hold**. It is **not** a confirmed vulnerability and it does **not** establish exploitability.
- Ratings come from a **rule-default policy that reflects expert judgment**. They are **not measured, calibrated or empirically validated**, and a different reasonable policy would give different numbers. The table below is provisional and is meant to be reviewed and tuned.
- Risk scoring is **separate from threat detection**. It reads the candidate threats produced by the V0.5 STRIDE analysis and never changes them, their evidence, or their formatting.
- It is deterministic and offline: no API key, no network, no LLM, no clock and no randomness.
- **No combined project risk score is calculated.** Threats often share a cause, so adding or averaging their ratings would double count.

## Method

1. **Ratings.** Likelihood and impact are integers from 1 to 5 (scales below). Anything else is rejected: values are never clamped or rounded.
2. **Score.** Risk score = likelihood × impact, from 1 to 25.
3. **Bands.** One definition, used by the code, the report and this document (see the table below).
4. **Profiles.** Each V0.5 STRIDE rule has a profile with a **minimum**, a **baseline** and a **maximum** for likelihood and for impact, and a written rationale for every one of those values. The three values mean:
   - **baseline**: the default when the unknown risk drivers cannot be determined;
   - **minimum**: the best case among the unknown drivers;
   - **maximum**: the worst case among the unknown drivers.
5. **Best case, worst case, baseline.** Best case = minimum likelihood × minimum impact; worst case = maximum likelihood × maximum impact; baseline = baseline likelihood × baseline impact. The baseline is always shown together with its range and its uncertainty status.
6. **Narrowing.** The impact can be narrowed by a fact the architecture model really contains. There are exactly two: for STRIDE-T-001, whether the image is a Dockerfile build base image or a compose service; for STRIDE-I-002 and STRIDE-D-002, whether the client library's target is a Database or an External Service. If the fact is not in the model, the threat is **not scored**; nothing is guessed.
7. **Uncertainty status.**
   - `provisional`: the threat is assumption-dependent. The baseline is conditional on assumptions the model does not establish, and **manual review is always required**. Whether the assumptions hold is reported separately and is never folded into the numbers.
   - `observed-condition`: the triggering condition is itself a declared fact. Manual review is required when the best and worst case fall in different categories, because the category then cannot be established.
   - `not-scored`: a reliable rating could not be established (no profile for the rule, an invalid profile, or a missing model fact). No numbers are produced and manual review is required.
8. **Missing evidence is not proof of absence.** For the control-absence rules (STRIDE-S-001, R-001, D-001, E-001) a missing library is weak evidence only: it does not raise the likelihood and each such assessment says so.
9. **Information is kept in four parts:** observed (facts from the model), assumed (what must hold), unknown drivers (what the model cannot establish and would move the rating) and missing information (what the analysis could not see).
10. **Ranking:** scored findings first by worst-case score, then baseline, then rule id, then threat id; not-scored findings last.

## Scales

### Likelihood (if the threat's stated assumptions hold)

- **1** Rare: needs an unlikely combination of circumstances.
- **2** Unlikely: plausible, but needs specific and uncommon circumstances.
- **3** Possible: can reasonably be expected under ordinary circumstances.
- **4** Likely: expected without unusual effort.
- **5** Almost certain: happens routinely without deliberate attacker action.

### Impact

- **1** Negligible: no meaningful effect on confidentiality, integrity or availability.
- **2** Minor: limited, easily recovered effect on one function or a small amount of data.
- **3** Moderate: significant effect on one component or data set, recoverable with effort.
- **4** Major: broad compromise of a component, its data, or the build or runtime of the application.
- **5** Severe: compromise of the whole application or all of its data, or lasting loss of availability.

## Bands

| Category | Scores |
|---|---|
| Low | 1–4 |
| Medium | 5–9 |
| High | 10–16 |
| Critical | 17–25 |

Only 14 products of two ratings are attainable (1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 15, 16, 20, 25), so scores 17 to 19 never occur and Critical requires a score of 20 or 25. Multiplying two ordinal ratings is a risk-matrix convention, not a measurement.

## Rule-default ratings (provisional)

Values are minimum / baseline / maximum.

| Rule | Likelihood | Impact | Baseline | Range (best case to worst case) |
|---|---|---|---|---|
| `STRIDE-S-001` | 2 / 4 / 4 | 3 / 3 / 5 | 12 (High) | 6–20 (Medium–Critical) |
| `STRIDE-S-002` | 1 / 2 / 2 | 3 / 3 / 4 | 6 (Medium) | 3–8 (Low–Medium) |
| `STRIDE-T-001` — build-base-image | 2 / 3 / 3 | 2 / 3 / 3 | 9 (Medium) | 4–9 (Low–Medium) |
| `STRIDE-T-001` — compose-service | 2 / 3 / 3 | 3 / 3 / 4 | 9 (Medium) | 6–12 (Medium–High) |
| `STRIDE-T-002` | 2 / 2 / 3 | 3 / 4 / 5 | 8 (Medium) | 6–15 (Medium–High) |
| `STRIDE-T-003` | 2 / 3 / 3 | 3 / 4 / 5 | 12 (High) | 6–15 (Medium–High) |
| `STRIDE-T-004` | 1 / 2 / 3 | 3 / 4 / 5 | 8 (Medium) | 3–15 (Low–High) |
| `STRIDE-R-001` | 2 / 3 / 4 | 2 / 2 / 3 | 6 (Medium) | 4–12 (Low–High) |
| `STRIDE-R-002` | 2 / 2 / 3 | 2 / 2 / 3 | 4 (Low) | 4–9 (Low–Medium) |
| `STRIDE-I-001` | 1 / 2 / 3 | 3 / 4 / 5 | 8 (Medium) | 3–15 (Low–High) |
| `STRIDE-I-002` — Database | 1 / 2 / 3 | 3 / 4 / 5 | 8 (Medium) | 3–15 (Low–High) |
| `STRIDE-I-002` — External Service | 1 / 2 / 3 | 2 / 3 / 4 | 6 (Medium) | 2–12 (Low–High) |
| `STRIDE-I-003` | 2 / 3 / 3 | 2 / 3 / 4 | 9 (Medium) | 4–12 (Low–High) |
| `STRIDE-D-001` | 2 / 3 / 4 | 2 / 3 / 3 | 9 (Medium) | 4–12 (Low–High) |
| `STRIDE-D-002` — Database | 2 / 3 / 3 | 3 / 3 / 4 | 9 (Medium) | 6–12 (Medium–High) |
| `STRIDE-D-002` — External Service | 2 / 3 / 3 | 2 / 2 / 3 | 6 (Medium) | 4–9 (Low–Medium) |
| `STRIDE-E-001` | 2 / 3 / 3 | 3 / 4 / 5 | 12 (High) | 6–15 (Medium–High) |
| `STRIDE-E-002` | 1 / 2 / 3 | 3 / 4 / 5 | 8 (Medium) | 3–15 (Low–High) |

## Rationale for every rating

### `STRIDE-S-001`

**Likelihood** (2 / 4 / 4)

- Minimum 2: Even if callers are untrusted and no authentication exists elsewhere, an attacker still has to find and target this backend; if it is obscure or reachable by a narrow audience, impersonation is unlikely.
- Baseline 4: If the stated assumptions hold, the backend accepts any caller without authentication, so impersonation is expected without unusual effort.
- Maximum 4: Capped at 4: even an openly reachable, unauthenticated endpoint depends on attacker interest, and 5 is reserved for events that happen routinely without deliberate attacker action.

**Impact** (3 / 3 / 5)

- Minimum 3: A spoofed caller acts under another identity; even if the protected functions are low in sensitivity, the effect on this component is significant.
- Baseline 3: The functions and data the backend protects are not modelled, so the default is a moderate effect on one component.
- Maximum 5: If the backend fronts administrative functions or all application data, spoofing could compromise the whole application.

**Unknown risk drivers**

- Whether the backend is reachable by callers that are not fully trusted (network exposure is not modelled).
- Whether authentication is implemented in code, middleware or infrastructure that was not inspected.
- Which functions and data the backend protects (data sensitivity is not modelled).

**Missing evidence:** The absence of a recognised library is weak evidence. It was not treated as proof that the control is missing and it did not raise the likelihood; the baseline is conditional on the stated assumption that no such control exists elsewhere.

### `STRIDE-S-002`

**Likelihood** (1 / 2 / 2)

- Minimum 1: Most client libraries verify the server identity by default and impersonating an endpoint needs a privileged network position, so the best case is rare.
- Baseline 2: Impersonating a remote endpoint needs a privileged network position even when verification is weak, so it is unlikely.
- Maximum 2: Capped at 2: the attacker must control or intercept the network path, and nothing in the model suggests that is routine.

**Impact** (3 / 3 / 4)

- Minimum 3: An impostor could receive requests or supply responses for one integration, which is a moderate effect.
- Baseline 3: What is exchanged with the service is not modelled, so the default is a moderate effect on one integration.
- Maximum 4: If requests carry credentials or sensitive data, or responses drive security decisions, the effect is major.

**Unknown risk drivers**

- Whether the network path to the service is trusted (not modelled).
- Whether the client library verifies the server identity (configuration is not read).
- What data and credentials are exchanged with the service (not modelled).

### `STRIDE-T-001`

**Likelihood** (2 / 3 / 3)

- Minimum 2: Malicious replacement of the image content needs a compromise of the image or the registry account, which is uncommon.
- Baseline 3: A mutable reference lets the content change between builds or pulls: unintended drift is routine and a malicious change is plausible, so it is possible.
- Maximum 3: Capped at 3: change is possible, but a malicious change still needs an upstream compromise.

**Impact — build-base-image** (2 / 3 / 3)

- Minimum 2: A changed build base image alters the produced image, but later tests and scanning may limit the effect.
- Baseline 3: The produced image may differ or carry altered content, which is a moderate effect on one component.
- Maximum 3: Capped at 3: a build base image is a build-time input, not evidence of a running service.

**Impact — compose-service** (3 / 3 / 4)

- Minimum 3: A changed service image changes what runs in the declared environment, which is a moderate effect.
- Baseline 3: The role of the service is not modelled, so the default is a moderate effect on one component.
- Maximum 4: If the service handles sensitive data, for example a database image, altered content could compromise it broadly.

**Unknown risk drivers**

- Whether the registry or image is protected by signing or immutable tags (not read).
- How often images are rebuilt or pulled (not modelled).
- Whether the service or build handles sensitive data (not modelled).

### `STRIDE-T-002`

**Likelihood** (2 / 2 / 3)

- Minimum 2: Compromise of a widely used package is uncommon.
- Baseline 2: Unconstrained installs can pull a malicious release, but that needs an upstream compromise, so it is unlikely.
- Maximum 3: At most possible: several unconstrained dependencies raise the chance of meeting a bad release, and lockfiles (not read) may already pin them.

**Impact** (3 / 4 / 5)

- Minimum 3: A malicious or broken dependency runs with the privileges of the build or application, which is moderate at the least.
- Baseline 4: Dependency code runs inside the application or its build, so the default is a major effect.
- Maximum 5: In a production backend with broad data access, a compromised dependency could compromise the whole application.

**Unknown risk drivers**

- Whether a lockfile pins the resolved versions (lockfiles are not read).
- How the dependency is used and with what privileges (not modelled).
- Whether the registry or a mirror enforces integrity checks (not read).

### `STRIDE-T-003`

**Likelihood** (2 / 3 / 3)

- Minimum 2: If the referenced repository is controlled by the project owner and rarely changes, a harmful change is unlikely.
- Baseline 3: A branch or tag reference can be changed by anyone with push access to that repository, so a change is possible.
- Maximum 3: Capped at 3: a harmful change still needs access to the remote repository or its owner account.

**Impact** (3 / 4 / 5)

- Minimum 3: Fetched code runs with the privileges of the build or application, which is moderate at the least.
- Baseline 4: Dependency code runs inside the application or its build, so the default is a major effect.
- Maximum 5: In a production backend with broad data access, a changed dependency could compromise the whole application.

**Unknown risk drivers**

- Who controls the remote repository or URL (not modelled).
- Whether the exact commit is pinned elsewhere, for example in a lockfile (not read).
- How the dependency is used and with what privileges (not modelled).

### `STRIDE-T-004`

**Likelihood** (1 / 2 / 3)

- Minimum 1: If the database accepts connections only from the application and uses strong credentials, unauthorised writes are rare.
- Baseline 2: Unauthorised writes need access that the model does not show, so they are unlikely by default.
- Maximum 3: If the database is network-exposed with weak credentials, an unauthorised write is possible.

**Impact** (3 / 4 / 5)

- Minimum 3: Altered records in one data store are a moderate effect.
- Baseline 4: Stored data usually drives application behaviour, so the default is a major effect.
- Maximum 5: If the data is business-critical or drives security decisions, altered data could compromise the whole application.

**Unknown risk drivers**

- Whether the database is reachable by parties other than the application (network exposure is not modelled).
- Database credentials and roles (not read).
- How critical the stored data is (data sensitivity is not modelled).

### `STRIDE-R-001`

**Likelihood** (2 / 3 / 4)

- Minimum 2: Repudiation needs a dispute about an action; with few users or low-value actions it is unlikely.
- Baseline 3: If no audit trail exists elsewhere, disputes about actions occur in ordinary operation, so it is possible.
- Maximum 4: With many users and sensitive actions, disputes are likely when no audit trail exists.

**Impact** (2 / 2 / 3)

- Minimum 2: Missing attribution harms accountability and investigation rather than directly compromising data.
- Baseline 2: The default is a minor effect: actions cannot be attributed, but data and functions are not directly compromised.
- Maximum 3: If the actions carry legal or financial consequences, the effect is moderate.

**Unknown risk drivers**

- Which actions are security-relevant and how many users perform them (not modelled).
- Whether console output, infrastructure logs or other means provide an audit trail (not inspected).
- Whether legal or financial accountability applies (not modelled).

**Missing evidence:** The absence of a recognised library is weak evidence. It was not treated as proof that the control is missing and it did not raise the likelihood; the baseline is conditional on the stated assumption that no such control exists elsewhere.

### `STRIDE-R-002`

**Likelihood** (2 / 2 / 3)

- Minimum 2: With a single principal changing the data, a dispute about changes is unlikely.
- Baseline 2: If changes cannot be attributed, a dispute about stored data is unlikely in most small systems.
- Maximum 3: With several principals changing shared data, disputes about changes become possible.

**Impact** (2 / 2 / 3)

- Minimum 2: Missing attribution of data changes slows investigation but does not itself alter data.
- Baseline 2: The default is a minor effect on accountability for one data store.
- Maximum 3: If the data has legal or financial significance, the effect is moderate.

**Unknown risk drivers**

- How many principals can change the data (not modelled).
- Whether database auditing or an application change log exists (not read).
- Whether the data has legal or financial significance (not modelled).

### `STRIDE-I-001`

**Likelihood** (1 / 2 / 3)

- Minimum 1: If access is restricted and storage and backups are encrypted, disclosure is rare.
- Baseline 2: Disclosure needs a protection failure that the model does not show, so it is unlikely by default.
- Maximum 3: If the database is exposed or backups are unprotected, disclosure is possible.

**Impact** (3 / 4 / 5)

- Minimum 3: Disclosure of one data set is a moderate effect.
- Baseline 4: The assumption is that the data store holds sensitive data, so the default is a major effect.
- Maximum 5: If the data is regulated or contains credentials, disclosure is severe.

**Unknown risk drivers**

- How sensitive the stored data is (not modelled).
- Whether the database is reachable by unintended parties (network exposure is not modelled).
- Whether storage and backups are encrypted (not read).

### `STRIDE-I-002`

**Likelihood** (1 / 2 / 3)

- Minimum 1: If traffic stays on a trusted local path, interception is rare.
- Baseline 2: Interception needs a network position the model does not show, so it is unlikely by default.
- Maximum 3: Over untrusted networks without transport encryption, interception is possible.

**Impact — Database** (3 / 4 / 5)

- Minimum 3: Queries and results of one application are a moderate amount of data.
- Baseline 4: A database holds the application data, so exchanged data is a major exposure by default.
- Maximum 5: If credentials or regulated data travel over the connection, the exposure is severe.

**Impact — External Service** (2 / 3 / 4)

- Minimum 2: Requests to one external API may carry little sensitive data, which is a minor effect.
- Baseline 3: API traffic can carry tokens or personal data, so the default is a moderate effect.
- Maximum 4: If API keys, personal data or payment details are exchanged, the exposure is major.

**Unknown risk drivers**

- Whether the connection crosses an untrusted network (not modelled).
- Whether transport encryption is enabled (connection settings are not read).
- What data is exchanged over the connection (not modelled).

### `STRIDE-I-003`

**Likelihood** (2 / 3 / 3)

- Minimum 2: If credentials are kept in a secrets facility that the analysis cannot see, disclosure is unlikely.
- Baseline 3: Credentials for SDKs commonly leak through configuration files or logs, so disclosure is possible.
- Maximum 3: Capped at 3: disclosure still needs a leak path such as a repository, log or backup.

**Impact** (2 / 3 / 4)

- Minimum 2: A narrowly scoped, low-privilege key has a minor effect.
- Baseline 3: The scope of the credential is not modelled, so the default is a moderate effect on one integration.
- Maximum 4: A broadly scoped key to a payment or cloud service could cause a major compromise.

**Unknown risk drivers**

- How credentials are stored and supplied (environment files and secret stores are deliberately not read).
- The privilege scope of the credential (not modelled).
- Where credentials could be exposed, such as logs or repositories (not inspected).

### `STRIDE-D-001`

**Likelihood** (2 / 3 / 4)

- Minimum 2: With a small, known audience, capacity exhaustion by excessive requests is unlikely.
- Baseline 3: If no rate limiting exists elsewhere, public services regularly meet abusive or excessive traffic, so it is possible.
- Maximum 4: For an openly reachable backend with expensive operations, exhaustion is likely.

**Impact** (2 / 3 / 3)

- Minimum 2: A brief degradation of one backend is a minor effect.
- Baseline 3: The default is a moderate effect: one backend becomes slow or unavailable until it recovers.
- Maximum 3: Capped at 3: the effect is limited to this backend; broader loss would need facts about its dependants that the model does not hold.

**Unknown risk drivers**

- Whether the backend is reachable by untrusted clients (network exposure is not modelled).
- Whether a gateway, proxy or code outside the inspected declarations limits request rates.
- How costly the exposed operations are (not modelled).

**Missing evidence:** The absence of a recognised library is weak evidence. It was not treated as proof that the control is missing and it did not raise the likelihood; the baseline is conditional on the stated assumption that no such control exists elsewhere.

### `STRIDE-D-002`

**Likelihood** (2 / 3 / 3)

- Minimum 2: A highly available target makes an outage affecting the application unlikely.
- Baseline 3: Outages and slowness of dependencies occur in ordinary operation, so an effect on the application is possible.
- Maximum 3: Capped at 3: whether an outage reaches the application depends on timeouts and fallbacks that the model does not show.

**Impact — Database** (3 / 3 / 4)

- Minimum 3: An application that depends on its data store is significantly affected when it is unavailable.
- Baseline 3: The default is a moderate effect: functions that need the data store stop working.
- Maximum 4: If the application cannot operate at all without the database, the effect is major.

**Impact — External Service** (2 / 2 / 3)

- Minimum 2: An optional integration failing is a minor effect.
- Baseline 2: The default is a minor effect: the features that use the service degrade.
- Maximum 3: If a critical flow such as payments depends on the service, the effect is moderate.

**Unknown risk drivers**

- Whether the application depends on the target for normal operation (not modelled).
- Whether timeouts, retries or fallbacks exist (code is not analysed).
- How available the target is (not modelled).

### `STRIDE-E-001`

**Likelihood** (2 / 3 / 3)

- Minimum 2: In an application with a single privilege level, missing authorization checks rarely matter, so misuse is unlikely.
- Baseline 3: Access-control flaws are common where checks are absent and several privilege levels exist, so misuse is possible.
- Maximum 3: Capped at 3: misuse still needs a caller who is aware of the missing check.

**Impact** (3 / 4 / 5)

- Minimum 3: Access beyond what was intended to one component is a moderate effect.
- Baseline 4: The default is a major effect: a caller gains broad access to functions or data of the backend.
- Maximum 5: If the gained access includes administrative functions, the whole application could be compromised.

**Unknown risk drivers**

- Whether more than one privilege level or ownership rule exists (not modelled).
- Whether access checks are made in code, middleware or infrastructure that was not inspected.
- Which functions and data the backend protects (data sensitivity is not modelled).

**Missing evidence:** The absence of a recognised library is weak evidence. It was not treated as proof that the control is missing and it did not raise the likelihood; the baseline is conditional on the stated assumption that no such control exists elsewhere.

### `STRIDE-E-002`

**Likelihood** (1 / 2 / 3)

- Minimum 1: If the application uses a least-privilege database account, a flaw has little to gain, so the effect is rare.
- Baseline 2: Over-privileged accounts exist but need an application flaw to matter, so it is unlikely.
- Maximum 3: If the account is highly privileged and the application has an injection-type flaw, misuse is possible.

**Impact** (3 / 4 / 5)

- Minimum 3: Extra privileges on one database are a moderate effect.
- Baseline 4: An over-privileged account lets a flaw reach most of the stored data, so the default is a major effect.
- Maximum 5: If the account can alter the schema or reach other databases, the effect is severe.

**Unknown risk drivers**

- Which database account the application uses and its privileges (database roles are not visible).
- Whether the application contains a flaw that could be used to act beyond its purpose (code is not analysed).
- What else the account can reach (not modelled).

## Limitations that apply to every analysis

- Ratings are rule-default expert judgments. They are not measured, calibrated or empirically validated, and a different reasonable policy would give different numbers.
- A rating describes the inherent risk of a CANDIDATE threat if its stated assumptions hold. It is not a confirmed vulnerability and does not establish exploitability.
- Likelihood and impact ranges reflect drivers the model cannot see: network exposure, data sensitivity, attacker capability, and controls implemented outside the inspected declarations.
- Missing evidence is not treated as proof that a security control is absent.
- Likelihood times impact multiplies two ordinal ratings: it is a risk-matrix convention, not a measurement. Only 14 products are attainable, so scores 17 to 19 never occur.
- No combined project risk score is calculated: threats often share a cause, so adding or averaging their ratings would double count.
- Only the candidate threats produced by the STRIDE analysis are rated; items the STRIDE analysis could not assess carry no rating.

## Changing the policy

1. Edit the profile in `src/risk/riskPolicy.ts`. All six values need a rationale, and `min <= baseline <= max` must hold; an invalid profile makes its threats "not scored" instead of producing a number.
2. The approved provisional table is pinned in `test/v06-risk.test.js`. Changing a rating is deliberate: update that test and regenerate this document in the same change.
3. A new STRIDE rule needs a profile; a test fails until it has one.

## Out of scope for V0.6

A combined project score, CVE/NVD data, explanation text from an LLM, mitigations, dashboards and reports.
