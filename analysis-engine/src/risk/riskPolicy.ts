import { FactorProfile, RiskBand, RiskPolicy, RiskProfile } from './types';

/* =============================================================================================
 * Risk bands. The ONE definition of the thresholds: `categorize`, the report and the docs all use it.
 * The product of two ratings 1..5 can only be 1,2,3,4,5,6,8,9,10,12,15,16,20,25, so 17-19 never occurs.
 * ========================================================================================== */

export const RISK_BANDS: readonly RiskBand[] = [
  { category: 'Low', min: 1, max: 4 },
  { category: 'Medium', min: 5, max: 9 },
  { category: 'High', min: 10, max: 16 },
  { category: 'Critical', min: 17, max: 25 },
];

export const LIKELIHOOD_SCALE: Readonly<Record<number, string>> = {
  1: 'Rare: needs an unlikely combination of circumstances.',
  2: 'Unlikely: plausible, but needs specific and uncommon circumstances.',
  3: 'Possible: can reasonably be expected under ordinary circumstances.',
  4: 'Likely: expected without unusual effort.',
  5: 'Almost certain: happens routinely without deliberate attacker action.',
};

export const IMPACT_SCALE: Readonly<Record<number, string>> = {
  1: 'Negligible: no meaningful effect on confidentiality, integrity or availability.',
  2: 'Minor: limited, easily recovered effect on one function or a small amount of data.',
  3: 'Moderate: significant effect on one component or data set, recoverable with effort.',
  4: 'Major: broad compromise of a component, its data, or the build or runtime of the application.',
  5: 'Severe: compromise of the whole application or all of its data, or lasting loss of availability.',
};

/* =============================================================================================
 * Rating profiles: one per V0.5 STRIDE rule. These are RULE-DEFAULT EXPERT JUDGMENTS. They are
 * not measured, calibrated or empirically validated, and a different reasonable policy would give
 * different numbers.
 *
 * Meaning of the three values:
 *   baseline  the default when the unknown risk drivers cannot be determined
 *   min       best case among the unknown drivers
 *   max       worst case among the unknown drivers
 * For assumption-dependent threats the ratings are CONDITIONAL on the threat's stated assumptions
 * holding; whether they hold is reported separately (status "provisional", manual review) and is
 * never folded into the numbers.
 * ========================================================================================== */

function factor(
  min: number,
  baseline: number,
  max: number,
  rationale: { min: string; baseline: string; max: string }
): FactorProfile {
  return { min, baseline, max, rationale };
}

const CONTROL_ABSENCE_NOTE =
  'The absence of a recognised library is weak evidence. It was not treated as proof that the control is missing and it did not raise the likelihood; the baseline is conditional on the stated assumption that no such control exists elsewhere.';

const profiles: RiskProfile[] = [
  /* ---------------------------------- Spoofing ---------------------------------- */
  {
    ruleId: 'STRIDE-S-001',
    likelihood: factor(2, 4, 4, {
      min: 'Even if callers are untrusted and no authentication exists elsewhere, an attacker still has to find and target this backend; if it is obscure or reachable by a narrow audience, impersonation is unlikely.',
      baseline: 'If the stated assumptions hold, the backend accepts any caller without authentication, so impersonation is expected without unusual effort.',
      max: 'Capped at 4: even an openly reachable, unauthenticated endpoint depends on attacker interest, and 5 is reserved for events that happen routinely without deliberate attacker action.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 3, 5, {
        min: 'A spoofed caller acts under another identity; even if the protected functions are low in sensitivity, the effect on this component is significant.',
        baseline: 'The functions and data the backend protects are not modelled, so the default is a moderate effect on one component.',
        max: 'If the backend fronts administrative functions or all application data, spoofing could compromise the whole application.',
      }),
    },
    drivers: [
      'Whether the backend is reachable by callers that are not fully trusted (network exposure is not modelled).',
      'Whether authentication is implemented in code, middleware or infrastructure that was not inspected.',
      'Which functions and data the backend protects (data sensitivity is not modelled).',
    ],
    missingEvidenceNote: CONTROL_ABSENCE_NOTE,
  },
  {
    ruleId: 'STRIDE-S-002',
    likelihood: factor(1, 2, 2, {
      min: 'Most client libraries verify the server identity by default and impersonating an endpoint needs a privileged network position, so the best case is rare.',
      baseline: 'Impersonating a remote endpoint needs a privileged network position even when verification is weak, so it is unlikely.',
      max: 'Capped at 2: the attacker must control or intercept the network path, and nothing in the model suggests that is routine.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 3, 4, {
        min: 'An impostor could receive requests or supply responses for one integration, which is a moderate effect.',
        baseline: 'What is exchanged with the service is not modelled, so the default is a moderate effect on one integration.',
        max: 'If requests carry credentials or sensitive data, or responses drive security decisions, the effect is major.',
      }),
    },
    drivers: [
      'Whether the network path to the service is trusted (not modelled).',
      'Whether the client library verifies the server identity (configuration is not read).',
      'What data and credentials are exchanged with the service (not modelled).',
    ],
  },

  /* ---------------------------------- Tampering ---------------------------------- */
  {
    ruleId: 'STRIDE-T-001',
    likelihood: factor(2, 3, 3, {
      min: 'Malicious replacement of the image content needs a compromise of the image or the registry account, which is uncommon.',
      baseline: 'A mutable reference lets the content change between builds or pulls: unintended drift is routine and a malicious change is plausible, so it is possible.',
      max: 'Capped at 3: change is possible, but a malicious change still needs an upstream compromise.',
    }),
    impact: {
      kind: 'by-container-role',
      variants: {
        'build-base-image': factor(2, 3, 3, {
          min: 'A changed build base image alters the produced image, but later tests and scanning may limit the effect.',
          baseline: 'The produced image may differ or carry altered content, which is a moderate effect on one component.',
          max: 'Capped at 3: a build base image is a build-time input, not evidence of a running service.',
        }),
        'compose-service': factor(3, 3, 4, {
          min: 'A changed service image changes what runs in the declared environment, which is a moderate effect.',
          baseline: 'The role of the service is not modelled, so the default is a moderate effect on one component.',
          max: 'If the service handles sensitive data, for example a database image, altered content could compromise it broadly.',
        }),
      },
    },
    drivers: [
      'Whether the registry or image is protected by signing or immutable tags (not read).',
      'How often images are rebuilt or pulled (not modelled).',
      'Whether the service or build handles sensitive data (not modelled).',
    ],
  },
  {
    ruleId: 'STRIDE-T-002',
    likelihood: factor(2, 2, 3, {
      min: 'Compromise of a widely used package is uncommon.',
      baseline: 'Unconstrained installs can pull a malicious release, but that needs an upstream compromise, so it is unlikely.',
      max: 'At most possible: several unconstrained dependencies raise the chance of meeting a bad release, and lockfiles (not read) may already pin them.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 4, 5, {
        min: 'A malicious or broken dependency runs with the privileges of the build or application, which is moderate at the least.',
        baseline: 'Dependency code runs inside the application or its build, so the default is a major effect.',
        max: 'In a production backend with broad data access, a compromised dependency could compromise the whole application.',
      }),
    },
    drivers: [
      'Whether a lockfile pins the resolved versions (lockfiles are not read).',
      'How the dependency is used and with what privileges (not modelled).',
      'Whether the registry or a mirror enforces integrity checks (not read).',
    ],
  },
  {
    ruleId: 'STRIDE-T-003',
    likelihood: factor(2, 3, 3, {
      min: 'If the referenced repository is controlled by the project owner and rarely changes, a harmful change is unlikely.',
      baseline: 'A branch or tag reference can be changed by anyone with push access to that repository, so a change is possible.',
      max: 'Capped at 3: a harmful change still needs access to the remote repository or its owner account.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 4, 5, {
        min: 'Fetched code runs with the privileges of the build or application, which is moderate at the least.',
        baseline: 'Dependency code runs inside the application or its build, so the default is a major effect.',
        max: 'In a production backend with broad data access, a changed dependency could compromise the whole application.',
      }),
    },
    drivers: [
      'Who controls the remote repository or URL (not modelled).',
      'Whether the exact commit is pinned elsewhere, for example in a lockfile (not read).',
      'How the dependency is used and with what privileges (not modelled).',
    ],
  },
  {
    ruleId: 'STRIDE-T-004',
    likelihood: factor(1, 2, 3, {
      min: 'If the database accepts connections only from the application and uses strong credentials, unauthorised writes are rare.',
      baseline: 'Unauthorised writes need access that the model does not show, so they are unlikely by default.',
      max: 'If the database is network-exposed with weak credentials, an unauthorised write is possible.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 4, 5, {
        min: 'Altered records in one data store are a moderate effect.',
        baseline: 'Stored data usually drives application behaviour, so the default is a major effect.',
        max: 'If the data is business-critical or drives security decisions, altered data could compromise the whole application.',
      }),
    },
    drivers: [
      'Whether the database is reachable by parties other than the application (network exposure is not modelled).',
      'Database credentials and roles (not read).',
      'How critical the stored data is (data sensitivity is not modelled).',
    ],
  },

  /* ---------------------------------- Repudiation ---------------------------------- */
  {
    ruleId: 'STRIDE-R-001',
    likelihood: factor(2, 3, 4, {
      min: 'Repudiation needs a dispute about an action; with few users or low-value actions it is unlikely.',
      baseline: 'If no audit trail exists elsewhere, disputes about actions occur in ordinary operation, so it is possible.',
      max: 'With many users and sensitive actions, disputes are likely when no audit trail exists.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(2, 2, 3, {
        min: 'Missing attribution harms accountability and investigation rather than directly compromising data.',
        baseline: 'The default is a minor effect: actions cannot be attributed, but data and functions are not directly compromised.',
        max: 'If the actions carry legal or financial consequences, the effect is moderate.',
      }),
    },
    drivers: [
      'Which actions are security-relevant and how many users perform them (not modelled).',
      'Whether console output, infrastructure logs or other means provide an audit trail (not inspected).',
      'Whether legal or financial accountability applies (not modelled).',
    ],
    missingEvidenceNote: CONTROL_ABSENCE_NOTE,
  },
  {
    ruleId: 'STRIDE-R-002',
    likelihood: factor(2, 2, 3, {
      min: 'With a single principal changing the data, a dispute about changes is unlikely.',
      baseline: 'If changes cannot be attributed, a dispute about stored data is unlikely in most small systems.',
      max: 'With several principals changing shared data, disputes about changes become possible.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(2, 2, 3, {
        min: 'Missing attribution of data changes slows investigation but does not itself alter data.',
        baseline: 'The default is a minor effect on accountability for one data store.',
        max: 'If the data has legal or financial significance, the effect is moderate.',
      }),
    },
    drivers: [
      'How many principals can change the data (not modelled).',
      'Whether database auditing or an application change log exists (not read).',
      'Whether the data has legal or financial significance (not modelled).',
    ],
  },

  /* ---------------------------------- Information Disclosure ---------------------------------- */
  {
    ruleId: 'STRIDE-I-001',
    likelihood: factor(1, 2, 3, {
      min: 'If access is restricted and storage and backups are encrypted, disclosure is rare.',
      baseline: 'Disclosure needs a protection failure that the model does not show, so it is unlikely by default.',
      max: 'If the database is exposed or backups are unprotected, disclosure is possible.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 4, 5, {
        min: 'Disclosure of one data set is a moderate effect.',
        baseline: 'The assumption is that the data store holds sensitive data, so the default is a major effect.',
        max: 'If the data is regulated or contains credentials, disclosure is severe.',
      }),
    },
    drivers: [
      'How sensitive the stored data is (not modelled).',
      'Whether the database is reachable by unintended parties (network exposure is not modelled).',
      'Whether storage and backups are encrypted (not read).',
    ],
  },
  {
    ruleId: 'STRIDE-I-002',
    likelihood: factor(1, 2, 3, {
      min: 'If traffic stays on a trusted local path, interception is rare.',
      baseline: 'Interception needs a network position the model does not show, so it is unlikely by default.',
      max: 'Over untrusted networks without transport encryption, interception is possible.',
    }),
    impact: {
      kind: 'by-target-type',
      variants: {
        Database: factor(3, 4, 5, {
          min: 'Queries and results of one application are a moderate amount of data.',
          baseline: 'A database holds the application data, so exchanged data is a major exposure by default.',
          max: 'If credentials or regulated data travel over the connection, the exposure is severe.',
        }),
        'External Service': factor(2, 3, 4, {
          min: 'Requests to one external API may carry little sensitive data, which is a minor effect.',
          baseline: 'API traffic can carry tokens or personal data, so the default is a moderate effect.',
          max: 'If API keys, personal data or payment details are exchanged, the exposure is major.',
        }),
      },
    },
    drivers: [
      'Whether the connection crosses an untrusted network (not modelled).',
      'Whether transport encryption is enabled (connection settings are not read).',
      'What data is exchanged over the connection (not modelled).',
    ],
  },
  {
    ruleId: 'STRIDE-I-003',
    likelihood: factor(2, 3, 3, {
      min: 'If credentials are kept in a secrets facility that the analysis cannot see, disclosure is unlikely.',
      baseline: 'Credentials for SDKs commonly leak through configuration files or logs, so disclosure is possible.',
      max: 'Capped at 3: disclosure still needs a leak path such as a repository, log or backup.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(2, 3, 4, {
        min: 'A narrowly scoped, low-privilege key has a minor effect.',
        baseline: 'The scope of the credential is not modelled, so the default is a moderate effect on one integration.',
        max: 'A broadly scoped key to a payment or cloud service could cause a major compromise.',
      }),
    },
    drivers: [
      'How credentials are stored and supplied (environment files and secret stores are deliberately not read).',
      'The privilege scope of the credential (not modelled).',
      'Where credentials could be exposed, such as logs or repositories (not inspected).',
    ],
  },

  /* ---------------------------------- Denial of Service ---------------------------------- */
  {
    ruleId: 'STRIDE-D-001',
    likelihood: factor(2, 3, 4, {
      min: 'With a small, known audience, capacity exhaustion by excessive requests is unlikely.',
      baseline: 'If no rate limiting exists elsewhere, public services regularly meet abusive or excessive traffic, so it is possible.',
      max: 'For an openly reachable backend with expensive operations, exhaustion is likely.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(2, 3, 3, {
        min: 'A brief degradation of one backend is a minor effect.',
        baseline: 'The default is a moderate effect: one backend becomes slow or unavailable until it recovers.',
        max: 'Capped at 3: the effect is limited to this backend; broader loss would need facts about its dependants that the model does not hold.',
      }),
    },
    drivers: [
      'Whether the backend is reachable by untrusted clients (network exposure is not modelled).',
      'Whether a gateway, proxy or code outside the inspected declarations limits request rates.',
      'How costly the exposed operations are (not modelled).',
    ],
    missingEvidenceNote: CONTROL_ABSENCE_NOTE,
  },
  {
    ruleId: 'STRIDE-D-002',
    likelihood: factor(2, 3, 3, {
      min: 'A highly available target makes an outage affecting the application unlikely.',
      baseline: 'Outages and slowness of dependencies occur in ordinary operation, so an effect on the application is possible.',
      max: 'Capped at 3: whether an outage reaches the application depends on timeouts and fallbacks that the model does not show.',
    }),
    impact: {
      kind: 'by-target-type',
      variants: {
        Database: factor(3, 3, 4, {
          min: 'An application that depends on its data store is significantly affected when it is unavailable.',
          baseline: 'The default is a moderate effect: functions that need the data store stop working.',
          max: 'If the application cannot operate at all without the database, the effect is major.',
        }),
        'External Service': factor(2, 2, 3, {
          min: 'An optional integration failing is a minor effect.',
          baseline: 'The default is a minor effect: the features that use the service degrade.',
          max: 'If a critical flow such as payments depends on the service, the effect is moderate.',
        }),
      },
    },
    drivers: [
      'Whether the application depends on the target for normal operation (not modelled).',
      'Whether timeouts, retries or fallbacks exist (code is not analysed).',
      'How available the target is (not modelled).',
    ],
  },

  /* ---------------------------------- Elevation of Privilege ---------------------------------- */
  {
    ruleId: 'STRIDE-E-001',
    likelihood: factor(2, 3, 3, {
      min: 'In an application with a single privilege level, missing authorization checks rarely matter, so misuse is unlikely.',
      baseline: 'Access-control flaws are common where checks are absent and several privilege levels exist, so misuse is possible.',
      max: 'Capped at 3: misuse still needs a caller who is aware of the missing check.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 4, 5, {
        min: 'Access beyond what was intended to one component is a moderate effect.',
        baseline: 'The default is a major effect: a caller gains broad access to functions or data of the backend.',
        max: 'If the gained access includes administrative functions, the whole application could be compromised.',
      }),
    },
    drivers: [
      'Whether more than one privilege level or ownership rule exists (not modelled).',
      'Whether access checks are made in code, middleware or infrastructure that was not inspected.',
      'Which functions and data the backend protects (data sensitivity is not modelled).',
    ],
    missingEvidenceNote: CONTROL_ABSENCE_NOTE,
  },
  {
    ruleId: 'STRIDE-E-002',
    likelihood: factor(1, 2, 3, {
      min: 'If the application uses a least-privilege database account, a flaw has little to gain, so the effect is rare.',
      baseline: 'Over-privileged accounts exist but need an application flaw to matter, so it is unlikely.',
      max: 'If the account is highly privileged and the application has an injection-type flaw, misuse is possible.',
    }),
    impact: {
      kind: 'fixed',
      profile: factor(3, 4, 5, {
        min: 'Extra privileges on one database are a moderate effect.',
        baseline: 'An over-privileged account lets a flaw reach most of the stored data, so the default is a major effect.',
        max: 'If the account can alter the schema or reach other databases, the effect is severe.',
      }),
    },
    drivers: [
      'Which database account the application uses and its privileges (database roles are not visible).',
      'Whether the application contains a flaw that could be used to act beyond its purpose (code is not analysed).',
      'What else the account can reach (not modelled).',
    ],
  },
];

export const RISK_POLICY_VERSION = 1;

export const DEFAULT_RISK_POLICY: RiskPolicy = {
  version: RISK_POLICY_VERSION,
  profiles: Object.freeze(Object.fromEntries(profiles.map((p) => [p.ruleId, p]))) as Readonly<Record<string, RiskProfile>>,
};

/* =============================================================================================
 * Statements that apply to every analysis.
 * ========================================================================================== */

export const RISK_LIMITATIONS: readonly string[] = [
  'Ratings are rule-default expert judgments. They are not measured, calibrated or empirically validated, and a different reasonable policy would give different numbers.',
  'A rating describes the inherent risk of a CANDIDATE threat if its stated assumptions hold. It is not a confirmed vulnerability and does not establish exploitability.',
  'Likelihood and impact ranges reflect drivers the model cannot see: network exposure, data sensitivity, attacker capability, and controls implemented outside the inspected declarations.',
  'Missing evidence is not treated as proof that a security control is absent.',
  'Likelihood times impact multiplies two ordinal ratings: it is a risk-matrix convention, not a measurement. Only 14 products are attainable, so scores 17 to 19 never occur.',
  'No combined project risk score is calculated: threats often share a cause, so adding or averaging their ratings would double count.',
  'Only the candidate threats produced by the STRIDE analysis are rated; items the STRIDE analysis could not assess carry no rating.',
];
