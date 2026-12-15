# CPE mapping maintenance checklist

This document defines the safe process for improving the curated package-to-CPE mapping table. It intentionally does not add guessed mappings.

## Why packages may show "No CPE mapping"

The dependency scanner identifies a package by ecosystem and package name. NVD vulnerability records are associated with CPE product identifiers. A package can only be queried when the project has an explicit, reviewed mapping from that package to an NVD CPE vendor/product pair.

A missing mapping means **NVD was not queried for that dependency**. It does not mean the dependency is safe or has no vulnerabilities.

## Rules for adding a mapping

1. Confirm the package identity and ecosystem (for example npm, PyPI, Maven, Go module, or Rust crate).
2. Find direct evidence on `nvd.nist.gov` that the proposed CPE vendor/product represents that exact software.
3. Do not infer the vendor from the package name, GitHub owner, publisher, or similarly named product.
4. Check whether the CPE represents a single package or a wider product family. Document any family-level ambiguity.
5. Add the mapping with its evidence and validation status using the existing `CpeMapping` type.
6. Add tests for package normalization, lookup and the expected validation confidence.
7. Confirm that only directly verified mappings can produce an `AFFECTED` result. Third-party-only and uncertain mappings must remain qualified.
8. Regenerate the validation report using the repository's existing script and review the diff.

## Matching accuracy checks

- Compare versions using the ecosystem's version scheme; do not use plain lexical string comparison.
- Treat missing, ranged, or ambiguous versions according to the existing `VersionResolution` rules.
- Respect NVD version start/end inclusivity and exclusivity.
- Respect applicability logic: a CVE may require additional platform or configuration conditions.
- Deduplicate findings by CVE identifier without merging conflicting evidence silently.
- Distinguish `NOT_QUERIED`, lookup failure/incomplete results, and a completed lookup with no matching records.

## Release acceptance criteria

- Every newly added mapping has direct NVD evidence and a focused automated test.
- No unverified mapping is promoted to confirmed affected.
- Existing STRIDE and risk scoring behavior is unchanged.
- NVD-off assessments do not make external NVD requests.
- The UI and report clearly state that unmapped packages were not checked through NVD.
