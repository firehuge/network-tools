# NIST e2e fixtures — provenance

These JSON files are **small, official-derived shapes** for isolated e2e only.

| File | Derived from | Notes |
|------|----------------|-------|
| `NIST_SP-800-53_rev5_catalog.json` | [usnistgov/oscal-content](https://github.com/usnistgov/oscal-content) SP800-53 rev5 OSCAL catalog schema/structure | Subset of controls (AC-2, AC-2(1), AC-3, AU-2, AU-6) with fixture prose — **not** the full NIST publication |
| `NIST_SP-800-53_rev5_*-baseline_profile.json` | Same repo baseline profile shape | Minimal `with-ids` lists for LOW/MODERATE/HIGH |
| `171r3.json` | OSCAL SP800-171 rev3 catalog shape | Single requirement 3.1.1 for import smoke |

**Do not treat as authoritative NIST content.** Production installs fetch or upload full OSCAL from NIST (`usnistgov/oscal-content`, public domain / NIST terms). Fixture version string: `e2e-fixture-derived-from-oscal-content` (2026-11-09).

License of upstream OSCAL content: see NIST / usnistgov terms. MMIT Apache-2.0 does not re-license NIST publications.
