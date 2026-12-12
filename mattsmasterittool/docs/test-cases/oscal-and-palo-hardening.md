# OSCAL 1.2.3 export validation and read-only Palo Alto hardening check (MMIT 0.28.0)

**What it proves:** MMIT exports OSCAL 1.2.3 SSP, POA&M and Assessment Results that pass NIST's own published schemas, using the
full NIST SP 800-53 Rev 5 catalog. MMIT's Palo Alto hardening check reads both a Panorama-managed firewall and standalone
firewalls without changing them.

Live run: 2026-12-11, about 7:17–7:22 PM CT, on the MMIT test server (0.28.0, non-root `mmit` user).

## Part 1: OSCAL 1.2.3

| # | Step | Expected | Result |
|---|---|---|---|
| 1 | Catalog on the test server | Full NIST SP 800-53 Rev 5 | Already loaded: **Release 5.2.0, 1,014 controls** (enhancements included). It was not reloaded, so nothing was changed |
| 2 | Bundled schemas vs NIST's v1.2.3 release files (`oscal_ssp_schema.json`, `oscal_poam_schema.json`, `oscal_assessment-results_schema.json` downloaded from the usnistgov/OSCAL GitHub release) | Same files | **Byte-identical** (same SHA-256) |
| 3 | Create a temporary system `W9-DRILL-SYS` (MODERATE) | Baseline from the catalog | 287 MODERATE baseline controls |
| 4 | Export SSP, POA&M, Assessment Results; MMIT's built-in schema check | Valid, `oscal-version` 1.2.3 | **SSP valid** (287 implemented requirements, 142 KB), **POA&M valid**, **Assessment Results valid** |
| 5 | Independent check: the exported files validated outside MMIT against the freshly downloaded NIST schemas (jsonschema Draft 7 with format checks) | 0 errors | **0 / 0 / 0 errors** |
| 6 | Cleanup | System gone | `W9-DRILL-SYS` and its rows deleted; exported files deleted from the server |

Unit/E2E: `e2e_grc` and `e2e_conmon` run against the full public NIST content (fetched by `tests/fetch_test_content.sh`).

## Part 2: Palo Alto hardening (read-only)

The check identifies the firewall (read-only XML API), decides managed vs standalone, pulls the config read-only
(effective-running for a managed firewall, so Panorama-pushed settings count) and evaluates the hardening rules. MATCH means
the setting is in place; MISSING / MISMATCH means it is not.

| Firewall (lab label) | Path | Result |
|---|---|---|
| PA-VM 11.2.16 | **Managed by Panorama** (Panorama found in the CMDB) | 10 rules: 2 MATCH (PAN-03, PAN-08), 1 MISMATCH (PAN-11), 7 MISSING |
| PA-440 11.1.6 | **Standalone** | 10 rules: 4 MATCH (PAN-03, -04, -06, -08), 1 MISMATCH (PAN-11), 5 MISSING |
| PA-VM 12.1.9 FIPS-CC | **Standalone** | 10 rules: 1 MATCH (PAN-08), 1 MISMATCH (PAN-11), 8 MISSING |

- 0 tracebacks, about 2–4 seconds each.
- **0 hardening runs were recorded** (the count was the same before and after). No commits, no locks, no firewall changes.
- In-band management was not affected.
- The open findings are left for the owner. Applying fixes is the separate, change-gated Hardening push.
