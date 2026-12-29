# Compliance and GRC analyst

This chapter is for compliance and GRC analysts. It explains how to open the compliance pages, how to read the auditor tables that the `/api/v1/kcontracts/*-audits` endpoints return, and how to read readiness percentages and the difference between at-risk and non-compliant records.

## Open the compliance pages

1. Open **Security & Compliance > Overview** (`/compliance/hub`).
2. Use the tabs for **Findings**, **Devices**, **Controls**, **Exceptions & POA&M** and **Scans & imports**.
3. From **Controls**, open **Framework crosswalks** (`/compliance/crosswalks`) or **Auditor assessments** (`/compliance/audit-windows`).

[Screenshot: the Compliance hub overview with its tabs]

## Read an auditor table

The GovCon and enterprise auditors under `/api/v1/kcontracts/` are API endpoints. In this beta they have no page in the menu. Each one reads one audit table for your organization and scores every record.

1. Get a token with the `compliance:read` scope (Part VII).
2. Call the auditor, for example `GET /api/v1/kcontracts/nist800132-pbkdf-key-stretch-audits`.
3. To narrow the result, add filters: `status` (`compliant`, `at_risk` or `non_compliant`), `severity` (`critical`, `high`, `medium` or `low`), `contract_ref`, and `search` for free text. Some auditors add a filter for their own category, such as `kdf_family`.
4. To get Markdown instead of JSON, add `format=md`.

The answer has these parts:

| Part | What it holds |
|---|---|
| `summary` | Totals, counts by status, portfolio value, readiness and overall status |
| `items` | One row per audit record, with its scored `status`, `severity`, control results and findings |
| `findings` | Every finding from every record, with a code, severity, message and clause reference |
| `clause_refs` | The framework clause IDs the auditor checks |
| `filters` | The filters that were applied |

Each item also shows `recorded_status`, the status stored in the table. The scored `status` is calculated from the controls, so the two can differ.

## Readiness percentage

`summary.readiness_pct` is the share of records that are compliant:

`readiness_pct = compliant records / total records x 100`, rounded to one decimal place. If there are no records, it is 0.0.

`summary.overall_status` is:

- `red` if any record is non-compliant;
- `amber` if no record is non-compliant but at least one is at risk;
- `green` if every record is compliant.

## At risk vs non-compliant

Each auditor checks a list of controls. The controls fall into two groups:

- **Non-compliant:** a required control fails. For the NIST SP 800-132 auditor, this includes a salt under 128 bits, an iteration count below the minimum, an unapproved function, master key and data protection key not kept separate, legacy hashes not retired, a pepper not isolated, open findings, or a legacy KDF family. The severity is `critical` or `high`, whichever is worse among its findings.
- **At risk:** no required control fails, but the record needs attention. For the same auditor, this means the last quarterly review is missing or more than 90 days old, or the KDF family is not recognized. The severity is `medium`.
- **Compliant:** no control fails and nothing is at risk. The severity is `low`.

Non-compliant always wins over at risk. A record with a failed control and a stale review is non-compliant.

## Read the findings

Each finding has a control code (for example `PKS-R01`), a severity, the audit key, a message and a clause reference (for example `NIST-800-132-S5.1`). Each record also lists `remediation_actions`, one suggested fix per finding. Part III explains the auditor rules in more detail.

## Related API endpoints and scopes

| Endpoint | Scope | What it does |
|---|---|---|
| `GET /api/v1/kcontracts/nist800132-pbkdf-key-stretch-audits` | `compliance:read` | NIST SP 800-132 password-based key derivation auditor |
| `GET /api/v1/kcontracts/iso27009-sector-isms-profile-audits` | `compliance:read` | ISO/IEC 27009 sector ISMS profile auditor |
| `GET /api/v1/compliance/crosswalks` | `compliance:read` | List compliance framework crosswalks |
