# Certification Packs

A Certification Pack (Cert Pack) is a rollup of readiness across MMIT. It is returned by `GET /api/v1/exec/enterprise-certification-pack` with the `compliance:read` scope. It is an API endpoint; in this beta it has no page in the menu.

## What a rollup is

A rollup takes the scored results of several auditors and adds them up. For each domain it reports the number of records, how many are compliant, at risk and non-compliant, the portfolio value, the value at risk, and readiness. It then adds the domains together into totals.

The pack has these parts:

- **Eight readiness pillars**, from GovCon financial and DCAA controls to enterprise TCO and board governance. Each pillar has a score and a status: `certified_ready`, `remediation_required` or `critical_blocker`.
- **Cert Pack tiers**, one block per tier, from v6 up to the latest tier in this release.
- **Attestation manifest**: the evidence endpoints behind the pack, with their domains and frameworks.
- **Blockers** and **executive next actions**.

## Tiers and milestones

Each tier is named `vNN`, for example `v90`. Each tier has a milestone field named `vNN_milestone`, which holds the MMIT version in which that tier was added. For example, `v90_milestone` is `38.3.0-beta.1`. The pack also reports `release_milestone`.

Each tier block holds its domains. For each domain it reports:

- `total_records`, `compliant_count`, `at_risk_count` and `non_compliant_count`;
- `portfolio_value_usd` and `at_risk_value_usd`;
- `readiness_pct`;
- `register_present`: whether the domain's audit table exists. The Markdown report shows this as "live" or "not yet provisioned".

## Totals

Each tier has a summary, for example `v90_summary`, with:

| Field | Meaning |
|---|---|
| `total_records` | Records across the tier's domains |
| `compliant_records`, `at_risk_records`, `non_compliant_records` | Counts by status |
| `total_portfolio_usd` | Total value across the domains |
| `at_risk_or_non_compliant_usd` | Value of records that are at risk or non-compliant |
| `combined_readiness_pct` | Compliant records divided by total records, as a percentage |
| `status` | `empty` if there are no records, `green` at 80% or more, `amber` at 50% to under 80%, `red` below 50% |

## Get the pack

1. Get a token with the `compliance:read` scope.
2. Call `GET /api/v1/exec/enterprise-certification-pack`.
3. Add `format=md` to download a Markdown report. It includes the tier tables, the attestation manifest, blockers, next actions and a sign-off table.
4. Optionally add `org_label` to set the organization name shown in the report.

Scores in the pack are readiness measures, not a third-party certification.
