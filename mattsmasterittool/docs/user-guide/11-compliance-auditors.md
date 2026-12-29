# Compliance auditors

MMIT includes a large set of compliance auditors. Many of the GovCon and enterprise auditors are under `/api/v1/kcontracts/`, and their paths end in `-audit` or `-audits`. Each one reads one audit table for your organization, scores every record against a list of controls, and returns a summary, the records and the findings. This chapter explains how they work.

## Read-only and scoped

- Every auditor requires the `compliance:read` scope.
- Auditors only read. The audit endpoint never creates its table. If the table does not exist, the auditor returns no records.
- Results are limited to the organization of the API client that calls them.

## Seeded demo data

The demo database is filled by `scripts/seed_full_demo.py`, which writes fictional sample records. For the recent GovCon auditors, each audit table gets six demo rows, which is the "6-row pattern":

| Rows | Demo state |
|---|---|
| 2 | Compliant |
| 2 | At risk, because the last review is stale |
| 2 | Non-compliant, because one or more controls fail |

For example, the NIST SP 800-132 table gets `PKS-01` to `PKS-06`, and the ISO/IEC 27009 table gets `SCP-01` to `SCP-06`. The demo rows link to fictional contracts `DEMO-C-0001` to `DEMO-C-0003`. Seeding is idempotent: running it again does not add duplicate rows.

A fresh install has no sample data unless it was installed with `MMIT_SEED_DEMO=1` or seeded with the script. On an install without demo data, an auditor returns an empty summary with 0.0% readiness.

## Status rules

Each record is scored from its controls, not from the status stored in the table.

1. The auditor checks each control and marks it `pass`, `fail` or `at_risk`.
2. If any control that counts as a failure fails, the record is `non_compliant`.
3. Otherwise, if any at-risk condition is true, the record is `at_risk`.
4. Otherwise, the record is `compliant`.

Severity follows the status: `critical` or `high` for non-compliant, `medium` for at risk, and `low` for compliant.

## Stale-review logic

Most of these auditors check when the record was last reviewed. If the review date is missing, or older than the auditor's limit, the review is stale and the record is at risk, unless a failed control already makes it non-compliant.

The limit is 90 days for most auditors. A few use 180 or 365 days. The finding message states the limit, for example "(limit 90 days)". Each record reports `review_age_days`, which is empty when no review date is recorded.

## Summary and readiness

The `summary` counts records by status and adds:

- `portfolio_value_usd`: the total value of all records;
- `at_risk_or_non_compliant_value_usd`: the value of records that are not compliant;
- `readiness_pct`: compliant records divided by total records, as a percentage;
- `overall_status`: `red`, `amber` or `green`;
- `control_rollup`: for each control, how many records pass, fail or are at risk, and the pass percentage.

## Filters and export

Most auditors accept `status`, `severity`, `contract_ref` and `search`, plus a filter for their own category. Add `format=md` to get a Markdown report with the summary, an items table and the findings. See the Exports chapter.

## Example

`GET /api/v1/kcontracts/nist800132-pbkdf-key-stretch-audits?status=at_risk&format=md`

This returns the at-risk NIST SP 800-132 records as Markdown.
