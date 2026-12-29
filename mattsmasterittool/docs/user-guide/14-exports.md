# Exports

MMIT can return many reports and audit results as JSON or as Markdown. Markdown is easy to paste into a document, a ticket or a wiki. Pages also offer CSV, XLSX, JSON and PDF downloads.

## Export with format=md

1. Get a token with the scope the endpoint needs (Part VII).
2. Call the endpoint with `format=md` (or `format=markdown`) in the query string.
3. MMIT returns Markdown (`text/markdown`) as a download with a file name such as `mmit-nist800132-pbkdf-key-stretch-audits.md`.

Examples:

- `GET /api/v1/kcontracts/nist800132-pbkdf-key-stretch-audits?format=md`
- `GET /api/v1/exec/govcon-scorecard?format=md`
- `GET /api/v1/exec/enterprise-certification-pack?format=md`
- `GET /api/v1/contracts/proposal-boe-pack?format=md`

Without `format`, or with `format=json`, the endpoint returns JSON.

A Markdown auditor report starts with the summary (totals, readiness and overall status), then an items table, then the findings with severity and clause reference.

## Export from a page

Some pages have export links:

| Page | Exports |
|---|---|
| Rule hygiene analyzer (`/network/rule-hygiene`) | CSV, JSON, NIST SP 800-41 Evidence (.md) |
| Cloud posture (`/compliance/cloud-posture`) | CSV, JSON |
| Framework crosswalk detail | CSV, JSON |
| Compliance matrix (`/proposals/{oid}/matrix`) | XLSX, CSV, JSON |
| Pricing & BOE (`/proposals/{oid}/price`) | Price Volume (XLSX), Labor (CSV), BOE Report (CSV) |
| Quarterly Board Pack (`/exec`) | HTML, PDF, CSV, JSON |

## Markdown reports outside the API

Some checks also serve Markdown at a path ending in `report.md`. For example, `/network/cf-doh-nimloc/report.md` returns a Markdown table of the default DNS check.
