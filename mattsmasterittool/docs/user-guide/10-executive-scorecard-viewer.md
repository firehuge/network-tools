# Executive and scorecard viewer

This chapter is for executives and managers who read dashboards and scorecards. It explains the executive dashboard, the quarterly board pack, the GovCon executive scorecard and the Certification Pack rollups.

## Open the executive dashboard

1. Open **Business > Executive dashboard** (`/exec`). It is available to the Executive role.
2. Read **Decisions Waiting**, **Budget: Planned vs. Committed vs. Actual**, **Top Risks & Expirations**, **Service Health & Compliance Detail**, **Pipeline by Stage** and the trend charts.
3. Use the buttons at the top to open **Portfolio rollup**, **Role tiles**, **Budget detail** or the ROI and TCO page.

[Screenshot: the executive dashboard with decisions waiting and top risks]

## Export the board pack

1. On `/exec`, find **Quarterly Board Pack**.
2. Click **Generate Board Pack Snapshot**.
3. Open the snapshot as **HTML**, **PDF**, **CSV** or **JSON**.

[Screenshot: the quarterly board pack list with export links]

## Read the GovCon executive scorecard

The GovCon executive scorecard is an API endpoint. It has no page in the menu in this beta.

1. Get a token with the `exec:read` scope.
2. Call `GET /api/v1/exec/govcon-scorecard`. Add `days` to change the renewal horizon (180 by default).
3. Add `format=md` for a Markdown board brief.

The scorecard gives an overall grade and score, and three pillars:

| Pillar | What it shows |
|---|---|
| CFO | Active contract backlog, revenue at risk in the horizon, and pricing data on hand |
| Capture & BD | Active pipeline, pipeline weighted by win probability, and proposal/BOE readiness |
| CISO & Cyber | NIST SP 800-53 Rev 5 baseline control count, advisories, KEV items and open POA&Ms |

## Read the Certification Pack rollups

The Certification Pack (`GET /api/v1/exec/enterprise-certification-pack`, scope `compliance:read`) rolls up readiness across MMIT. It includes the readiness pillars and one section per Cert Pack tier. Each tier section lists its domains with record counts, compliant, at-risk and non-compliant counts, portfolio value, readiness and whether the register exists. Add `format=md` for a Markdown report with an attestation list, blockers, next actions and a sign-off table.

The Markdown report ends with a note that scores are readiness measures, not a third-party certification. Part III explains Cert Packs in detail.

## Related API endpoints and scopes

| Endpoint | Scope | What it does |
|---|---|---|
| `GET /api/v1/exec/summary` | `exec:read` | Executive dashboard KPI summary |
| `GET /api/v1/exec/board-packs` | `exec:read` | List quarterly board pack snapshots |
| `GET /api/v1/exec/govcon-scorecard` | `exec:read` | GovCon executive scorecard (JSON or Markdown) |
| `GET /api/v1/exec/enterprise-certification-pack` | `compliance:read` | Certification Pack rollups (JSON or Markdown) |
| `GET /api/v1/executive/posture` | `assets:read` | Executive readiness posture score from 0 to 100 |
