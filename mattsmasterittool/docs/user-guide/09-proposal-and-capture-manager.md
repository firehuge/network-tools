# Proposal and capture manager

This chapter is for proposal and capture managers. It explains the pipeline, the Bid / No-Bid scorecard, RFP shred, the compliance matrix and pricing, and the API endpoints that use the `proposals:read` scope.

## Track an opportunity

1. Open **Business > Pipeline** (`/proposals`). The page is titled **Proposals & pipeline**.
2. Click **Create** to add an opportunity.
3. Open an opportunity to see its tabs: **Opportunity Overview**, **Content Library**, **RFP Shred**, **Compliance Matrix**, **Outline**, **Pricing & BOE**, **Color-Team Reviews**, **Q&A Log**, **Key Personnel** and **Submit**.
4. Use **Update stage** to move the opportunity along the pipeline.

For capture work, **Business > Opportunities** (`/proposals/capture`) and **Opportunity feed** list opportunities. The pipeline page also links to **Opportunity radar & watchlists**.

[Screenshot: the Proposals and pipeline page with the opportunity list]

## Record the Bid / No-Bid decision

1. Open the opportunity and go to the scorecard tab (`?tab=scorecard`).
2. Score the opportunity and click **Save scores**. MMIT shows the score as a percentage and a recommendation: **Bid**, **Discuss** or **No-Bid**.
3. Click **Sign decision** to record the e-signed decision.

[Screenshot: the Bid / No-Bid scorecard with the score and recommendation]

## Shred an RFP

1. Open the opportunity and click the **RFP Shred** tab.
2. Under **Upload or Paste RFP / Amendment**, add the document.
3. Click **Shred Document**.
4. Review **Extracted Requirements**. **Uploaded Documents** lists what you added.

[Screenshot: the RFP Shred tab with extracted requirements]

## Work the compliance matrix

1. Click the **Compliance Matrix** tab.
2. Review each requirement and its response status, then click **Save**.
3. Add a requirement under **Add Requirement** if one is missing.
4. Export the matrix with **Export XLSX**, **Export CSV** or **Export JSON**.

## Price a proposal

1. Click the **Pricing & BOE** tab.
2. Add labor lines under **Add Labor Line** and other direct costs under **Add ODC**.
3. Read **Price Summary**, **Totals by Performance Period** and **Totals by CLIN**.
4. Export with **Export Price Volume (XLSX)**, **Export Labor (CSV)** or **Export BOE Report (CSV)**.
5. When the price is final, use **Approve & E-Sign Final Price** under **Executive Final Price Sign-Off**.

[Screenshot: the Pricing and BOE tab with the price summary]

## Review win/loss results

Open `/proposals/win-loss`. The page shows the **Executive Capture Scorecard**, the **Root-Cause Breakdown** and the **Debriefing Log**. Use **Record FAR 15.505 / 15.506 Debrief** to add a debrief, and **Export CSV** to download the log.

## Read proposal data through the API

A token with the `proposals:read` scope can read the proposals workspace: requirements, compliance matrix, outline, reviews and readiness. `{oid}` is the opportunity ID.

| Endpoint | Scope | What it does |
|---|---|---|
| `GET /api/v1/proposals/{oid}/requirements` | `proposals:read` | List proposal compliance matrix requirements |
| `GET /api/v1/proposals/{oid}/outline` | `proposals:read` | List proposal outline sections |
| `GET /api/v1/proposals/{oid}/reviews` | `proposals:read` | List color-team proposal reviews |
| `GET /api/v1/proposals/{oid}/readiness` | `proposals:read` | Proposal readiness and compliance gap rollup |
| `GET /api/v1/proposals/win-loss` | `proposals:read` | List win/loss and debrief records |
| `GET /api/v1/proposals/capture-roi-audit` | `proposals:read` | Bid/No-Bid gate scorecard, win rate and capture ROI |
| `GET /api/v1/opportunity-radar` | `proposals:read` | List federal and state/local opportunities with fit scores |

## GovCon tables and audits

GovCon data lives in its own tables, such as the opportunity pipeline (`bd_opps`) and the GovCon audit tables whose names start with `k_govcon_`. Several GovCon audits use `proposals:read`:

| Endpoint | Scope | What it does |
|---|---|---|
| `GET /api/v1/contracts/proposal-boe-pack` | `proposals:read` | Proposal and BOE evidence pack (JSON or Markdown) |
| `GET /api/v1/contracts/renewal-cliff` | `proposals:read` | Revenue at risk from contract cliffs, option deadlines and recompete alerts |
| `GET /api/v1/contracts/govcon-capture-gate-color-team-audit` | `proposals:read` | Capture gate reviews, price-to-win, teaming and color-team readiness |
| `GET /api/v1/contracts/teaming-oci-audit` | `proposals:read` | Teaming agreements, workshare limits and OCI audit |
| `GET /api/v1/contracts/subcontractor-audit` | `proposals:read` | Subcontractor flowdown and small-business goal audit |

Add `format=md` to the audits that support Markdown to get a Markdown report.
