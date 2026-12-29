# Crosswalks

Crosswalks map requirements from one framework to NIST SP 800-53 Rev 5 controls. MMIT ships SOC 2, ISO 27001, HIPAA and PCI-DSS 4.0 crosswalks. MMIT stores and shows control and requirement IDs and mappings only. **MMIT ships no licensed standard text.** If your organization has a license, you can import your own requirement descriptions, and they are stored only for your organization.

## Open a crosswalk

1. Open **Security & Compliance > Controls**, then **Framework crosswalks** (`/compliance/crosswalks`). The page is titled **Compliance Framework Crosswalks**.
2. Each crosswalk shows **Enabled** or **Disabled**.
3. Click **Open controls** to see one crosswalk.

[Screenshot: the Compliance Framework Crosswalks page with enabled and disabled badges]

## Read the controls

The detail page lists each requirement with **ID**, **Domain**, **Functional Area**, **NIST 800-53 Mapping**, **Status** and **Evidence / Attestation**. Filter by status: **All**, **Satisfied**, **Partial**, **Not satisfied** or **Manual needed**.

Requirements that have no technical proof show **Manual needed**. You can upload evidence and record an attestation with **Save attestation**.

[Screenshot: a crosswalk detail page with requirement IDs and NIST 800-53 mappings]

## Turn a crosswalk on or off

Only an admin or ISSO for the organization can do this.

1. On `/compliance/crosswalks`, find the crosswalk.
2. Click **Enable for org** or **Disable**.
3. The badge changes to **Enabled** or **Disabled**. The change is written to the audit log.

## Export a crosswalk

On the detail page, click **Export CSV** or **Export JSON**.

Through the API, use `GET /api/v1/compliance/crosswalks` to list crosswalks and `GET /api/v1/compliance/crosswalks/{key}` to evaluate one. Both need the `compliance:read` scope.
