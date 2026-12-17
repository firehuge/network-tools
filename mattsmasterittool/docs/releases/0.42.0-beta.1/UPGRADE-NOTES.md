# Upgrade notes for MMIT 0.42.0-beta.1 (Public Beta)

For users upgrading from 0.41.0-beta.1. Follow `docs/UPGRADING.md` for the upgrade itself. Database changes are additive and idempotent.

## 1. Compliance hub & Vulnerabilities navigation

- Compliance routes are consolidated under the six-tab Compliance hub (Overview, Findings, Devices, Controls, Exceptions & POA&M, Scans & imports), and Vulnerabilities + CVE posture are merged into one Vulnerabilities page with tabs. Older bookmarks redirect cleanly.
- Approved exceptions without a review date now read **Needs review** until a review date is set; new exceptions default to one year.

## 2. REST API v1 keys & scopes

- Existing API keys do **not** automatically receive `pii:read` on upgrade. An administrator can grant it per key from Admin > API keys when needed.
- All 24 paged API list routes default to `limit=100` and cap at `limit=1000`.
- `/api/v1/openapi.json` now requires a signed-in staff session or a valid API key.

## 3. Device sources (optional, off by default)

- Admin > Connections > Device sources holds read-only cards for Cisco Catalyst Center, Cisco Meraki, Cisco SD-WAN (vManage), and Juniper Mist. None run until configured by an administrator. Existing `/integrations/meraki` links redirect to Device sources.

## 4. FIPS

- No FIPS behavior changed in this release. FIPS items: tested on Rocky 9 FIPS; Rocky 10 untested.
