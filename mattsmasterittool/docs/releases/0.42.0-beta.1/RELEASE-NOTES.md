# MMIT 0.42.0-beta.1 release notes (Public Beta)

MMIT is a public BETA. It works fully offline and bundles no licensed content. Everything below is beta unless it says otherwise.

This release follows 0.41.0-beta.1. Upgrade notes: [UPGRADE-NOTES.md](UPGRADE-NOTES.md). Testing matrix: [docs/test-cases/release-0.42.0-beta.1.md](../../test-cases/release-0.42.0-beta.1.md). Full list: [CHANGELOG.md](../../../CHANGELOG.md).

## Highlights

- **Six-tab Compliance hub and merged Vulnerabilities page.** Compliance is now organized into one six-tab hub (Overview, Findings, Devices, Controls, Exceptions & POA&M, Scans & imports) with an **Export auditor package** action for ISSO and Auditor roles and clean redirects from older URLs. Overview counts come from the same deterministic status rule (`cstatus`, evidence included) as the status cards. Vulnerabilities and CVE posture are merged into one Vulnerabilities page with tabs. Each asset has a Compliance tab showing inline masked proof and per-control artifacts.
- **One-minute ISSO Compliance workflow (automated browser test).** Verified end-to-end in a browser: an ISSO reaches a failing STIG control and its inline masked config proof on a device in 4 plain-English clicks from Home, with zero internal IDs on any visited screen.
- **Compliance status rule, control cards, owners and exceptions.** One deterministic status rule (`cstatus`) drives control and device status across the hub, with finding-to-control mapping, an owner column with bulk assignment, auditor control cards, and review-date enforcement on approved exceptions (undated approved exceptions read Needs review; new exceptions default to one year).
- **Four read-only Device sources (sandbox-tested).** Admin > Connections > Device sources adds read-only cards for **Cisco Catalyst Center**, **Cisco Meraki**, **Cisco SD-WAN (vManage)**, and **Juniper Mist** (listed alphabetically, and added to About > Supported devices). All four sync devices into the existing per-customer asset list over HTTPS with encrypted credentials, CSRF, RBAC, tenant isolation, SSRF and TLS checks; Cisco SD-WAN and Juniper Mist certificates also feed Expiring soon. Each connector was tested offline and against its free vendor sandbox (labeled sandbox in the testing matrix).
- **Certificate Expiring soon view and unapproved config change alerts.** Dedicated Expiring soon certificate view plus scheduled backup-to-backup config change checks (`CONFIG_UNAPPROVED_CHANGE`, matched by content hash so reused backup IDs never hide an alert) replacing the legacy config-drift alert.
- **REST API v1 read scopes, CMDB asset sync and security audit.** OpenAPI 1.5.0 with per-area read scopes (`certs:read`, `configs:read`, `compliance:read`, `inventory:read`, `software:read`, `reports:read`, `pii:read`), explicit per-scope field allow-lists, consistent paging (100 default, 1,000 max) across all 24 paged routes, masked report reads, opt-in `pii:read` grant (not auto-granted on upgrade), API key rotation overlap (0–7 days, default 24h), signed-in OpenAPI access, per-key `Idempotency-Key` isolation, tenant-scoped `/api/v1/audit`, and CMDB asset sync (`GET /api/v1/assets` with `changed_since`, retired tombstones, and MAC lookup).
- **Auth/RBAC and redaction hardening.** Fail-closed module-lock enforcement even if user enrichment raises an error, and config redaction now also masks `wpa_passphrase=`, `wpa_psk=`, and `psk=` lines.

## Not in this public release

These are held for a later release: WebAuthn / passkey sign-in, the Cisco IOS XE (Catalyst 8000V) read-only connector, and the pfSense IPsec real-status check. Cisco IOS / IOS XE devices are still supported through the generic read-only SSH path shown on About > Supported devices.

## FIPS

No FIPS behavior changed in this release. FIPS items: tested on Rocky 9 FIPS; Rocky 10 untested.
