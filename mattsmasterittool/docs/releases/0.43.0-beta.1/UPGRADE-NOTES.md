# Upgrade notes for MMIT 0.43.0-beta.1 (Public Beta)

For users upgrading from 0.42.0-beta.1. Follow `docs/UPGRADING.md` for the upgrade itself. Database changes are additive and idempotent.

## 1. Service Catalog automated fulfillment (off by default)

- Existing Service Catalog items continue to work as before. Automated fulfillment handlers only run for items explicitly enabled by an administrator and only after the linked Change reaches `Approved`.
- Account / Access requests now open a Change (`needs_change=1`) so they pass through the full ITIL 4 / ISO 20000-1 approval chain (including ISSO approval and no self-approval).
- Controller-managed firewalls require a linked controller (Panorama, FortiManager, or FMC) for automated rule pushes; MMIT will never push directly to a controller-managed firewall.

## 2. Targeted Write API & webhooks (off by default)

- Per-tenant write API toggles and outbound/inbound webhooks are disabled by default until enabled by an administrator.
- Outbound webhook delivery validates and pins the destination IP to prevent DNS rebinding and blocks loopback/link-local/private metadata addresses.

## 3. ISSO Home & Auditor export

- ISSO-only accounts see the streamlined compliance snapshot on Home with operations widgets hidden; administrators and multi-role staff keep their existing views.
- ISSO and Auditor roles gain the one-click Auditor Compliance ZIP/PDF export from the Compliance hub.

## 4. FIPS

- No FIPS behavior changed in this release. FIPS items: tested on Rocky 9 FIPS; Rocky 10 untested.
