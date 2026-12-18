# MMIT 0.43.0-beta.1 release notes (Public Beta)

MMIT is a public BETA. It works fully offline and bundles no licensed content. Everything below is beta unless it says otherwise.

This release follows 0.42.0-beta.1. Upgrade notes: `mattsmasterittool/docs/releases/0.43.0-beta.1/UPGRADE-NOTES.md`. Testing matrix: `mattsmasterittool/docs/test-cases/release-0.43.0-beta.1.md`. Full list: `mattsmasterittool/CHANGELOG.md`.

## Highlights

- **Service Catalog ("Request something") with automated fulfillment (beta):**
  - **Auto vs Manual badges and per-tenant controls:** every catalog item shows whether fulfillment is Automated or Manual, and administrators can enable or hide individual items per tenant.
  - **ITIL 4 / ISO 20000-1 four-party approval chain:** change-backed requests enforce engineering group technical review, device/CI owner approval (auto-added when the target asset owner differs), ISSO approval on Medium/High changes and all security-sensitive requests (Firewall Rules, Certificates, DNS Changes, Account/Access), customer approval for customer-impacting assets, CAB/ECAB for High/Emergency changes, and a strict no-self-approval separation-of-duties rule. Nothing executes before `Approved`.
  - **Standalone vs Controller-managed firewall guardrail:** firewalls track whether they are standalone or managed by a controller (Panorama Device Group, FortiManager ADOM, or FMC policy package). Controller-managed firewalls never receive direct pushes from MMIT — requests route through the linked controller when connected, or fall back cleanly to Manual with a notice pointing to the controller.
  - **Network fulfillment handlers (mocked/unit-tested):** Firewall Rule Requests (PAN-OS/Panorama, FortiGate/FortiManager, pfSense, Junos SRX), Switch Port Changes (Cisco IOS-XE, Cisco Meraki, Juniper Mist), and F5 BIG-IP Load Balancer VIPs, with strict input validation, exact change previews, and secret-free logs.
  - **Server, Account/Access, Certificate, and DNS fulfillment handlers:**
    - **DNS Change Request:** tenant-scoped verified zone dropdown, strict record and TTL validation across seven record types, optional Forward + Reverse (PTR) preview, and post-approval adapters for AWS Route 53 (live-verified create/verify/delete), Cloudflare, and Internal DNS.
    - **New Certificate Request:** strict CN/SAN/key-type/validity validation, Internal CA issuance with auto-registration into **Expiring soon**, plus provider adapters for PQC CA over WinRM HTTPS (5986, zero software installed on the CA) and Public ACME DNS-01.
    - **Account / Access:** tenant-scoped role grants and SCIM hook gated by the full ISSO change-approval chain (blocks self-escalation and role downgrade).
    - **Server / OS Actions:** allowlisted Linux and Windows operational actions over existing SSH/WinRM paths (New Server VM, Database, and App Build/Deploy remain Manual).
- **Auditor Compliance ZIP/PDF export (beta):** one-click export of a self-contained compliance evidence package (control status, findings, masked artifacts, exceptions, and PDF summary) for ISSO and Auditor roles.
- **Three-click ISSO Home & menu cleanup (beta):** ISSO-only users land on a focused compliance snapshot driven by `cstatus` counts with operations widgets hidden and Security & Compliance expanded by default, reaching a failing control and its inline masked proof in three clicks.
- **API token-use audit report (beta):** per-token activity view on Admin > API keys, CSV export, and paged `GET /api/v1/audit/tokens`.
- **Targeted Write API & HMAC webhooks (beta):** opt-in per-tenant write endpoints for tickets, changes, assets, and findings, signed outbound webhook delivery pinned to the validated IP (DNS-rebinding protection), HMAC-verified inbound webhook receiver (`POST /api/v1/events/inbound`), and maintenance-window timezone labels.
- **Device sources (read-only, sandbox-tested):** Cisco Catalyst Center, Cisco Meraki, Cisco SD-WAN (vManage), and Juniper Mist remain read-only and off by default (tested against vendor sandboxes).

## FIPS mode (beta)

- FIPS items: **tested on Rocky 9 FIPS; Rocky 10 untested**.

## Held from this release

- Held from this public beta: WebAuthn / passkeys, the Cisco IOS XE (Catalyst 8000V) connector, and the pfSense IPsec real-status check.

## Verify your download

```bash
tar -xzf mattsmasterittool-0.43.0-beta.1.tar.gz
sha256sum -c --ignore-missing SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS
python3 mattsmasterittool-0.43.0-beta.1/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig
```
