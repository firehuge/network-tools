# MMIT Ports, Protocols, and Services Matrix (PPSM)

**Applies to:** Matt's Master IT Tool (MMIT) Public Beta (`0.68.0-beta.1`)  
**Deployment model:** Offline-first self-hosted web application and API. No telemetry, no phone-home, no required external cloud dependency.

## 1. Inbound Services (Listening on MMIT Host)

| Service | Protocol / Port | Default Bind | Auth & Encryption | Purpose & Notes |
|---|---|---|---|---|
| MMIT Web UI & REST API (`/api/v1/*`) | TCP 8000 (app) behind TCP 443 (TLS 1.3 reverse proxy) | `127.0.0.1:8000` (behind reverse proxy) | TLS 1.3 at proxy; session cookie (`HttpOnly`, `SameSite=Lax`, `Secure`) + MFA or scoped Bearer API key (`mmit_...`) | Primary operator UI, Customer Portal, Auditor View, and REST API |
| Native SNMP Trap Receiver (optional, off by default) | UDP 1162 (configurable) | Disabled unless enabled | SNMPv3 authPriv preferred (SNMPv2c optional for legacy gear) | Receives traps for alert ingestion (`app/p4/snmptrap.py`) |
| Native Syslog Listener (optional, off by default) | UDP/TCP 5514 (configurable) | Disabled unless enabled | Network-segmented lab/LAN listener | Receives device syslog events |
| Inbound Event Webhooks | HTTPS 443 (`POST /api/v1/events/inbound`) | Via reverse proxy | Mandatory HMAC-SHA256 signature + timestamp anti-replay | Ingests signed alerts from external monitoring tools |
| Optional Inbound MMIT MCP Server (off by default) | HTTPS 443 (`GET`/`POST /api/v1/mcp`) | Via reverse proxy (`enabled=0` per org) | SHA-256-hashed revocable bearer token; read-only by default; full audit log | Exposes 6 allowlisted read-only tools for external AI/analytics clients |

## 2. Outbound Connections (Initiated by MMIT Only When Configured)

| Target Category | Protocol / Port | Encryption / Auth | Purpose & Notes |
|---|---|---|---|
| Linux / Network Device SSH (RHEL, Rocky, Ubuntu, Cisco IOS-XE, Junos, FortiGate, PAN-OS, pfSense, MikroTik, VyOS, F5) | TCP 22 | SSHv2 (FIPS-compatible ciphers in FIPS mode); key or vault-encrypted password | Read-only compliance collection, config backup, and approval-gated Service Catalog actions |
| Windows WinRM / PQC CA Adapter | TCP 5986 (HTTPS) | TLS + Kerberos/NTLM/Basic (vault-encrypted) | Windows compliance collection and approval-gated internal CA certificate issuance |
| Network / Security Appliance REST APIs (PAN-OS, FortiGate, F5 BIG-IP, Cisco FTD, pfSense) | TCP 443 (HTTPS) | TLS + API key / token (vault-encrypted) | Inventory, compliance evidence, certificate/config monitoring |
| Optional External Integrations (ServiceNow, NetBox, Jira Cloud, PagerDuty, CrowdStrike Falcon, Ansible, AWS/Azure/GCP, Slack/Teams, Itential, Route 53, Cloudflare, ACME) | TCP 443 (HTTPS) | TLS + scoped API token / IAM / ACME (vault-encrypted) | Disabled unless explicitly configured by an administrator (`B-16`) |
| Optional Outbound BYO MCP Servers & GovCon Feeds (SAM.gov, USAspending, GSA CALC+, SLED/MCP endpoints) | TCP 443 (HTTPS) | TLS + optional vault-encrypted bearer/API key; strict SSRF protection | Disabled by default (`enabled=0`); Streamable-HTTP JSON-RPC 2.0 MCP client and Opportunity Radar intake |
| Outbound Webhooks & Scheduled Report Webhooks | TCP 443 (HTTPS only) | TLS + HMAC-SHA256; strict SSRF defense (`follow_redirects=False`, private/metadata IP block, pinned-IP delivery with SNI) | Event notifications and scheduled report delivery |
| Update Check (manual operator click only) | TCP 443 (HTTPS) | TLS + Ed25519 signature verification (`release.json` + `.sig`) | Verifies signed public releases on `github.com/firehuge/network-tools` only when triggered |

## 3. Data Storage & Cryptography Summary

- **Secrets at rest:** Encrypted with FIPS-approved **AES-256-GCM** via `keyring.json` (mode `0600`, rotatable via Admin > Crypto & keys, excluded from self-backups).
- **Database:** Local SQLite (`mmit.db`); host full-disk encryption (LUKS/`dm-crypt`) inspected automatically via `/settings/security` and `GET /api/v1/security/encryption-at-rest`.
- **Audit logs:** Append-only hash-chained audit trail with 7-year retention floor for FTI tenants.
