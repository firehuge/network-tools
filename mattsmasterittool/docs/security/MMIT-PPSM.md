# MMIT Ports, Protocols, and Services Matrix (PPSM)

**Applies to:** Matt's Master IT Tool (MMIT) Public Beta (`0.53.0-beta.1`+)  
**Deployment model:** Offline-first self-hosted web application and API. No telemetry, no phone-home, no required external cloud dependency.

## 1. Inbound Services (Listening on MMIT Host)

| Service | Protocol / Port | Default Bind | Auth & Encryption | Purpose & Notes |
|---|---|---|---|---|
| MMIT Web UI & REST API (`/api/v1/*`) | TCP 8000 (app) behind TCP 443 (TLS 1.3 reverse proxy) | `127.0.0.1:8000` (behind reverse proxy) | TLS 1.3 at proxy; session cookie (`HttpOnly`, `SameSite=Lax`, `Secure`) + MFA or scoped Bearer API key (`mmit_...`) | Primary operator UI, Customer Portal, Auditor View, and REST API |
| Native SNMP Trap Receiver (optional, off by default) | UDP 1162 (configurable) | Disabled unless enabled | SNMPv3 authPriv preferred (SNMPv2c optional for legacy gear) | Receives traps for alert ingestion (`app/p4/snmptrap.py`) |
| Native Syslog Listener (optional, off by default) | UDP/TCP 5514 (configurable) | Disabled unless enabled | Network-segmented lab/LAN listener | Receives device syslog events |
| MMIT Outbound-Only Agents (B-91 Host Firewall, B-92 Telemetry Suite, B-94 Service Restarter, B-96 Container & Kubernetes DaemonSet/Sidecar) | HTTPS TCP 443 (or custom proxy port 8443) | Via reverse proxy | Per-agent token (`X-Agent-Token`) + HMAC-SHA256 signed desired-state / restart jobs | Endpoints and container nodes/pods initiate outbound HTTPS only (zero inbound ports); B-93 Exposure Cross-Check and B-95 Application Path Tracing are read-only offline correlation (zero network ports) |
| Inbound Event Webhooks | HTTPS 443 (`POST /api/v1/events/inbound`) | Via reverse proxy | Mandatory HMAC-SHA256 signature + timestamp anti-replay | Ingests signed alerts from external monitoring tools |

## 2. Outbound Connections (Initiated by MMIT Only When Configured)

| Target Category | Protocol / Port | Encryption / Auth | Purpose & Notes |
|---|---|---|---|
| Linux / Network Device SSH & NETCONF (RHEL, Rocky, Ubuntu, Cisco IOS-XE, Junos, FortiGate, PAN-OS, pfSense, MikroTik, VyOS, F5) | TCP 22 (SSH), TCP 830 (Junos/IOS-XE NETCONF) | SSHv2 (FIPS-compatible ciphers in FIPS mode); key or vault-encrypted password | Read-only compliance collection, config backup, and approval-gated Service Catalog actions |
| Windows WinRM / PQC CA Adapter | TCP 5986 (HTTPS) | TLS + Kerberos/NTLM/Basic (vault-encrypted) | Windows compliance collection and approval-gated internal CA certificate issuance |
| Network / Security Appliance REST APIs (PAN-OS, FortiGate, F5 BIG-IP, Cisco FTD, pfSense) | TCP 443 (HTTPS) | TLS + API key / token (vault-encrypted) | Inventory, compliance evidence, certificate/config monitoring |
| Optional External Integrations (ACME, AWS, Cloudflare, Jira, Microsoft Teams, NetBox, PagerDuty, Route 53, ServiceNow, Slack) | TCP 443 (HTTPS) | TLS + vault-encrypted API token / webhook URL / HMAC-SHA256 / IAM / ACME | Off by default; SSRF-guarded (`https://` only, private/link-local/metadata IPs blocked unless admin policy allows) |
| Outbound Webhooks & Scheduled Report Webhooks | TCP 443 (HTTPS only) | TLS + HMAC-SHA256; strict SSRF defense (`follow_redirects=False`, private/metadata IP block, pinned-IP delivery with SNI) | Event notifications and scheduled report delivery |
| AI Compliance Evaluator (optional, B-23, off by default) | TCP 11434 (loopback Ollama) or TCP 443 (HTTPS BYO LLM) | Loopback only for local Ollama; TLS + vault-encrypted API key + SSRF defense + pre-egress redaction for BYO endpoint | Admin kill-switch gated compliance evaluation (`/api/v1/ai/*`); disabled by default |
| GSA CALC+ Rate Benchmarking (optional, E-05, user-initiated only) | TCP 443 (HTTPS) | TLS + SSRF defense (`calc.gsa.gov`); never auto-polled in the background | Labor category rate benchmarking for Pricing & BOE (off by default until user clicks Fetch) |
| Market & Competitor Intelligence (optional, user-initiated only) | TCP 443 (HTTPS) | TLS (no key for `api.usaspending.gov`; optional user-supplied API key for `api.sam.gov`); never auto-polled in the background | Recompete Radar, Agency Spend & Entity Profiles (off by default until user clicks Fetch) |
| Update Check (manual operator click only) | TCP 443 (HTTPS) | TLS + Ed25519 signature verification (`release.json` + `.sig`) | Verifies signed public releases on `github.com/firehuge/network-tools` only when triggered |

## 3. Data Storage & Cryptography Summary

- **Secrets at rest:** Encrypted with FIPS-approved **AES-256-GCM** via `keyring.json` (mode `0600`, rotatable via Admin > Crypto & keys, excluded from self-backups).
- **Database:** Local SQLite (`mmit.db`); host full-disk encryption (LUKS/`dm-crypt`) inspected automatically via `/settings/security` and `GET /api/v1/security/encryption-at-rest`.
- **Audit logs:** Append-only hash-chained audit trail with 7-year retention floor for FTI tenants.
