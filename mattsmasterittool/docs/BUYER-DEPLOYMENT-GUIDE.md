# MMIT Buyer & Deployment Guide

**Applies to:** MMIT Public Beta (`0.65.0-beta.1`) · **License:** Apache-2.0 · **Architecture:** Self-hosted, offline-first

MMIT (Matt's Master IT Tool) is designed to scale from a five-minute single-node install for a small business or MSP all the way to a hardened, FIPS-capable, multi-tenant deployment for large enterprises, hyperscale engineering organizations, and US federal / defense contractors — using the exact same codebase, database schema, and REST API.

---

## 1. Choose Your Deployment Tier

| Dimension | Small Business / MSP | Mid-Market Enterprise | Large Enterprise / Defense / Federal |
|---|---|---|---|
| **Typical footprint** | 1–250 assets, 1–10 operators | 250–5,000 assets, multi-team IT & SecOps | 5,000+ assets, multi-tenant / segmented enclaves |
| **Time to first login** | ~5 minutes (`install-container.sh` or `install-windows.ps1`) | ~15 minutes (`install.sh` + Nginx TLS + OIDC SSO) | ~30–60 minutes (`install/hardened-install.sh` on Rocky/RHEL 9 FIPS) |
| **Database backend** | SQLite WAL (zero external dependencies) | SQLite WAL or SQLCipher encrypted-at-rest | PostgreSQL over TLS (`sslmode=verify-full`) or SQLCipher |
| **Authentication** | Local admin + built-in TOTP MFA / WebAuthn passkeys | OIDC / SAML SSO (Okta, Entra ID, Google) + break-glass admin | SSO + PIV/CAC smart-card mTLS proxy (`MMIT_MTLS_TRUST_PROXY`) + NIST 800-63B-4 session lock |
| **Cryptography** | TLS 1.3 via Nginx/Caddy, Fernet/AES vault | TLS 1.3, Ed25519 signed updates, hash-chained audit log | `MMIT_FIPS=1` runtime switch on FIPS-validated OS, `/compliance/crypto-inventory`, CycloneDX 1.5 SBOM |
| **Network posture** | Single VLAN or outbound-443 pull agents | Segmented management VLAN + outbound-443 agents | Air-gapped / offline-first (zero external CDNs, everything OFF by default) |
| **Key modules used** | Service Desk, CMDB, Agents, Patching, Certs, IPAM | + ITIL 4 Changes, Service Catalog, Network Config Backups, Cloud Posture, FinOps | + NIST 800-53 Rev 5 / OSCAL 1.2.3, CMMC/SPRS, STIG/OpenSCAP, POA&M, IRS Pub 1075 FTI mode, GovCon Capture/RFP/BOE |

---

## 2. US Federal & US Industry Standards Alignment

MMIT is built around US federal security guidance and US commercial industry standards (framework IDs and crosswalks only — no proprietary licensed control text is bundled):

| Standard / Guidance | How MMIT Supports It |
|---|---|
| **NIST SP 800-53 Rev 5 & OSCAL 1.2.3** | Native compliance workspace, control rollups, POA&M tracking, OSCAL JSON/diff export, and signed Auditor Evidence packs. |
| **NIST CSF 2.0 & CMMC 2.0 / SPRS** | Ready-made scorecards, SSP/evidence linkage, and time-bounded Auditor Assessment Windows with PBC checklists. |
| **FedRAMP Rev 5 & DoD IL4 / IL5** | Overlay mapping, strict tenant isolation, PII/CUI & Privacy Impact Assessment (PIA) register, and `MMIT_FIPS=1` crypto verification. |
| **DISA STIG & CIS Benchmarks** | Automated Linux (OpenSCAP), Windows (`secedit`/`auditpol`/`gpresult`), and network appliance STIG/config parsers; 0-Open DISA ASD STIG self-assessment CKLB included in `docs/security/`. |
| **NIST SP 800-63B-4** | Configurable password policy, WebAuthn/FIDO2 passkeys, TOTP MFA, concurrent-session controls, per-role idle lock, and break-glass local admin. |
| **IRS Publication 1075 (FTI)** | Per-tenant FTI mode enforcing strict audit visibility, safeguards posture, and tenant data boundaries. |
| **US Commercial & Healthcare / Payment** | Crosswalks for SOC 2, ISO/IEC 27001, HIPAA, and PCI-DSS 4.0 alongside ITIL 4 / ISO 20000-1 change and service management. |
| **Section 508 / WCAG 2.1 AA** | VPAT baseline in `docs/security/MMIT-VPAT-BASELINE.md` and automated `axe-core` accessibility verification. |
| **Software Supply Chain (EO 14028)** | Signed CycloneDX 1.5 SBOM, OpenVEX template, Ed25519-signed release manifests, pinned-key click-only updates, and CI Bandit/Semgrep/Trivy/pip-audit gates. |

---

## 3. Core Platform Pillars for Evaluation

1. **Unified CMDB & Real-Time Server Agents**
   - Outbound-443 pull agents (Linux, Windows, macOS) with pinned TLS, 1-click signed self-update, live CPU/RAM/disk/service telemetry, and polkit-scoped service actions.
   - Single-search CMDB linking hosts, network devices, IPAM/VLANs, software inventory, CVEs, certificates, contracts, and change history — plus read-only NetBox CMDB/IPAM sync.
   - Off-by-default **Agent Script Runner** (`/agent-scripts`, [security model](AGENT-SCRIPT-SECURITY.md)) with 20 built-in Linux/Windows IT troubleshooting & maintenance scripts, custom script authoring, SHA-256 pinning, and two-person approval.
   - **Vendor Ticket 1-Click Diagnostics** (`/cases/{cid}`) pulling bounded, secret-redacted tech-support bundles (PAN-OS, FortiGate, F5 BIG-IP, pfSense, Junos, IOS-XE, agents) and **DCIM Redfish / SSH / SNMP** rack power & thermal polling.
2. **1-Click End-to-End Certificate Lifecycle (Vendored ACR Core)**
   - Unified inventory, expiration alerting (`/certmon/expiring`), and 1-click full certificate rotation across internal CAs (Active Directory Certificate Services / internal PKI) and external CAs (Let's Encrypt ACME DNS-01 / ARI).
   - Covers management interfaces, web servers (IIS/Nginx), load-balancer VIPs (F5 BIG-IP), firewalls & IPsec gateways (PAN-OS/Panorama, FortiGate, Juniper vSRX, Cisco FTD/IOS-XE, pfSense, MikroTik, VyOS), and Kubernetes TLS Secrets.
3. **Business Operations, FinOps & GovCon Capture Suite**
   - Finance & TBM cost showback, license/renewal/EOL tracking, and multi-cloud posture (AWS, Azure / Azure Government, GCP).
   - Opportunity Radar & Watchlist (`/business/opportunity-radar`) with live USAspending.gov enrichment, BYO MCP connector (`/integrations/mcp`) for SAM.gov / capture feeds, RFP Shred & Compliance Matrix, Content Library, and E-05 Labor Pricing / BOE with live GSA CALC+ v3 ceiling-rate benchmarking.
4. **Honest Verification & Assessor Readiness**
   - Every device driver, OS platform, and external API is tracked in [Testing & Verification Matrix](TESTING-MATRIX.md) with explicit **Live-tested** vs. **Simulated** vs. **Inferred** status.
   - Complete assessor documentation lives in [docs/security/](security/) (Architecture, Data Flow, PPSM, OWASP ASVS L2, VPAT, and ASD STIG CKLB).

---

## 4. Recommended Pilot Rollout (30-Day Path)

1. **Week 1 — Stand up & connect read-only sources:** Deploy with `install/server/install.sh` or `install/container/install-container.sh`, run **Admin → First-run checklist**, enable read-only device discovery and deploy the outbound-443 agent to a pilot Linux and Windows server.
2. **Week 2 — Certificates & Compliance baseline:** Run certificate discovery, execute a 1-click test rotation on a non-production web or firewall target, and generate your first NIST 800-53 / CIS / STIG posture baseline.
3. **Week 3 — Service Desk, Change & Integrations:** Connect SSO (Okta/OIDC), enable opt-in Jira/PagerDuty/Slack/Teams or ServiceNow integration, and wire approval-gated Service Catalog workflows.
4. **Week 4 — Hardening & Executive Sign-Off:** Switch to `install/hardened-install.sh` (or PostgreSQL over TLS + `MMIT_FIPS=1`), export an Auditor Evidence ZIP and Quarterly Board Pack (`/exec/board-pack`), and review `docs/FIREWALL-PORTS.md` with network security.
