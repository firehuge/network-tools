# MMIT Enterprise & GovCon Competitive Battlecard

**Product:** Matt's Master IT Tool (MMIT) · **Release Line:** `1.0.0-beta.1` (Public Beta) · **License:** Apache-2.0 (Self-Hosted, Offline-First)

---

## 1. Why High-Velocity Enterprises & Federal Primes Consolidate onto MMIT

Legacy enterprise IT, security, and GovCon stacks are built by stitching together **10 to 14 single-purpose SaaS subscriptions** — each with its own per-seat or per-node tax, separate database, cloud telemetry lock-in, and annual renewal uplift.

MMIT replaces that stack with **one self-hosted, offline-first web platform** (`265+` versioned `/api/v1/*` REST endpoints, SQLite or PostgreSQL, `MMIT_FIPS=1`, zero external CDNs) backed by outbound-443 Linux/Windows agents and agentless multi-vendor network/firewall collectors.

| Capability Domain | Typical Legacy Stack Replaced | MMIT Built-In Module & Live Proof | Buyer Advantage |
|---|---|---|---|
| **ITSM, CMDB & CAB Change Control** | ServiceNow ITSM/CMDB, Jira Service Management | Service Desk, CMDB, Blast-Radius Dependency Graph, ITIL CAB Approvals (`/tickets`, `/assets`, `/changes`) | Zero per-fulfiller seat tax; changes link directly to live firewall diffs and asset CVEs. |
| **Endpoint Patching, Telemetry & Scripts** | SCCM / Intune / Ansible / BigFix | Agent 2.5.0 (Linux + Windows), Top-20 IT Script Runner + custom HMAC-signed scripts, live `endoflife.date` Fleet EOL Radar (`/assets/eol-radar`) | Single outbound-443 agent; SHA-256 pinned scripts with two-person approval ([Security Model](AGENT-SCRIPT-SECURITY.md)). |
| **SBOM & Exploit-Prioritized Vulnerability Mgmt** | Tenable / Qualys / Wiz / Snyk | Agent 2.5.0 CycloneDX SBOM + live **OSV.dev** + **FIRST.org EPSS** + **CISA KEV** prioritization (`/sbom`, `/api/v1/sbom/agent-osv`) | Cuts alert fatigue by ranking CVEs by live exploitation (KEV) and exploit probability (EPSS), not raw CVSS noise. |
| **Multi-Vendor Firewall & Zero-Trust Hygiene** | Tufin / AlgoSec / FireMon | 8-vendor firewall rule/NAT/object hygiene, pre-flight Policy Diff, **Zero-Trust NIST/PCI/STIG/CIS Scorecard**, 1-click Remediation Plans (`/network`) | Works across PAN-OS, FortiGate, Cisco IOS-XE/FTD/ASA, F5 BIG-IP, pfSense, MikroTik, VyOS, and Juniper without per-firewall licensing. |
| **External Attack Surface & Crypto Posture** | SecurityScorecard / BitSight / Qualys SSL | Zero-key **Cloudflare DoH Domain & Email Posture** (DNSSEC/CAA/MX/SPF/DMARC/MTA-STS + **CISA BOD 18-01**), **NIST SP 800-52 Rev 2 TLS Grader**, **OWASP HTTP Headers Auditor** (`/network/intel`) | Instant, SQLite-cached grading with zero third-party SaaS fees; self-verified `100/A` on MMIT's own demo server. |
| **Certificate & PKI Auto-Renewal** | Venafi / Keyfactor / DigiCert CertCentral | CSR-only AD CS JEA + Let's Encrypt DNS-01 rotation with live TLS SHA-256 verification and atomic rollback ([Security Model](CERT-ROTATION-SECURITY.md)) | Eliminates surprise cert outages across F5 VIPs, firewalls, and web servers with no private keys leaving the target host. |
| **GRC, ATO, OSCAL & Auditor Evidence** | Vanta / Drata / ServiceNow IRM / Archer | NIST 800-53 Rev 5, OSCAL 1.2.3 import/diff/export, DISA STIG/CKLB, CMMC, POA&M, ConMon SLA, and 1-click Auditor Evidence Bundles (`/compliance`) | Built for air-gapped and federal ATO packages (`MMIT_FIPS=1`, IRS Pub 1075 FTI mode, Section 508 VPAT). |
| **GovCon Capture-to-Delivery & Pricing** | Deltek Costpoint/GovWin + Unanet + SharePoint | Opportunity Radar (live **SAM.gov**, **USAspending.gov v2**, **Grants.gov**, **Federal Register**), Gate 0–4 Capture, Section L/M RFP Shredder, Color Teams, DCAA Indirect-Rate BOEs + live **GSA CALC+ v3**, Contracts/CLINs, **ANSI/EIA-748 EVM**, **30/60/90 Transition-In**, DCAA Timekeeping (`/proposals`, `/contracts`) | Connects BD, Pricing, Contracts, and IT Delivery in one database — no more broken Excel BOEs or missed transition milestones. |
| **Executive FinOps & ROI Justification** | Apptio / CloudHealth / custom BI decks | Executive Readiness Posture API (`/api/v1/executive/posture`), Board Packs, **14-Tool Consolidation ROI/TCO Calculator** (`/exec/roi`, CFO CSV export) | Lets CIOs/CFOs model 3-year SaaS consolidation savings live in a 5-minute executive review ([ROI Pitch](ENTERPRISE-ROI-PITCH.md)). |

---

## 2. Answering the Top 5 Executive & Security Objections

1. **"Is this actually tested on real systems, or just mock data?"**
   - Every integration is transparently graded in [`docs/TESTING-MATRIX.md`](TESTING-MATRIX.md) as **Live-tested (real device / lab)**, **Live-tested (public / dev API)**, **Simulated**, or **Inferred**. Over 20 public/developer APIs and real Linux, Windows Server 2025, AD CS, and multi-vendor firewall targets are verified and documented with exact dates and security controls.
2. **"Can we run this air-gapped or inside a restricted federal/defense enclave?"**
   - Yes. MMIT is **100% offline-first** (zero external CDNs, local CSS/JS/assets, strict CSP). All external intel feeds (OSV.dev, FIRST.org EPSS, `endoflife.date`, USAspending.gov, GSA CALC+ v3, Cloudflare DoH) are strictly opt-in, HTTPS-only, allow-listed, streaming-capped, and SQLite-cached. See [`docs/FIREWALL-PORTS.md`](FIREWALL-PORTS.md) and [`docs/FIPS-MODE.md`](FIPS-MODE.md).
3. **"How do we trust an open-source tool with certificates and remote scripts?"**
   - High-privilege features enforce defense-in-depth by design: CSR-only AD CS JEA + live TLS SHA-256 rollback ([`docs/CERT-ROTATION-SECURITY.md`](CERT-ROTATION-SECURITY.md)), dual opt-in + SHA-256 pinning + HMAC signing + two-person approval for remote scripts ([`docs/AGENT-SCRIPT-SECURITY.md`](AGENT-SCRIPT-SECURITY.md)), Ed25519-signed release manifests, and automated Bandit/Semgrep/Trivy/pip-audit CI gates.
4. **"What does this save us compared to our current SaaS renewals?"**
   - Open `/exec/roi` (or [`docs/ENTERPRISE-ROI-PITCH.md`](ENTERPRISE-ROI-PITCH.md)) during the meeting, pick the closest buyer archetype (**SMB / MSP**, **Mid-Market Enterprise**, or **Federal / Defense Prime**), adjust seat/node counts, and export the 3-year TCO comparison CSV directly for Finance.
5. **"Is it production-ready right now?"**
   - MMIT is explicitly labeled **Public Beta (`0.79.0-beta.1`)** so buyers get honest engineering transparency. The recommended path is a zero-risk **30-day isolated lab pilot** ([`docs/BUYER-DEPLOYMENT-GUIDE.md`](BUYER-DEPLOYMENT-GUIDE.md)) starting with read-only collectors and non-production agents.

## New Competitive Differentiators (`0.80`–`0.87`)

- **Regulatory & Market Intelligence (`0.80`–`0.81`):** Live zero-key eCFR Title 48 (FAR/DFARS) & Title 32 (CMMC/DoD) tracker, live Federal Register FAR/DFARS/CMMC rule-change watch, SEC EDGAR 10-K/8-K competitor dossiers, USAspending toptier agency budgets, and US Treasury Fiscal Data FX rates.
- **Proposal, Pricing & Audit Automation (`0.81`–`0.87`):** 1-click Red-Team/DCAA Proposal & BOE Evidence Pack Exporter, Contract-Cliff & Renewal Risk Radar, Unified CISO/CFO/Capture Executive Scorecard (A–F board brief), DCMA CPSR Subcontractor Flowdown & FAR 52.219-9 Small-Business Goal Audit, DCAA Provisional Indirect Rate / EIA-748 EVM Variance / FAR 52.232-22 75% CLIN Funding Auditor, FAR 15.305 Past Performance & CPARS Narrative Generator, Vendor Ticket Diagnostics & SLA Escalation Matrix, and Teaming Agreement / FAR 52.219-14 Workshare / FAR 9.5 OCI Auditor.
- **Cyber, Network & Server Compliance (`0.80`–`0.86`):** Live NIST SP 800-53 Rev 5 LOW/MODERATE/HIGH OSCAL baselines, automated CMMC L2/FedRAMP SSP & POA&M Evidence Packs, Red Hat/Ubuntu/GHSA Linux advisories, NIST NVD v2 + CISA ICS-CERT Patch-SLA tracker, NIST CP-9/CP-10 Backup Restore-Test RTO verifier, 7-provider Cloud/SaaS + Feodo C2 EDLs, Zero-Trust Segmentation Auditor, VPN/IPsec FIPS 140-3 Crypto Auditor, Multi-Vendor NAT/BOD 23-02 Exposure Auditor, and Unused Object Hygiene Auditor.

### Release `0.88`–`0.90` Enterprise & GovCon Milestones
- **Enterprise Bid/No-Bid Gate & B&P Capture ROI (`0.88`):** `GET /api/v1/proposals/capture-roi-audit` tracks win rate (count & dollars), B&P ROI multiple, FAR 15.506 PTW variance, top loss reasons, and >=$1M Bid/No-Bid gate gaps.
- **GWAC/IDIQ/GSA Vehicle Ceiling & Enterprise TCO/ROI Proof-Pack (`0.90`):** `GET /api/v1/contracts/vehicle-ceiling-audit` monitors ceiling burn & 90-day option windows; `GET /api/v1/exec/enterprise-tco-pack` quantifies 6-category point-tool consolidation savings backed by live instance inventory.
- **Full-Stack Security & Infrastructure Auditors (`0.86`–`0.89`):** Multi-Vendor Firewall HA/DR (NIST SP 800-34), Firewall SIEM/Logging (OMB M-21-31), PKI/TLS Lifecycle (NIST SP 800-52r2 / CA/B 47-day / PQC ML-DSA), Container Supply-Chain Compliance (NIST SP 800-190), CISO Network Scorecard, and Zero-Trust SSH Identity Audit.
- **1-Click Executive Buyer & Audit Readiness Dossier (`0.90`):** `GET /api/v1/exec/buyer-readiness-dossier` compiles GovCon, Capture ROI, Vehicle Ceilings, Teaming/OCI, and Enterprise TCO into a single C-suite JSON/Markdown proof-pack.

### Release `0.91`–`0.95` Enterprise Operations & Board Governance Milestones
- **Contract Transition-In/Out & FAR/DFARS Flowdowns (`0.91`):** `GET /api/v1/contracts/transition-clause-audit` tracks overdue transition milestones, missing completion evidence, and mandatory subcontractor cyber flowdowns.
- **RFP Section L/M Compliance Matrix & GAO Protest Risk (`0.93`):** `GET /api/v1/proposals/compliance-matrix-audit` catches incomplete mandatory requirements, unassigned owners, and $0 BOE pricing lines prior to submission.
- **DCAA Monthly Burn & FAR 52.232-22 Runway Forecaster (`0.94`):** `GET /api/v1/contracts/burn-runway-forecast` computes exact months of funding runway and 75%/60-day CO Limitation-of-Funds triggers.
- **Unified Board Risk Register (`0.95`):** `GET /api/v1/exec/board-risk-register` aggregates CRITICAL/HIGH/MEDIUM risks across 6 GovCon & enterprise domains into a single board-ready JSON/Markdown action brief.

### Release `0.96`–`1.0.0-beta.1` Go-Live Certification Milestones
- **DFARS 252.245-7003 GFP/CAP Accountability, IUID & DCMA PMSA Auditor (`0.96`/`0.98`):** `GET /api/v1/contracts/gfp-property-audit` checks Government-furnished and contractor-acquired property records, custodians, annual inventory, IUID marking, and open loss/theft/damage/destruction cases.
- **FAR 52.219-9 Small Business Subcontracting Plan & eSRS ISR/SSR Goals Auditor (`0.97`/`0.99`):** `GET /api/v1/contracts/small-business-plan-audit` compares SB/SDB/WOSB/HUBZone/SDVOSB actuals against plan goals, flags late eSRS reports, and estimates FAR 52.219-16 liquidated-damages exposure.
- **SCA Wage Determination, DCSA Clearance & Key Personnel Auditor (GovCon labor lane):** reviews FAR 52.222-41 Service Contract Act wage conformance, facility/personnel clearance status, and key-personnel commitment and substitution controls.
- **Network & Zero-Trust Edge Auditors (`0.95`–`0.99`):** Multi-Vendor SD-WAN, SASE & Cloud-Edge (`POST /api/v1/network/sdwan-edge/audit`), WAF, Reverse-Proxy & OWASP API Security (`POST /api/v1/network/waf-api/audit`, PCI-DSS 4.0 Req 6.4.2), ZTNA, GlobalProtect & Remote-Access VPN (`POST /api/v1/network/ztna-remote-access/audit`), and Multi-Cloud VPC, Security Group, NACL & NSG posture (`POST /api/v1/network/cloud-vpc-sg/audit`).
- **Server & GRC Posture Auditors (`0.95`–`0.99`):** Cryptographic & Encryption-at-Rest / FIPS 140-3 posture (`GET /api/v1/sbom/crypto-posture-audit`), DR plans, exercises & RTO/RPO readiness (`GET /api/v1/compliance/dr-readiness-audit`), OS Hardening Baseline & attack surface (`GET /api/v1/sbom/os-hardening-baseline-audit`), and Access Review, Security Policy & CAPA governance (`GET /api/v1/compliance/access-review-policy-audit`).
- **`1.0.0-beta.1` Enterprise & GovCon Go-Live Certification Pack:** `GET /api/v1/exec/enterprise-certification-pack` (scope `compliance:read`) rolls live instance data into 8 readiness pillars — GovCon Financial & DCAA, DCMA Business Systems & Property, SBA Small Business, Capture & Bid-Protest Governance, Cybersecurity/CMMC L2/NIST 800-53, Network & Zero-Trust Edge, Resilience/RTO/RPO/Incident SLA, and Enterprise TCO & Board Governance — with an overall certification score, A–F grade, tier (`Audit-Ready Enterprise` / `Conditional Go-Live` / `Remediation Required`), attestation manifest of evidence endpoints and frameworks, blockers, executive next actions, and a board-ready Markdown export with an executive sign-off block (`?format=md`, optional `?org_label=`).
