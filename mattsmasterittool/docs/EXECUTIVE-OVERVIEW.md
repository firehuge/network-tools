# MMIT Executive Overview & Buyer Value Brief

**Product:** Matt's Master IT Tool (MMIT) · **License:** Apache-2.0 (Open Source, Self-Hosted) · **Release Line:** `3.0.0-beta.1`

---

## 1. The Problem MMIT Solves

Most IT and security teams — from a 2-person small business shop to a multi-thousand-seat enterprise or federal/defense contractor — end up paying for **8 to 15 disconnected tools**:

- Service desk & ITIL change management
- CMDB, IPAM, DCIM, and software inventory
- Server monitoring, patching, and remote script execution
- Network device config backup, firewall rule hygiene, and topology mapping
- Certificate lifecycle & auto-renewal across internal AD CS and external Let's Encrypt
- GRC / NIST 800-53 / STIG / CIS / POA&M / OSCAL compliance tracking
- FinOps, TBM cost showback, license/EOL tracking, and GovCon capture / BOE pricing

Every extra tool adds per-seat or per-node licensing fees, duplicate databases, brittle custom glue scripts, and blind spots during an outage or audit.

**MMIT replaces that sprawl with a single, offline-first, self-hosted web application** backed by live data from outbound-443 server agents and agentless network device collectors.

---

## 2. How MMIT Fits Every Buyer Segment

| Buyer Segment | Primary Pain Solved | Why MMIT Wins |
|---|---|---|
| **Small Businesses & MSPs** | Tool fatigue and per-agent SaaS bills eating margin | 5-minute container/Linux/Windows install, multi-tenant customer isolation, zero per-node licensing, built-in Service Desk + CMDB + Patching + Top-20 Agent Scripts + Cert Renewal. |
| **Mid-Market Enterprises** | Disconnected NOC, SysAdmin, and Audit teams | Single-search CMDB linking assets, live telemetry, CVEs, configs, certificates, changes, and Vendor Ticket 1-Click Diagnostics; OIDC/SAML SSO (Okta, Auth0), Jira/PagerDuty/Slack integrations, universal CSV export & custom reports. |
| **Large Enterprises & Hyperscalers** | Multi-vendor network complexity, rapid change risk, and API-first automation | Live-tested multi-vendor firewall hygiene & pre-flight policy diff (`N-07`–`N-13`), 1-click cert rotation & atomic rollback (F5 VIPs, FortiGate, PAN-OS, pfSense, Nginx/Apache), DCIM Redfish/SSH rack power & thermal polling, S3/Azure Blob/SFTP off-box backups, versioned `/api/v1/*` REST API + BYO MCP hub. |
| **Federal Agencies & Defense Contractors** | High-cost GRC/ATO overhead, FIPS/air-gap rules, and GovCon capture | 100% offline-first (zero CDNs), `MMIT_FIPS=1`, mTLS/PIV proxy auth, IRS Pub 1075 FTI mode, NIST 800-53 Rev 5 / OSCAL 1.2.3 / CMMC / STIG / POA&M + Auditor Evidence packs, plus a full Tier-1 GovCon Capture-to-Delivery suite: Opportunity Radar (SAM.gov, USAspending, Grants.gov, Federal Register), Gate 0–4 & Black Hat capture, Section L/M RFP Shred & Color Teams (Pink/Red/Gold/White Glove), DCAA indirect-rate BOEs + live GSA CALC+ v3, Contracts/CLINs/CPARS, DCAA timekeeping, DFARS 252.204-7012, and ITAR/EAR screening ([Capture-to-Delivery Playbook](GOVCON-CAPTURE-TO-DELIVERY.md)). |

---

## 3. Built for Security Reviewers from Day One

Security teams don't have to take marketing claims on faith — every control is documented and verifiable in-repo:

- **Security Architecture & Assessor Pack:** [`docs/security/`](security/) (Architecture, Data Flow, Ports/Protocols/Services Matrix, OWASP ASVS L2, Section 508 VPAT, and 0-Open DISA ASD STIG self-assessment CKLB).
- **High-Privilege Feature Security Models:** [`docs/CERT-ROTATION-SECURITY.md`](CERT-ROTATION-SECURITY.md) (CSR-only AD CS JEA + Let's Encrypt DNS-01 + live TLS SHA-256 verify/rollback) and [`docs/AGENT-SCRIPT-SECURITY.md`](AGENT-SCRIPT-SECURITY.md) (dual opt-in, SHA-256 pinning, HMAC job signing, two-person approval).
- **Honest Verification Matrix:** [`docs/TESTING-MATRIX.md`](TESTING-MATRIX.md) clearly distinguishes **Live-tested (real device / lab)**, **Live-tested (public / dev API)**, **Simulated**, and **Inferred** for every vendor and integration.
- **Supply-Chain Integrity:** Ed25519-signed release manifests, pinned-key click-only updates, signed CycloneDX 1.5 SBOM, and automated Bandit/Semgrep/Trivy/pip-audit CI gates.

---

## 4. Evaluating MMIT in 15 Minutes

1. **Try the live public sandbox:** Visit the hosted demo (seeded with realistic multi-vendor assets, compliance rollups, Opportunity Radar, and Agent 2.5.0 telemetry; reset hourly).
2. **Stand up an isolated lab pilot:** Follow [`docs/BUYER-DEPLOYMENT-GUIDE.md`](BUYER-DEPLOYMENT-GUIDE.md) for the 30-day pilot path (5-minute container/Linux/Windows install through hardened FIPS/PostgreSQL deployment).
3. **Review network & firewall rules:** Hand [`docs/FIREWALL-PORTS.md`](FIREWALL-PORTS.md) directly to network security.


## Executive Buyer Pitch, ROI Calculator & Competitive Battlecard
- **14-Tool Consolidation ROI/TCO Calculator:** [`docs/ENTERPRISE-ROI-PITCH.md`](ENTERPRISE-ROI-PITCH.md) and `/exec/roi` (3 buyer archetypes, CFO CSV export, REST API v1).
- **Competitive Battlecard & Objection Handling:** [`docs/COMPETITIVE-BATTLECARD.md`](COMPETITIVE-BATTLECARD.md) (side-by-side comparison against legacy ITSM, Vuln/SBOM, Firewall, PKI, GRC, and GovCon stacks).
- **Live Executive & Cyber Readiness (`0.71`–`0.73`):** Unified Executive Readiness Posture API (`/api/v1/executive/posture`), Agent 2.5.0 SBOM with live **OSV.dev + FIRST.org EPSS + CISA KEV** prioritization, live **`endoflife.date` Fleet OS EOL Radar**, **Zero-Trust Firewall Scorecard**, **CISA BOD 18-01 Domain/Email Posture**, **NIST SP 800-52 Rev 2 TLS Grader**, **OWASP HTTP Headers Auditor**, **ANSI/EIA-748 EVM**, and **30/60/90-Day Post-Award Transition-In** tracking.

---

## Recent Release Highlights (`0.76`–`0.79`)

- **Federal & GovCon Pricing / Capture Depth:** Live **GSA Per Diem v2** travel ODC estimator (`/pricing/per-diem`), **BLS CPI-U** multi-year labor escalation & **US Federal Holidays** DCAA net billable-hours calendar (`/pricing/escalation`), **US Treasury Fiscal Data** CAS 414 FCCM & FAR 32.907 Prompt Payment Act calculator (`/pricing/treasury`), **Win/Loss & FAR 15.505/15.506 Debriefing Analytics** (`/proposals/win-loss`), and **Live eCFR Title 48 (FAR/DFARS) & Title 32 (CMMC/NISPOM/DoD)** regulatory amendment tracker (`/contracts/ecfr`).
- **Cyber, SBOM & Network Intel:** Live **CISA KEV** official JSON catalog sync + **Google `deps.dev` v3** multi-ecosystem SBOM supply-chain feed (PyPI/npm/Go/Maven/Cargo) + **OpenSSF Scorecard** & **MITRE ATT&CK STIX 2.1**; 1-click **BGP Route-Hijack & MANRS / NIST SP 800-189** readiness scorecard + **4 zero-key threat blocklist feeds** (Spamhaus DROP, Tor Exit List, Emerging Threats, CINSscore) and **official cloud egress allowlists** rendered as 6-vendor firewall EDLs.

## Enterprise & GovCon Capabilities Added in `0.80`–`0.87`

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

### Release `1.1.0-beta.1`–`2.0.0-beta.1` Enterprise & GovCon Suite
- **GovCon compliance auditors (`1.1.0`–`1.9.0`):** FAR 52.222-41 SCA Wage & NISPOM/DCSA Clearance (`GET /api/v1/contracts/labor-clearance-audit`), ITAR / EAR / DFARS 252.204-7012 & 7021 CUI & DCSA FOCI (`GET /api/v1/contracts/export-foci-audit`), FAR Part 30 CAS 401–420, DS-1 & FAR 52.216-7 DCAA Incurred Cost Submissions (`GET /api/v1/contracts/cas-ics-audit`), FAR 52.203-13 Ethics, OIG Mandatory Disclosure & FAR 52.209-6 SAM Exclusions (`GET /api/v1/contracts/ethics-mandatory-disclosure-audit`), FAR 52.227 / DFARS 252.227 Technical Data Rights & SBIR (`GET /api/v1/contracts/data-rights-ip-audit`), Buy American Act, TAA, NDAA Section 889 & Specialty Metals (`GET /api/v1/contracts/supply-origin-889-audit`), and FAR 4.804 Contract Closeout, Fee Holdback & Release of Claims (`GET /api/v1/contracts/closeout-claims-audit`).
- **Firewall & network auditors:** IPv6 & Dual-Stack (`POST /api/v1/network/ipv6-dualstack/audit`), Management Plane / SNMPv3 (`POST /api/v1/network/mgmt-plane/audit`), Kubernetes NetworkPolicy & Service-Mesh mTLS (`POST /api/v1/network/k8s-netpol-mesh/audit`), Unified 19-Domain Enterprise Network Posture Index (`POST /api/v1/network/enterprise-posture/audit`), ADC / Load Balancer (`POST /api/v1/network/adc-loadbalancer/audit`), NetFlow / IPFIX & NDR (`POST /api/v1/network/netflow-ndr/audit`), SWG / Egress Proxy (`POST /api/v1/network/swg-egress-proxy/audit`), East-West Microsegmentation (`POST /api/v1/network/microseg-east-west/audit`), AAA / RADIUS / TACACS+ (`POST /api/v1/network/aaa-radius-tacacs/audit`), NGFW IDS/IPS & C2 Sinkhole (`POST /api/v1/network/ips-threat-prev/audit`), and Network PKI / TLS Lifecycle / PQC (`POST /api/v1/network/pki-cert-lifecycle/audit`).
- **Server & compliance auditors:** DCIM Physical Power & Thermal (`GET /api/v1/compliance/dcim-physical-power-audit`), FIM / Host Firewall / Patching (`GET /api/v1/sbom/fim-hostfw-patching-audit`), Monitoring & Alert Governance (`GET /api/v1/compliance/monitoring-availability-audit`), PAM Checkout / Risk Waiver / POA&M (`GET /api/v1/sbom/pam-waiver-poam-audit`), Incident Response SLA (`GET /api/v1/compliance/incident-sla-audit`), and Privacy Impact Assessment, Security Training & ATO Readiness (`GET /api/v1/compliance/privacy-training-ato-audit`).
- **`2.0.0-beta.1` Certification Pack refresh:** `GET /api/v1/exec/enterprise-certification-pack` keeps every `1.0.0-beta.1` JSON key, pillar and Markdown section, and expands the attestation manifest to 67 live evidence endpoints across the GovCon, firewall and server lanes. It folds live records from the seven `1.1.0`–`1.9.0` GovCon tables (`k_labor_clearance_roster`, `k_export_foci_controls`, `k_cas_ics_filings`, `k_ethics_compliance_controls`, `k_ip_data_rights`, `k_supply_origin_889`, `k_contract_closeout_pkg`) into GovCon pillar evidence, scoring and key metrics, and adds a **GovCon Suite Live Metrics** section to the Markdown pack. Missing tables are skipped safely.
- **Demo & release posture:** the public demo at `the public MMIT demo host` runs with `325/633` tables seeded. Security gates: Bandit `0` Medium/High and `0` public scrub findings. Ed25519-signed GitHub prereleases: `mmit-v0.90.0-beta.1`, `mmit-v1.0.0-beta.1`, `mmit-v1.5.0-beta.1`, and `mmit-v2.0.0-beta.1` (live).

### Release `2.1.0-beta.1`-`3.0.0-beta.1` Enterprise & GovCon Suite
- **GovCon & enterprise auditors (`2.1.0`-`3.0.0`):** DFARS 252.204-7012 72-hour DIBNet, CIRCIA / CISA & SEC Form 8-K Item 1.05 Cyber Incident SLA (`GET /api/v1/contracts/cyber-incident-sla-audit`), DCAA Timekeeping, Labor Distribution, Floor-Check & Uncompensated Overtime (`GET /api/v1/contracts/dcaa-timekeeping-audit`), and Vendor TPRM, SOC 2 Type II Bridge-Letter, FedRAMP / ISO Authorization & Sub-Processor Concentration (GovCon lane `v260-vendor-tprm-soc2-audit`, queued for the `3.0.0-beta.1` fold).
- **Firewall & network auditors (`2.1.0`-`3.0.0`):** EVPN-VXLAN Fabric (`POST /api/v1/network/evpn-vxlan-fabric/audit`), Pre-Change Blast-Radius & CAB Risk Gate (`POST /api/v1/network/change-blast-radius/audit`), Config Backup, Golden-Baseline Drift & Ransomware Restoration (`POST /api/v1/network/config-backup-dr/audit`), VoIP / SIP / SRTP / SBC (`POST /api/v1/network/voip-sip-sbc/audit`), Authoritative DNSSEC / TSIG (`POST /api/v1/network/dnssec-zone-security/audit`), Cloud Direct Connect / ExpressRoute / MPLS WAN (`POST /api/v1/network/wan-cloud-interconnect/audit`), Rule Hit-Count & Decommission (`POST /api/v1/network/rule-decommission/audit`), NTP / NTS Time Security (`POST /api/v1/network/ntp-time-security/audit`), OOB Console / BMC / SSH Bastion (`POST /api/v1/network/oob-bastion-console/audit`), IoT / BMS / Medical-Device NAC (`POST /api/v1/network/iot-nac-profiling/audit`), and SAN / iSCSI / Fibre Channel / NVMe-oF Storage Network (`POST /api/v1/network/san-storage-network/audit`).
- **Server & compliance auditors (`2.1.0`-`3.0.0`):** Endpoint Agent Hygiene (`GET /api/v1/sbom/endpoint-agent-hygiene-audit`), API Token & Webhook Governance (`GET /api/v1/compliance/api-token-webhook-audit`), Cloud Posture & Evidence Vault Integrity (`GET /api/v1/sbom/cloud-posture-evidence-audit`), CA/B Forum 47-Day ACR Certificate Automation (`GET /api/v1/sbom/acr-cert-automation-audit`), Vulnerability Scan SLA & SSH Host-Key Hygiene (`GET /api/v1/compliance/vuln-scan-hostkey-audit`), Multi-Tenant RBAC Isolation (`GET /api/v1/compliance/tenancy-rbac-isolation-audit`), SBOM Supply-Chain Provenance (`GET /api/v1/sbom/supply-chain-provenance-audit`), and Backup Resilience & Restore Verification (`GET /api/v1/compliance/backup-restore-resilience-audit`).
- **Posture indexes:** the Unified Enterprise Network & Firewall Security Posture Index (`POST /api/v1/network/enterprise-posture/audit`) reached **35 domains** in `2.8.0-beta.1` and **37 domains** in `3.0.0-beta.1` (rolling toward 40), and the Unified Enterprise Server Posture Index (`GET /api/v1/compliance/enterprise-server-posture`) reached **24 pillars** in `2.9.0-beta.1` (rolling to 25).
- **`3.0.0-beta.1` Certification Pack refresh:** `GET /api/v1/exec/enterprise-certification-pack` keeps every `1.0.0-beta.1` JSON key, the 8 pillar ids, `release_milestone` and `suite_milestone`, adds `refresh_milestone` = `3.0.0-beta.1`, and expands the attestation manifest to **89** live evidence endpoints spanning `1.0.0`-`3.0.0`. It adds live `milestone_suite_metrics` from `k_cyber_incident_reports` (folded into the Cybersecurity pillar), `k_dcaa_timekeeping_audits` (folded into the GovCon Financial & DCAA pillar) and, when present, `k_vendor_tprm_assessments` (folded into the DCMA Business Systems pillar), plus a matching Markdown section.
- **Demo & release posture:** the public MMIT demo host runs with `327/635` tables seeded. Security gates: Bandit `0` Medium/High and `0` public scrub findings. Ed25519-signed GitHub prereleases: `mmit-v0.90.0-beta.1`, `mmit-v1.0.0-beta.1`, `mmit-v1.5.0-beta.1`, `mmit-v2.0.0-beta.1`, `mmit-v2.5.0-beta.1`, and `mmit-v3.0.0-beta.1` (signed milestone).
