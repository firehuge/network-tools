# MMIT US Federal & Industry Standards Coverage Matrix

**Product:** Matt's Master IT Tool (MMIT) · **Release Line:** `0.69.0-beta.1` · **Updated:** 2026-12-23
**Scope Note:** MMIT ships framework identifiers, control crosswalks, and automated evidence mappings only — no proprietary licensed benchmark prose (CIS, ISO, PCI, etc.) is bundled.

---

## 1. US Federal Security & Compliance Standards

| Standard / Directive | Key Control Families / Domains | MMIT Modules & Automated Evidence Artifacts |
|---|---|---|
| **NIST SP 800-53 Rev 5** | `AC`, `AU`, `CA`, `CM`, `CP`, `IA`, `IR`, `RA`, `SA`, `SC`, `SI`, `SR` | Compliance Workspace, OSCAL 1.2.3 export/diff, SSP Narrative Workbench, ConMon POA&M auto-promotion, hash-chained audit log, Auditor Assessment Windows (`B-82`), signed Auditor Evidence ZIP/PDF packs. |
| **NIST SP 800-63B-4** | Digital Identity & Session Management | Configurable password policy, TOTP MFA, WebAuthn/FIDO2 passkeys, OIDC (`PKCE S256` + JWKS, live-verified on Okta & Auth0), SAML, fail-closed mTLS/PIV proxy auth, concurrent-session reject & per-role idle lock (`/session/lock`). |
| **NIST CSF 2.0** | Govern, Identify, Protect, Detect, Respond, Recover | Executive & 11 Persona Dashboards (`/exec`, `/persona`), Quarterly Board Pack, CMDB 360° Deep Search (`/cmdb/search`), Config Baselines, IR Runbooks & Tabletop Tracker, DR Exercise / RTO-RPO Tracker. |
| **CMMC 2.0 & NIST SP 800-171** | Levels 1–3, SPRS Scoring, CUI Safeguards | Native CMMC / SPRS scorecards, PIA & PII/CUI Data Inventory Register (`/compliance/pia-register`), FIPS runtime enforcement (`MMIT_FIPS=1`), offline-first zero-CDN deployment. |
| **FedRAMP Rev 5 & DoD IL4 / IL5** | Continuous Monitoring (`CA-7`), Overlays, Boundary Protection | FedRAMP & DoD IL4/IL5 overlays, `MMIT-PPSM.md`, `MMIT-DATA-FLOW.md`, `docs/FIREWALL-PORTS.md`, strict per-tenant isolation, `N-07`–`N-13` multi-vendor firewall/VPN/segmentation/routing audits. |
| **DISA STIG & SRG** | Application Security & Development (ASD), OS & Network STIGs | 0-Open ASD STIG self-assessment (`docs/security/MMIT-ASD-STIG-SELF-ASSESSMENT.cklb`), OpenSCAP Linux checks, Windows `secedit`/`auditpol`/`gpresult` evidence, per-block network STIG checks across 8 network vendors. |
| **FIPS 140-3 / Crypto Governance** | Approved Algorithms, Certificate Lifecycle (`SC-12`, `SC-17`) | `MMIT_FIPS=1` runtime switch, `/compliance/crypto-inventory`, N-09 Cert/TLS Radar, 1-click multi-vendor cert rotation & rollback (`docs/CERT-ROTATION-SECURITY.md`) via internal AD CS (JEA) & Let's Encrypt ACME. |
| **CISA KEV & BOD 22-01 / 26-04** | Known Exploited Vulnerabilities & Exploit Prioritization | CISA KEV Priority Workbench (`/security/kev-priority`) with live **FIRST EPSS v1** scoring, live **CISA KEV** & **NIST NVD 2.0** feeds, and EOL Lifecycle Risk Radar (`/assets/eol-radar`). |
| **IRS Publication 1075 (FTI)** | Federal Tax Information Safeguards | Per-tenant FTI mode enforcing mandatory MFA, heightened audit visibility, and strict tenant data boundaries. |
| **Section 508 & WCAG 2.1 AA** | Federal Electronic & Information Technology Accessibility | VPAT baseline (`docs/security/MMIT-VPAT-BASELINE.md`), strict CSP (`style-src-attr 'none'`), keyboard navigation, table `scope="col"` enforcement, and automated `axe-core` checks. |
| **EO 14028 (Supply Chain)** | SBOM, Signed Releases, Vulnerability Disclosure | Signed CycloneDX 1.5 SBOM per release, OpenVEX template, Ed25519-signed `SHA256SUMS`, pinned-key click-only updates, CI Bandit/Semgrep/Trivy/`pip-audit` gates. |

---

## 2. US Commercial & Industry Standards

| Standard / Framework | Primary Scope | MMIT Modules & Automated Evidence Artifacts |
|---|---|---|
| **ITIL 4 & ISO/IEC 20000-1:2018** | Service Desk, Change Enablement, Service Catalog, Incident/Problem | Tickets (Work Notes vs. Customer Comments), multi-stage Change approvals, Standard Change templates, Change Calendar with freeze/CI conflict detection, approval-gated Service Catalog, Major Incidents, On-Call, Vendor Ticket 1-Click Diagnostics (`/cases/{cid}`). |
| **CIS Controls v8.1 & Benchmarks** | Enterprise Asset, Software, Config & Access Hygiene | Unified CMDB + 360° Deep Search, Agent 2.5.0 live telemetry/SBOM/hygiene, Agent Script Runner (`docs/AGENT-SCRIPT-SECURITY.md`), Security-Aware Network Config Drift Diff (`netcfg_secdiff.py`), Privileged Access Reviews (`/security/access-reviews`). |
| **SOC 2 (Trust Services Criteria)** | Security, Availability, Processing Integrity, Confidentiality | Control crosswalks, scheduled CP-9 backup/restore tests (`selfbackup.py`), off-box encrypted backups (S3, Azure Blob, SFTP, FTPS, Git), Third-Party Vendor Risk / TPRM (`/compliance/vendor-risk`), Risk Waivers (`/compliance/risk-waivers`). |
| **ISO/IEC 27001** | Information Security Management System (ISMS) | Crosswalked controls, Policy Exception & Risk Waiver register, Security Awareness & Training Tracker (`/compliance/security-training`), hash-chained audit logs, Evidence Packs. |
| **HIPAA & PCI-DSS 4.0** | Healthcare ePHI & Payment Cardholder Data Environments | Crosswalk IDs & mappings, Network Segmentation & Zero-Trust Matrix (`N-10`), Firewall Policy Diff (`N-08`), Weak-Cipher/TLS Monitor (`N-09`), encrypted credential vault, strict RBAC & tenant isolation. |
| **OWASP ASVS Level 2** | Web Application & API Security Verification | Self-assessment (`docs/security/MMIT-OWASP-ASVS-L2.md`), CSRF enforcement, SSRF DNS-pinned egress guards, strict CSP, formula-safe CSV exports, versioned `/api/v1/*` contract & OpenAPI spec. |
| **DMTF Redfish & SNMPv3 (DCIM)** | Data Center Rack, Server BMC & Power/Thermal Governance | DCIM device-type library, Redfish REST API + pinned-SSH + SNMPv3 PDU/UPS/BMC power & thermal polling (`app/p4/dcimx.py`). |

---


## 2b. US Federal Acquisition, Capture & Contract Governance Standards

| Standard / Regulation | Scope | MMIT Modules & Automated Evidence Artifacts |
|---|---|---|
| **FAR Part 15 & Shipley Capture/Proposal Lifecycle** | Source Selection, Section L/M Compliance, Color Teams, Discussions/BAFO, Debriefings (`15.505`/`15.506`) | Capture Pipeline v2 (Gates 0–4, `pWin`, Black Hat, Win Themes), RFP Shredder & Section L/M Compliance Matrix, Pink/Red/Gold/White Glove Color Team Reviews, EN/BAFO/FPR & Debriefing trackers (`docs/GOVCON-CAPTURE-TO-DELIVERY.md`). |
| **FAR Part 9.5 (OCI) & FAR 52.219-9 (Small Business)** | Organizational Conflict of Interest & Small Business Subcontracting Goals (`SB`, `SDB`, `WOSB`, `HUBZone`, `SDVOSB`) | OCI risk screening on pursuits, Teaming Agreements / NDA / CTA register, and Small Business subcontracting workshare tracking. |
| **DCAA SF 1408 & FAR 15.408 (Cost/Pricing & Timekeeping)** | Indirect Rate Pools (Fringe, Overhead, G&A, Fee), Basis of Estimate (BOE), Daily Timekeeping | Approval-gated indirect wrap-rate pools, BOE builder with live **GSA CALC+ v3** benchmarking, Price-to-Win/IGCE models, and DCAA-style daily timekeeping with employee certification, supervisor approval, and immutable correction logs (`/time`). |
| **DFARS 252.204-7012, ITAR/EAR & FAR 52.204-23/25** | 72-Hour Cyber Incident Clock, Export Control, Prohibited Supply-Chain Sources & TAA | DFARS 72-hour incident tracker (`/dfars/incidents`), ITAR/EAR & Consolidated Screening List (CSL) checks (`/export-control`), FAR 52.204-23/25 & TAA country-of-origin screening (`/supply-chain`), and Contracts v2 CLIN/Mod/CDRL/CPARS/eCFR clause flowdowns (`/contracts`). |

---

## 3. Companion Assessor & Buyer Documents

- [Executive Overview & Buyer Value Brief](EXECUTIVE-OVERVIEW.md)
- [Federal & Enterprise Capture-to-Delivery Playbook](GOVCON-CAPTURE-TO-DELIVERY.md)
- [Buyer & Deployment Guide](BUYER-DEPLOYMENT-GUIDE.md)
- [Enterprise & Federal Procurement Security Questionnaire](security/MMIT-SECURITY-QUESTIONNAIRE.md)
- [Testing & Verification Matrix](TESTING-MATRIX.md)
- [B-11 Assessor Security Pack](security/)
