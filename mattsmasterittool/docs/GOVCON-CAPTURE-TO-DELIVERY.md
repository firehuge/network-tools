# MMIT Federal & Enterprise Go-to-Market: Capture-to-Delivery Playbook

**Product:** Matt's Master IT Tool (MMIT) · **Release Line:** `1.0.0-beta.1` · **Audience:** Capture Managers, Proposal Directors, Pricing/BOE Leads, Contracts Administrators, Program Managers, and Executives

---

## 1. Purpose

Tier-1 federal systems integrators, defense primes, and mid-tier government contractors run business development as a disciplined, phase-gated engineering lifecycle — from early market shaping and recompete intelligence through formal Bid/No-Bid gates, Section L/M compliance shredding, Color Team reviews, DCAA-ready cost volumes, contract award, and post-award execution.

MMIT embeds this entire **Capture-to-Delivery** lifecycle in the same self-hosted, offline-first platform that runs IT operations, security compliance, and service delivery — eliminating disconnected spreadsheets, untracked SharePoint folders, and multi-tool licensing sprawl.

---

## 2. End-to-End Lifecycle Mapping (Shipley-Aligned Phases 0–7)

| Phase | Tier-1 Prime Discipline | MMIT Module & Route | Key Artifacts & Controls |
|---|---|---|---|
| **0–1. Market & Opportunity ID** | Pipeline shaping, recompete tracking, federal/grant/regulatory monitoring | **Opportunity Radar** (`/business/opportunity-radar`), **Market Intel** (`/intel`, `/intel/recompetes`), **Contract Vehicles** (`/proposals/vehicles`) | Live opt-in sync with **SAM.gov**, **USAspending.gov** (incumbents & recompetes), **Grants.gov `search2`**, **Federal Register API** (FAR/DFARS/CMMC rule alerts), and BYO MCP connectors; watchlists, NAICS/set-aside filters, agency & UEI profiles. |
| **2–3. Qualification & Capture (Gates 0–2)** | Bid/No-Bid governance, `pWin`, competitive analysis, teaming, OCI screening | **Capture Pipeline v2** (`/proposals/capture`), **Opportunities** (`/proposals/{id}`) | Configurable **Gate 0–4 Reviews** (`Identify`, `Qualify`, `Bid/No-Bid`, `Proposal Readiness`, `Final Sign-Off`), weighted **`pWin` factor scoring**, **Capture Plan**, **Black Hat / Competitor Ghosting**, **Win Themes (Features-Benefits-Proof)**, **FAR 9.5 Organizational Conflict of Interest (OCI)** checks, and **Teaming Agreements / NDAs / CTAs / Small Business Workshare (FAR 52.219-9)** tracking. |
| **4–5. Proposal Development (Gates 3–4)** | Compliance-first authoring, independent evaluator scoring, reusable evidence | **RFP Shredder & Reviews** (`/proposals/{id}/shred`, `/proposals/{id}/matrix`, `/proposals/{id}/outline`, `/proposals/{id}/reviews`), **Content Library** (`/library`, `/library/past-performance`, `/library/resumes`) | Automated **Section L / Section M RFP shred**, living **Compliance Matrix** (Excel/CSV/JSON export), volume outlines with page-budget tracking, **Color Team Reviews** (**Pink Team** strategy/storyline, **Red Team** simulated customer scoring, **Gold Team** executive sign-off, **White Glove** production check), formal Q&A log, and versioned Past Performance (CPARS/PPQ), Key Personnel resumes, LCATs, and boilerplate. |
| **Pricing & Cost Volume** | Defensible pricing, indirect rate governance, Price-to-Win | **Pricing & BOE Workbench** (`/pricing/rates`, `/pricing/lcats`, `/proposals/{id}/price`) | Approval-gated **Indirect Rate Pools** (**Fringe, Overhead, G&A, Fee/Profit**), **Wrap-Rate Modeling**, **Basis of Estimate (BOE)** by WBS/LCAT/hour/ODC, **Price-to-Win (PTW) & IGCE** comparison, Teaming subcontractor workshare pricing, and live **GSA CALC+ v3** labor ceiling-rate benchmarking. |
| **6. Post-Submittal & Award** | Discussions, BAFO/FPR, debriefings, contract handoff | **Proposals** (`/proposals/{id}`), **Submissions** (`/proposals/{id}/shred`) | **Evaluation Notices (EN) / Discussions / BAFO / Final Proposal Revision (FPR)** tracking, **FAR 15.505 / 15.506 Debriefing & Lessons Learned**, and structured Won -> Contract handoff. |
| **7. Contract Execution & Compliance** | CLIN burn control, clause flowdowns, DCAA timekeeping, cyber/export compliance | **Contracts v2** (`/contracts`), **Timekeeping** (`/time`), **DFARS** (`/dfars/incidents`), **Export Control** (`/export-control`), **Supply Chain** (`/supply-chain`) | Vehicles -> Task Orders -> **CLINs**, **Contract Mods**, **Funding & Burn Rate alerts**, **Option Periods**, **CDRLs**, **FAR/DFARS Clause Library** (with live eCFR Title 48 fetch & class-deviation tracking), **Subcontractors**, **CPARS** ratings, **DCAA-style Timekeeping** (daily entry, employee certification, supervisor approval, immutable correction trail), **DFARS 252.204-7012 72-hour cyber-incident clock**, **ITAR/EAR & CSL partner screening**, and **FAR 52.204-23/25 prohibited-source & TAA** compliance. |

---

## 3. Built-In Role Separation & Governance

Large federal contractors enforce strict separation between **Business Development**, **Pricing**, **Contracts**, **Finance**, **Facility Security (FSO)**, and **Program Delivery**. MMIT enforces this natively through dedicated enterprise roles (`app/p4/entroles.py`) and role-scoped navigation:

- **BD & Capture:** Owns Opportunity Radar, Market Intel, Capture Plans, Gate 0–2 packages, Black Hat assessments, and Teaming strategy.
- **Proposal:** Owns RFP Shredding, Section L/M Compliance Matrix, Volume Outlines, Color Team Reviews (Pink/Red/Gold/White Glove), Content Library, and Submission tracking.
- **Pricing:** Owns Indirect Rate Pools (Fringe/Overhead/G&A/Fee), LCAT rate cards, GSA CALC+ benchmarks, BOEs, and Price-to-Win models (isolated from non-pricing roles).
- **Contracts:** Owns Vehicles, Task Orders, CLINs, Mods, FAR/DFARS clause flowdowns, Subcontractors, CDRLs, and CPARS records.
- **Finance & TimeApprover:** Owns CapEx/OpEx budgets, Procure-to-Pay approvals, Charge Codes, and DCAA-style timesheet approval.
- **FSO / Security / ISSO:** Owns DFARS 252.204-7012 72-hour incident clocks, ITAR/EAR export screening, FAR 52.204-23/25 supply-chain waivers, CMMC/NIST 800-53 compliance, and FedRAMP/DoD IL4-5 evidence.
- **Executive:** Views consolidated pipeline, weighted `pWin` forecast, contract burn, compliance posture, and Quarterly Board Packs (`/exec`).

---

## 4. Shipped `0.71`–`0.73` Business Capabilities & Verification

All core Capture, Proposal, Pricing/BOE, Contracts, Timekeeping, DFARS, Export Control, and Supply Chain workflows are backed by automated test suites (`tests/test_opportunity_radar.py`, `test_e02_award_intel.py`, `test_e03_e04_proposals.py`, `test_e05_pricing_boe.py`, `test_kcontracts.py`, `test_timekeep.py`, `test_dfars.py`, `test_exportctl.py`, `test_supplychain.py`) and live-verified public APIs (**USAspending.gov**, **GSA CALC+ v3**, **Grants.gov `search2`**, **Federal Register API**, and **eCFR Title 48**).

**Shipped & Verified (`0.71`–`0.73`):**
1. **Earned Value Management (EVM — ANSI/EIA-748 / FAR 52.234-4):** Period-by-period `BCWS (PV)`, `BCWP (EV)`, `ACWP (AC)`, `BAC`, `CPI`, `SPI`, `EAC`, `ETC`, `VAC`, and `TCPI` tracking on Contracts v2 (`/contracts/{id}?tab=evm` & `/api/v1/contracts/{id}/evm`, verified by `tests/test_kcontracts_evm_transition.py`).
2. **Post-Award Transition-In / 30-60-90 Day Readiness Tracker:** 10-step structured mobilization checklist per contract covering incumbent capture, key personnel onboarding, security clearances/CAC/PIV badging, GFP/asset transfer, SOP/runbook handover, and IOC/FOC sign-off (`/contracts/{id}?tab=transition` & `/api/v1/contracts/{id}/transition`).
3. **Live Federal Market Intel Wiring:** Opt-in live sync with **USAspending.gov v2** (award/incumbent/recompete discovery) and **GSA CALC+ v3** (labor ceiling-rate benchmarking), verified against live public endpoints (`docs/TESTING-MATRIX.md`).
4. **Enterprise Tool-Consolidation & ROI/TCO Calculator:** CFO-ready 14-tool consolidation modeling (`/exec/roi`, `/api/v1/exec/roi/*`, [`docs/ENTERPRISE-ROI-PITCH.md`](ENTERPRISE-ROI-PITCH.md)) and [`docs/COMPETITIVE-BATTLECARD.md`](COMPETITIVE-BATTLECARD.md).

## End-to-End Capture-to-Audit Expansion (`0.80`–`0.87`)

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
