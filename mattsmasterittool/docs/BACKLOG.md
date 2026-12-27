# MMIT Master Backlog & v1.0 GA Exit Checklist

**Updated:** 2026-12-27 · **Owner:** MMIT crew · **Scope:** single source of truth for what is shipped, what is in flight, what must pass before v1.0 GA, and what is on hold.

Status key: **Done** · **In progress** · **Queued** · **On hold**

---

## 1. Current Release Baseline

| Release | Contents | Status |
|---|---|---|
| `26.9.0-beta.1` | 974 modules; Firewall `v2660` (FWV156A-FWV156D) and Admin `v2530` DFARS 252.244-7001 CPSR purchasing system auditor | **Done** (private + scrubbed public) |
| `27.0.0-beta.1` Ed25519-Signed Landmark | Server `v2590` 1,700 Server / 1,800 Combined Posture landmark, Firewall `v2670` (API contract fixes + FWV157A-FWV157D), Admin `v2540`-`v2560` GovCon auditors; Ed25519-signed GitHub prerelease | **In progress** |
| `27.5.0-beta.1` Certification Pack v29 | Admin `v2570`: `v29_milestone = 27.5.0-beta.1` with live `v29_los_cpsr_estimating_gsa_sec889_rollups` for `v2520` FAR 52.219-14 limitations on subcontracting, `v2530` DFARS 252.244-7001 CPSR, `v2540` DFARS 252.215-7002 estimating system, `v2550` GSA MAS PRC / IFF / TDR and `v2560` Section 889 / FASCSA, plus this backlog and the 4 Buyer GTM docs refresh | **Done** |
| `27.6.0-beta.1` Certification Pack v30 | Admin `v2620`: `v30_milestone = 27.6.0-beta.1` with live `v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups` for `v2580` live zero-key federal data feeds, `v2590` DFARS 252.242-7004 MMAS, `v2600` CMMC 2.0 (32 CFR Part 170) SPRS / POA&M and NIST SP 800-171 Rev 3 organization-defined parameters, and `v2610` FedRAMP 20x KSI / ConMon / machine-readable OSCAL, plus this backlog refresh and the 4 Buyer GTM docs refresh | **Done** |
| `27.7.0-beta.1` Certification Pack v31 | Admin `v2670`: `v31_milestone = 27.7.0-beta.1` with live `v31_samgov_sbom_sca_itar_rollups` for `v2630` SAM.gov UEI registration and FAR 9.405 / FAR 52.209-6 subcontractor exclusion screening (live SAM.gov HTTP 200), `v2640` EO 14028 / OMB M-22-18 / NIST SP 800-218 SSDF and SBOM with NVD 2.0 (live NVD 2.0 HTTP 200), `v2650` SCA / DBA wage determination, H&W fringe and certified payroll, and `v2660` ITAR / EAR DDTC, TCP, deemed export and TAA / MLA export control, plus this backlog refresh and the Buyer GTM and Testing Matrix docs refresh | **Done** |
| `27.7.0-beta.1`-`27.8.0-beta.1` GovCon Capture, Protest & EVM suite | Admin `v2680` Shipley Capture Gate 0-4, Black-Hat / Price-to-Win, teaming agreement and Pink / Red / Gold color-team proposal readiness auditor; Admin `v2690` GAO / COFC bid protest (FAR 33.1), FAR 15.506 debriefing, CICA stay, FAR 9.5 OCI mitigation and Key Personnel substitution auditor; Admin `v2700` EIA-748 / DFARS 252.234-7002 EVM, IBR, CPI / SPI, EAC / BAC, IPMDAR, management reserve and OTB auditor | **Done** |
| `28.0.0-beta.1` Ed25519-Signed Landmark | 1,012 private / 1,011 public modules, `SINGLE_OBJECTS=1903`; Server `v2680` GA Gate G2 Bandit hardening of `app/main_p3.py`; Firewall `v2760` GA Gate G2 Bandit hardening of 7 core network / firewall modules; Ed25519-signed GitHub prerelease with signed `SHA256SUMS` and signed CycloneDX SBOM | **Done** (private + scrubbed public) |
| `28.1.0-beta.1` Certification Pack v32 | Admin `v2730`: `v32_milestone = 28.1.0-beta.1` with live `v32_capture_protest_evm_rollups` for `v2680` Shipley capture gate and color-team pursuits, `v2690` bid protest, OCI and Key Personnel programs, and `v2700` EIA-748 / DFARS 252.234-7002 EVM programs, plus a combined `v32_summary`, this backlog refresh and the Buyer GTM and Testing Matrix docs refresh | **Done** |

Public demo: the public MMIT demo host still serves `26.5.0-beta.1`; refresh is planned with the `27.0.0-beta.1` landmark.

---

## 2. Active Engineering Wave (Free / Autonomous)

All items here are free and pre-approved; no per-item approval is needed.

### 2.1 Live zero-key federal & cyber API sync
Endpoints verified live (HTTP 200) by the credential research pass. Goal: GovCon and vulnerability checks can pull real public data instead of only seeded rows.

Admin `v2580` shipped the GovCon Live Zero-Key Federal Data Feed Sync & Currency auditor (`GET /api/v1/contracts/govcon-federal-feed-sync-audit`), with a live sync proven against the real zero-key endpoints for all 6 feeds below that are marked **Done**.

| Source | Use | Status |
|---|---|---|
| SAM.gov Exclusions v4 and Entities v3 | FAR 9.4 debarment and SAM registration checks | **Done** (Admin `v2630`, live SAM.gov HTTP 200) |
| USAspending v2 | Federal award and past-performance intel | **Done** (Admin `v2580`) |
| eCFR v1 | Clause text currency for FAR / DFARS auditors | **Done** (Admin `v2580`) |
| Federal Register v1 | Rule change watch for compliance baselines | **Done** (Admin `v2580`) |
| CISA KEV | Known exploited vulnerability remediation SLAs and EDL feeds | **Done** (Admin `v2580`) |
| NVD 2.0 | CVE detail enrichment | **Done** (Admin `v2640`, live NVD 2.0 HTTP 200) |
| FIRST EPSS v1 | Exploit probability scoring | **Done** (Admin `v2580`) |

### 2.2 Additional GovCon & enterprise modules
- GovCon waves completed after Certification Pack v29:
  - Admin `v2580` Live Zero-Key Federal Data Feed Sync & Currency auditor. **Done**
  - Admin `v2590` DFARS 252.242-7004 MMAS material management and accounting system auditor, completing 6/6 DoD DFARS Business Systems. **Done**
  - Admin `v2600` CMMC 2.0 (32 CFR Part 170) SPRS score, POA&M closeout, annual affirmation and NIST SP 800-171 Rev 3 organization-defined parameter auditor. **Done**
  - Admin `v2610` FedRAMP 20x KSI, monthly ConMon, remediation SLAs, significant change requests and machine-readable OSCAL package auditor. **Done**
  - Admin `v2620` Certification Pack v30 (`v30_milestone = 27.6.0-beta.1`) rolling up `v2580`-`v2610`. **Done**
  - Admin `v2630` SAM.gov UEI registration currency (FAR 52.204-7 / FAR 52.204-13) and subcontractor exclusion / debarment screening (FAR 9.405 / FAR 52.209-6) auditor, with live SAM.gov Entities v3 and Exclusions v4 HTTP 200 proof. **Done**
  - Admin `v2640` EO 14028 Sec 4 / OMB M-22-18 and M-23-16 / NIST SP 800-218 SSDF secure software self-attestation, SPDX / CycloneDX SBOM minimum elements and NVD 2.0 software supply-chain auditor, with live NVD 2.0 HTTP 200 proof. **Done**
  - Admin `v2650` SCA (FAR 52.222-41) and DBA (FAR 52.222-6) wage determination, H&W fringe benefit, SF 1444 conformance, WH-347 certified payroll and FAR 52.222-43 price-adjustment auditor. **Done**
  - Admin `v2660` ITAR (22 CFR Parts 120-130) and EAR (15 CFR Parts 730-774) DDTC registration, Technology Control Plan, foreign-person deemed export, TAA / MLA and BIS license, Part 130 disclosure and Voluntary Self-Disclosure auditor. **Done**
  - Admin `v2670` Certification Pack v31 (`v31_milestone = 27.7.0-beta.1`) rolling up `v2630`-`v2660`. **Done**
  - Server `v2600` `1.6.0` to `27.x` upgrade migration safety gate (supports GA gate G1). **Done**
  - Admin `v2680` Shipley Capture Gate 0-4, Black-Hat / Price-to-Win (PTW), teaming agreement / mutual NDA and Pink / Red / Gold color-team proposal readiness auditor. **Done**
  - Admin `v2690` GAO / COFC bid protest (FAR Subpart 33.1), FAR 15.506 post-award debriefing, 31 U.S.C. 3553 CICA stay, FAR Subpart 9.5 OCI mitigation plan and H-Clause Key Personnel substitution auditor. **Done**
  - Admin `v2700` EIA-748 / DFARS 252.234-7002 earned value management, integrated baseline review, CPI / SPI, EAC vs BAC, IPMDAR, management reserve and over-target baseline auditor. **Done**
  - Admin `v2710` GA Gate G2 Bandit hardening of `cmppack.py`, `onboard.py` and `hr.py`. **Done**
  - Admin `v2720` GA Gate G2 Bandit hardening of `pm.py`, `milestones.py`, `compworkspace.py`, `opportunity_radar.py` and `evidencepkg.py`. **Done**
  - Admin `v2730` Certification Pack v32 (`v32_milestone = 28.1.0-beta.1`) rolling up `v2680`-`v2700`. **Done**
- Remaining free-work swarm candidates:
  - Next GovCon auditor wave after Certification Pack v32 (for example SAM.gov responsibility follow-ups, subcontract flowdown checks and clause currency drift from the live federal feeds). **Queued**
  - Certification Pack v33 rollup once the next GovCon wave lands. **Queued**
- Server posture waves beyond the 1,700 Server / 1,800 Combined landmark. **Queued**
- Firewall enterprise protocol suites after FWV157. **Queued**
- Rich demo seed data for every new module. **In progress**

### 2.5 GA Gate G2 static-analysis security hardening wave
- Goal: Bandit `0` Medium / `0` High across `app/` with zero suppression comments, fixing each finding at the source (static parameterized SQL, static allowlists, SSH host-key pinning and TLS verification).
- Admin: `cmppack.py`, `onboard.py`, `hr.py` (`v2710`) and `pm.py`, `milestones.py`, `compworkspace.py`, `opportunity_radar.py`, `evidencepkg.py` (`v2720`); 56 Bandit Medium findings reduced to 0. **Done**
- Server: `sbom.py`, `servicenow.py`, `scanner.py`, `sshcli.py`, `f5.py` and `agentless.py` (3 Bandit High findings removed), `licenses.py`, `oncall.py`, `itsm.py`, `kb.py`, `main_p3.py`, plus `apiq.py` and `apiread.py` in `28.1.0-beta.1`. **Done**
- Firewall: 7 core network / firewall modules (`net_intel.py`, `netbox.py`, `netpatch.py`, `cat_network.py`, `cisco_dnac.py`, `panos_upgrade.py`, `fortigate_upgrade.py`), 20 Bandit Medium findings reduced to 0 in `28.0.0-beta.1`, plus Meraki, certificate monitoring, Juniper Mist, network configuration and certificate file staging in `28.1.0-beta.1`. **Done**
- Remaining Bandit Medium / High findings in core platform modules (`app/main_p2.py`, `app/main.py` and others). **In progress**

### 2.3 UI / UX demo polish
- Proposal **Content library** vs **Resumes** tab clarity: resumes are Key Personnel proposal resumes required in federal and enterprise bids; decide whether Content library should list only boilerplate and narratives while the Resumes tab owns resumes. **Queued** (awaiting product preference)
- First-time buyer navigation review to keep the top workflows simple. **Queued**

### 2.4 Pre-existing test cleanups
- Public `--nav-guard` G4 check on `/settings/webauthn`. **Queued**
- `tests/test_api_contract.py` Idempotency-Key assertion: fixed in Firewall `v2670`; confirm green after the `27.0.0-beta.1` fold. **In progress**

---

## 3. v1.0 GA Hard Exit Checklist (Go / No-Go Gates)

Every gate must be **Go** before v1.0 GA is declared. New feature waves stop at feature freeze once these gates are the focus.

| # | Gate | Go criteria | Status |
|---|---|---|---|
| G1 | Schema upgrade & zero-data-loss migration | Upgrade an existing `1.6.0-beta.1` database (including the lab instance) to current; row counts and key records match before and after; app starts cleanly; rollback copy kept; Server `v2600` `1.6.0` to `27.x` upgrade migration safety gate shipped | **In progress** |
| G2 | Full test and security gates | Full `pytest` suite green; `tests/test_api_gate.py` green; `tests/test_api_contract.py` green; Bandit `0` Medium / `0` High; `tests/test_public_scrub.py` `0` findings; public `--nav-guard` clean | **In progress** |
| G3 | Ed25519-signed release bundle & archive parity | Signed `SHA256SUMS.sig` and signed CycloneDX SBOM verify; archive parity across release assets; private and scrubbed public trees match in module set | **Queued** |
| G4 | Public demo host refresh & seed check | Public MMIT demo host serves the GA candidate; full demo seed verified across all modules; hourly reset works; demo login and top workflows respond | **Queued** |
| G5 | Live on-prem hardware check pass | 7 network / firewall platforms and Linux / Windows endpoints checked live against real devices; results recorded in `docs/TESTING-MATRIX.md` | **Queued** (needs lab reachability) |
| G6 | Compliance rule currency check | CMMC 2.0, NIST SP 800-171 Rev 3 and FedRAMP 20x / OSCAL crosswalks checked against open government text; stale references updated | **Queued** |
| G7 | First-time buyer 10-minute demo walkthrough | A first-time buyer can complete the top 5-10 workflows in 10 minutes without help; clutter and duplicate tabs resolved | **Queued** |

---

## 4. On Hold / Deferred

| Item | Reason | Status |
|---|---|---|
| Live cloud account posture tests (AWS / Azure / GCP) | Paused / held: no cloud test accounts available to test against | **On hold** |
| Short-lived cloud FIPS proof host | Paused / held: depends on cloud test accounts | **On hold** |
| `B-77` | Parked | **On hold** |
| `B-79` | Parked | **On hold** |
| M365 / Azure Free | Dropped | Dropped |
| Discord | Dropped | Dropped |
