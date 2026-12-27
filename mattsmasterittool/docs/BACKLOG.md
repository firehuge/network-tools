# MMIT Master Backlog & v1.0 GA Exit Checklist

**Updated:** 2026-12-27 · **Owner:** MMIT crew · **Scope:** single source of truth for what is shipped, what is in flight, what must pass before v1.0 GA, and what is on hold.

Status key: **Done** · **In progress** · **Queued** · **On hold**

---

## 1. Current Release Baseline

| Release | Contents | Status |
|---|---|---|
| `26.9.0-beta.1` | 974 modules; Firewall `v2660` (FWV156A-FWV156D) and Admin `v2530` DFARS 252.244-7001 CPSR purchasing system auditor | **Done** (private + scrubbed public) |
| `27.0.0-beta.1` Ed25519-Signed Landmark | Server `v2590` 1,700 Server / 1,800 Combined Posture landmark, Firewall `v2670` (API contract fixes + FWV157A-FWV157D), Admin `v2540`-`v2560` GovCon auditors; Ed25519-signed GitHub prerelease | **In progress** |
| `27.5.0-beta.1` Certification Pack v29 | Admin `v2570`: `v29_milestone = 27.5.0-beta.1` with live `v29_los_cpsr_estimating_gsa_sec889_rollups` for `v2520` FAR 52.219-14 limitations on subcontracting, `v2530` DFARS 252.244-7001 CPSR, `v2540` DFARS 252.215-7002 estimating system, `v2550` GSA MAS PRC / IFF / TDR and `v2560` Section 889 / FASCSA, plus this backlog and the 4 Buyer GTM docs refresh | **In progress** |

Public demo: the public MMIT demo host still serves `26.5.0-beta.1`; refresh is planned with the `27.0.0-beta.1` landmark.

---

## 2. Active Engineering Wave (Free / Autonomous)

All items here are free and pre-approved; no per-item approval is needed.

### 2.1 Live zero-key federal & cyber API sync
Endpoints verified live (HTTP 200) by the credential research pass. Goal: GovCon and vulnerability checks can pull real public data instead of only seeded rows.

| Source | Use | Status |
|---|---|---|
| SAM.gov Exclusions v4 and Entities v3 | FAR 9.4 debarment and SAM registration checks | **Queued** |
| USAspending v2 | Federal award and past-performance intel | **Queued** |
| eCFR v1 | Clause text currency for FAR / DFARS auditors | **Queued** |
| Federal Register v1 | Rule change watch for compliance baselines | **Queued** |
| CISA KEV | Known exploited vulnerability remediation SLAs and EDL feeds | **Queued** |
| NVD 2.0 | CVE detail enrichment | **Queued** |
| FIRST EPSS v1 | Exploit probability scoring | **Queued** |

### 2.2 Additional GovCon & enterprise modules
- Continue GovCon business systems and supply-chain auditors after Certification Pack v29. **Queued**
- Server posture waves beyond the 1,700 Server / 1,800 Combined landmark. **Queued**
- Firewall enterprise protocol suites after FWV157. **Queued**
- Rich demo seed data for every new module. **In progress**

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
| G1 | Schema upgrade & zero-data-loss migration | Upgrade an existing `1.6.0-beta.1` database (including the lab instance) to current; row counts and key records match before and after; app starts cleanly; rollback copy kept | **Queued** |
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
| Live cloud account posture tests (AWS / Azure / GCP) | No cloud test accounts available | **On hold** |
| Short-lived cloud FIPS proof host | Depends on cloud accounts | **On hold** |
| `B-77` | Parked | **On hold** |
| `B-79` | Parked | **On hold** |
| M365 / Azure Free | Dropped | Dropped |
| Discord | Dropped | Dropped |
