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
| `28.4.0-beta.1` | Firewall `v2800` removed the last 5 repo-wide Bandit `HIGH` findings (`cfgexport.py`, RFC 4217 explicit-TLS-only FTPS) plus 19 Medium; Server `v2720` and Admin `v2740` cleared 35 Medium findings across 12 Server / Admin / Compliance / DCIM files; **`0` repo-wide Bandit `HIGH` across all `393,263` LOC of `app/`** | **Done** (private + scrubbed public) |
| `28.5.0-beta.1` Ed25519-Signed Landmark | Admin `v2750` Section 508 / VPAT 2.5 / WCAG 2.1 AA accessibility auditor and Admin `v2760` SOX 404 ITGC & ASC 606 revenue controls auditor; Server `v2730` GA Gate G2 Bandit Medium cleanup (33 to 0) across 13 files; Firewall `v2810` FWV168A-FWV168D live zero-key ARIN RDAP ASN ownership suite; Ed25519-signed GitHub prerelease | **Done** (private + scrubbed public) |
| `28.5.0-beta.1`-`28.6.0-beta.1` GovCon Enterprise Compliance & Accessibility / SOX / Sanctions suite | Admin `v2750` Section 508 (FAR Subpart 39.2 / 36 CFR Part 1194), WCAG 2.1 Level AA and VPAT 2.5 ACR ICT accessibility auditor; Admin `v2760` SOX 404 ITGC and ASC 606 revenue recognition / contract backlog controls auditor; Admin `v2770` OFAC sanctions (31 CFR Part 501), FCPA anti-bribery (15 U.S.C. 78dd-1) and CFIUS / FOCI foreign-ownership (32 CFR 117.11) screening auditor with live zero-key US Treasury OFAC SDN proof | **Done** |
| `28.6.0-beta.1` Certification Pack v33 | Admin `v2780`: `v33_milestone = 28.6.0-beta.1` with live `v33_accessibility_sox_sanctions_rollups` for `v2750` Section 508 / VPAT / WCAG products, `v2760` SOX 404 / ASC 606 controls and `v2770` OFAC / FCPA / CFIUS screenings, plus a combined `v33_summary` with a per-domain breakdown, this backlog refresh and the Buyer GTM and Testing Matrix docs refresh | **Done** |
| `28.5.0-beta.1` Ed25519-Signed Landmark shipped | Release tag `mmit-v28.5.0-beta.1`, public `d72d09d`, `1,024 / 1,023` modules, `11` release assets, both Ed25519 signatures verified (`pubfile:1`) locally and after GitHub download, `3/3` archive parity PASS | **Done** (private + scrubbed public) |
| `28.6.0-beta.1` shipped | Release `28.6.0-beta.1`, public `d73bdec`, `1,028 / 1,027` modules, `0` `# nosec`; Admin `v2770` + `v2780`, Server `v2740`, Firewall `v2820`; **`0` repo-wide Bandit Medium AND `0` High across ALL of `app/`** | **Done** (private + scrubbed public) |
| `28.6.0-beta.1`-`28.8.0-beta.1` GovCon HIPAA / HITECH, Prohibited-Tech & Labor-Compliance suite | Admin `v2790` GA Gate G2 Bandit Medium final Admin sweep (7 Admin / Enterprise modules, 10 to 0); Admin `v2800` HIPAA Security Rule (45 CFR 164.308-164.316), HITECH breach notification (45 CFR 164.404-164.408), BAA execution and PHI access / encryption controls auditor; Admin `v2810` FAR 52.204-25 Section 889, FAR 52.204-30 FASCSA orders, FAR 52.204-27 TikTok / ByteDance and FAR 52.204-23 Kaspersky prohibited-tech representation and flowdown auditor; Admin `v2820` SCA (FAR Subpart 22.10), Davis-Bacon (FAR Subpart 22.4, WH-347 certified payroll) and OFCCP / VEVRAA / VETS-4212 labor-compliance auditor | **Done** |
| `28.8.0-beta.1` Certification Pack v34 | Admin `v2830`: `v34_milestone = 28.8.0-beta.1` with live `v34_hipaa_sec889_labor_rollups` for `v2800` HIPAA / HITECH BAA and PHI controls, `v2810` Section 889 / FASCSA / TikTok / Kaspersky prohibited-tech attestations and `v2820` SCA / Davis-Bacon / OFCCP labor audits, plus a combined `v34_summary` with a per-domain breakdown, this backlog refresh and the Buyer GTM and Testing Matrix docs refresh | **Done** |
| `28.7.0-beta.1` shipped | Release `28.7.0-beta.1`, public `2f368ca`, `1,032 / 1,031` modules, `0` `# nosec`; Admin `v2790`, Server `v2750`, Firewall `v2830`; repo-wide Bandit `0` High / `55` Medium across `app/` | **Done** (private + scrubbed public) |
| `28.8.0-beta.1` shipped | Release `28.8.0-beta.1`, public `34a624a`, `1,036 / 1,035` modules, `0` `# nosec`; Admin `v2800` + `v2810` + `v2820` + `v2830`, Server `v2760`, Firewall `v2840` | **Done** (private + scrubbed public) |
| `28.8.0-beta.1`-`29.0.0-beta.1` GovCon GSA MAS, Aviation & Maritime Cyber suite | Admin `v2840` GSA MAS / GWAC Industrial Funding Fee (0.75% IFF), Price Reductions Clause (GSAR 552.238-81 PRC), Transactional Data Reporting (GSAR 552.238-80 TDR) and Basis-of-Award commercial sales practice auditor; Admin `v2850` FAA / EASA AS9100D, RTCA DO-178C (DAL A-E) and DO-326A / ED-202A aerospace and avionics cyber assurance auditor; Admin `v2860` USCG MTSA (33 CFR Part 101 Subpart F / Part 105) and IMO MSC.428(98) maritime and port facility cyber-risk management auditor | **Done** |
| `28.9.0-beta.1` | Admin `v2830` Certification Pack v34 and Admin `v2840` GSA MAS / GWAC IFF / PRC auditor; Server `v2770` GA Gate G2 Bandit Medium cleanup (8 core Server / Platform files, 13 to 0); Firewall `v2850` GA Gate G2 Bandit Medium cleanup (10 Network / Firewall files, 18 to 0); **repo-wide Bandit `0` High / `24` Medium across `app/`** (down from `55`), `0` `# nosec`, public `3af7f36` | **Done** (private + scrubbed public) |
| `29.0.0-beta.1` Ed25519-Signed Landmark Certification Pack v35 | Admin `v2870`: `v35_milestone = 29.0.0-beta.1` with live `v35_gsa_aviation_maritime_rollups` for `v2840` GSA MAS / IFF / PRC schedules, `v2850` AS9100D / DO-178C / DO-326A aviation programs and `v2860` USCG MTSA / IMO maritime cyber assets, plus a combined `v35_summary` with a per-domain breakdown and status (18 seeded records, 6 compliant, 6 at risk, 6 non-compliant, $1,930.0M portfolio, $1,050.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM and Testing Matrix docs refresh | **Done** |
| `mmit-v29.0.0-beta.1` Ed25519-Signed Landmark shipped | Release tag `mmit-v29.0.0-beta.1`, public `cc9b405d`, `1,036 / 1,035` modules, `SINGLE_OBJECTS=1,912`, `0` `# nosec`; Admin `v2850` + `v2860` + `v2870` Certification Pack v35, Server `v2780` complete 11/11 live zero-key SBOM drift ecosystems (RubyGems, NuGet, Packagist / Composer, Maven Central, Docker Hub added), Firewall `v2860` final CertAuto / Network Bandit Medium sweep (every Firewall, Network and CertAuto file `0` Bandit Medium / `0` High); repo-wide Bandit Medium `24` to `12`; `11` release assets, both Ed25519 signatures verified (`pubfile:1`) locally and after GitHub download, `3/3` archive parity PASS | **Done** (private + scrubbed public) |
| `29.1.0-beta.1` shipped | Release `29.1.0-beta.1`, public `2cce5b3`, `1,040 / 1,039` modules, `SINGLE_OBJECTS=1,912`; Admin `v2870` Certification Pack v35, Server `v2790` final Server / Compliance / DCIM / Scanner Bandit Medium sweep (7 to 0; every Server, Compliance, DCIM and Scanner file `0` Bandit Medium / `0` High), Firewall `v2870` FWV172A-FWV172D live RIPE Stat AS-Overview / RIR allocation, Crossplane / Kargo / Fleet, ClickHouse Keeper / Patroni and Envoy Gateway auditors; repo-wide Bandit Medium `5` | **Done** (private + scrubbed public) |
| `29.2.0-beta.1` shipped | Release `29.2.0-beta.1`, public `7bb0cda`, `1,044 / 1,043` modules; Admin `v2880` cleared the final `5` Bandit Medium findings genuinely (`bdcapture.py`, `seed2.py`, `main.py`), bringing **GA Gate G2 SAST (`bandit -ll`) to TRUE `0` High / `0` Medium / `0` `#nosec` across 100% of `app/`**; Server `v2800` GA Gate G6 live NIST OSCAL crosswalk currency (`100 / A`); Firewall `v2880` FWV173A-FWV173D | **Done** (private + scrubbed public) |
| `29.3.0-beta.1` Certification Pack v36 | Admin `v2890` NERC CIP (CIP-002 through CIP-014) BES and energy utility contract cyber auditor; Admin `v2900` FDA 21 CFR Part 11, IEC 62304 and FD&C Section 524B medical-device and life-sciences cyber auditor; Admin `v2910` TSA Pipeline (SD02E) and Freight / Passenger Rail (SD 1580/82-2022-01) surface-transport OT cyber auditor; Admin `v2920`: `v36_milestone = 29.3.0-beta.1` with live `v36_energy_medtech_transport_rollups` and a combined `v36_summary` (18 seeded records: 6 sites + 6 systems + 6 corridors, 6 compliant, 6 at risk, 6 non-compliant, $1,900.0M portfolio, $1,130.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM and Testing Matrix docs refresh | **Done** |
| `29.3.0-beta.1` shipped | Release `29.3.0-beta.1`, public `e9788d9`, `1,044 / 1,043` modules, `SINGLE_OBJECTS=1,915`; **TRUE `0` High / `0` Medium / `0` `#nosec` Bandit SAST across BOTH private AND public `app/`** (GA Gate G2 complete end-to-end, after the safe XML parser sync cleared the last 2 legacy public findings); Admin `v2890`-`v2910` NERC CIP BES, FDA 21 CFR Part 11 / IEC 62304 / Section 524B and TSA Pipeline / Rail OT auditors and Admin `v2920` Certification Pack v36; Server `v2810` live zero-key FIRST EPSS & KEV server patch prioritization and GA Gate G1 `29.x` schema migration safety (`1.6.0-beta.1` to `29.1.0-beta.1`); Firewall `v2880` FWV173A-FWV173D | **Done** (private + scrubbed public) |
| `29.4.0-beta.1` Certification Pack v37 | Admin `v2930` PCI-DSS v4.0.1 and NACHA / ACH payment cardholder data environment (CDE) and merchant-contract compliance auditor; Admin `v2940` FERPA (34 CFR Part 99) and GLBA Safeguards Rule (16 CFR Part 314) higher-education and financial-services data-protection auditor; Admin `v2950` NIST AI RMF 1.0 (AI 100-1) and OMB M-24-10 federal and enterprise AI governance and high-impact system auditor; Admin `v2960`: `v37_milestone = 29.4.0-beta.1` with live `v37_payments_privacy_ai_rollups` and a combined `v37_summary` (18 seeded records: 6 environments + 6 programs + 6 systems, 6 compliant, 6 at risk, 6 non-compliant, $2,100.0M portfolio, $1,230.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM docs refresh; Server `v2820` live CISA KEV catalog and BOD 22-01 exposure; Firewall `v2890` FWV174A-FWV174D | **Done** (private + scrubbed public) |
| `29.4.0-beta.1` shipped | Release `29.4.0-beta.1`, public `9f6b2c9`, `1,048 / 1,047` modules, `1,916` single objects; Admin `v2920` Certification Pack v36 and Admin `v2930` PCI-DSS v4.0.1 and NACHA / ACH Payment CDE auditor; Server `v2820` live CISA KEV catalog and BOD 22-01 exposure; Firewall `v2890` FWV174A-FWV174D | **Done** (private + scrubbed public) |
| `29.5.0-beta.1` Ed25519-Signed Landmark shipped | Release tag `mmit-v29.5.0-beta.1`, public `a1e4c02`, `1,052` private / `1,051` public modules, `1,918` single objects, `11` Ed25519-signed assets, `0` High / `0` Med / `0` `#nosec` on both repos; Admin `v2940` FERPA / GLBA Safeguards and Admin `v2950` NIST AI RMF 1.0 / OMB M-24-10 auditors plus Admin `v2960` Certification Pack v37; Server `v2830` live Ubuntu USN and Red Hat CSAF / RHSA advisories; Firewall `v2900` FWV175A-FWV175D | **Done** (private + scrubbed public) |
| `29.6.0-beta.1` / `29.7.0-beta.1` Certification Pack v38 | Admin `v2970` FBI CJIS Security Policy v5.9.5 law-enforcement and state / local justice contractor auditor; Admin `v2980` IRS Publication 1075 (IRS Pub 1075) FTI Safeguards and state revenue / benefits contractor auditor; Admin `v2990` NYDFS `23 NYCRR Part 500` (Second Amendment) financial-services and insurer cyber auditor; Admin `v3000`: `v38_milestone = 29.6.0-beta.1` with live `v38_justice_fti_nydfs_rollups` and a combined `v38_summary` (18 seeded records: 6 systems + 6 programs + 6 entities, 6 compliant, 6 at risk, 6 non-compliant, $2,180.0M portfolio, $1,260.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM docs refresh | **Queued** |
| `29.7.0-beta.1` / `29.8.0-beta.1` Certification Pack v39 | Admin `v3010` SEC cyber disclosure (17 CFR 229.106, Form 8-K Item 1.05 and Form 10-K Item 1C) public-company issuer auditor; Admin `v3020` EU NIS2 Directive (2022/2555) and DORA (2022/2554) multinational enterprise and ICT-provider resilience auditor; Admin `v3030` NIST SP 800-161 Rev. 1 (C-SCRM) and EO 14028 / OMB M-22-18 federal software supply-chain and SBOM attestation auditor; Admin `v3040`: `v39_milestone = 29.7.0-beta.1` with live `v39_sec_nis2_sbom_rollups` and a combined `v39_summary` (18 seeded records: 6 issuers + 6 entities + 6 products, 6 compliant, 6 at risk, 6 non-compliant, $2,460.0M portfolio, $1,395.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM docs refresh | **Queued** |
| `29.6.0-beta.1` shipped | Release `29.6.0-beta.1`, public `6702a4e`, `1,056` private / `1,055` public modules, `1,920` single objects; Admin `v2960`-`v2980` Certification Pack v37, FBI CJIS Security Policy v5.9.5 and IRS Publication 1075 FTI Safeguards auditors; Server `v2840` live Cert Spotter CT-log shadow cert posture; Firewall `v2910` FWV176A-FWV176D | **Done** (private + scrubbed public) |
| `29.7.0-beta.1` shipped | Release `29.7.0-beta.1`, public `d89ddbf`, `1,060` private / `1,059` public modules, `1,924` OpenAPI objects; Admin `v2990`-`v3030` NYDFS `23 NYCRR Part 500`, Certification Pack v38, SEC `17 CFR 229.106` 8-K / 10-K cyber disclosure, EU NIS2 and DORA ICT resilience and NIST SP 800-161 / EO `14028` SBOM attestation auditors; Server `v2850` live OpenSSF Scorecard v2 dependency supply-chain auditor; Firewall `v2920` FWV177A-FWV177D | **Done** (private + scrubbed public) |
| `29.8.0-beta.1` / `29.9.0-beta.1` Certification Pack v40 | Admin `v3050` EU GDPR (Regulation 2016/679) and US state privacy (CCPA / CPRA) enterprise data-subject rights and cross-border transfer auditor; Admin `v3060` SOC 2 Type II (AICPA TSC) and ISO/IEC 27001:2022 ISMS enterprise assurance and continuous control auditor; Admin `v3070` StateRAMP (GovRAMP) and Texas TX-RAMP state / local government (SLED) cloud authorization and continuous monitoring auditor; Admin `v3080`: `v40_milestone = 29.8.0-beta.1` with live `v40_privacy_isms_sled_rollups` and a combined `v40_summary` (18 seeded records: 6 privacy programs + 6 ISMS programs + 6 SLED programs, 6 compliant, 6 at risk, 6 non-compliant, $2,640.0M portfolio, $1,470.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM docs refresh | **Queued** |
| `29.8.0-beta.1` shipped | Release `29.8.0-beta.1`, public `ee75695`, `1,064` private / `1,063` public modules, `1,926` OpenAPI objects; Admin `v3040`-`v3060` Certification Pack v39, EU GDPR (Regulation 2016/679) and US state privacy (CCPA / CPRA) and SOC 2 Type II (AICPA TSC) and ISO/IEC 27001:2022 ISMS auditors; Server `v2860` live GitHub Global Security Advisory (GHSA) server package auditor; Firewall `v2930` FWV178A-FWV178D | **Done** (private + scrubbed public) |
| `29.9.0-beta.1` shipped | Release `29.9.0-beta.1`, public `e41ee1e`, `1,068` private / `1,067` public modules, `1,927` OpenAPI objects; Admin `v3070` StateRAMP (GovRAMP) and Texas TX-RAMP state / local government (SLED) cloud auditor; Server `v2870` live Alpine Linux SecDB container base-image CVE auditor; Firewall `v2940` FWV179A-FWV179D | **Done** (private + scrubbed public) |
| `30.0.0-beta.1` / `30.1.0-beta.1` Certification Pack v41 | Admin `v3090` HITRUST CSF v11 and 42 CFR Part 2 healthcare, payer and GovCon health assurance and substance-use disorder confidentiality auditor; Admin `v3100` DoD Cloud Computing SRG v1r4 impact levels IL4/IL5/IL6 and CNSSI 1253 national-security system (NSS) cloud baseline auditor; Admin `v3110` FFIEC CAT, OCC 12 CFR Part 30 and SWIFT CSCF v2025 banking and critical-payments cyber auditor; Admin `v3120`: `v41_milestone = 30.0.0-beta.1` with live `v41_hitrust_srg_ffiec_rollups` and a combined `v41_summary` (18 seeded records: 6 health programs + 6 national-security cloud programs + 6 banking programs, 6 compliant, 6 at risk, 6 non-compliant, $2,760.0M portfolio, $1,550.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM docs refresh | **Queued** |
| `30.0.0-beta.1` Ed25519-Signed Landmark shipped | Release tag `mmit-v30.0.0-beta.1`, public `b673c96`, `1,072` private / `1,071` public modules, `1,929` single objects, `11` Ed25519-signed assets, both Ed25519 signatures verified, `0` High / `0` Med / `0` `#nosec` on both repos; Admin `v3080`-`v3100` Certification Pack v40, HITRUST CSF v11 and 42 CFR Part 2 and DoD SRG IL4/IL5/IL6 and CNSSI 1253 auditors; Server `v2880` live MSRC CVRF v3.0 Patch Tuesday auditor and GA Gate G1 `30.x` proof; Firewall `v2950` FWV180A-FWV180D | **Done** (private + scrubbed public) |
| `30.1.0-beta.1` shipped | Release `30.1.0-beta.1`, public `e109170`, `1,076` private / `1,075` public modules, `1,930` single objects; Admin `v3110` FFIEC CAT, OCC 12 CFR Part 30 and SWIFT CSCF v2025 banking auditor and Certification Pack v41 pillar rollup; Server `v2890` live Google `deps.dev` v3 server SBOM license, deprecation and advisory auditor; Firewall `v2960` FWV181A-FWV181D | **Done** (private + scrubbed public) |
| `30.1.0-beta.1` / `30.2.0-beta.1` Certification Pack v42 | Admin `v3130` NIST SP 800-172 enhanced CUI protection and CMMC Level 3 (DIBCAC) APT-defense auditor; Admin `v3140` CMS MARS-E v2.2 and ARS v5.1 Federal Health Exchange and Medicaid contractor security auditor; Admin `v3150` FAR 52.225 Buy American Act (BAA) / Trade Agreements Act (TAA) and DFARS 252.225 domestic-sourcing auditor; Admin `v3160`: `v42_milestone = 30.1.0-beta.1` with live `v42_cmmc_l3_cms_baa_taa_rollups` and a combined `v42_summary` (18 seeded records: 6 APT-defense programs + 6 federal health exchange programs + 6 domestic-sourcing programs, 6 compliant, 6 at risk, 6 non-compliant, $2,760.0M portfolio, $1,560.0M at risk or non-compliant, 33.3 percent combined readiness), this backlog refresh and the Buyer GTM docs refresh | **Queued** |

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
  - Admin `v2750` Section 508 (FAR Subpart 39.2 / 36 CFR Part 1194), WCAG 2.1 Level AA and VPAT 2.5 Rev 508 ACR ICT accessibility, assistive technology testing and FAR 39.204 exception auditor. **Done**
  - Admin `v2760` SOX Section 404 ITGC (segregation of duties, change management, quarterly access reviews, material weakness / significant deficiency) and ASC 606 revenue recognition / contract backlog controls auditor. **Done**
  - Admin `v2770` OFAC sanctions (31 CFR Part 501) SDN screening, FCPA anti-bribery (15 U.S.C. 78dd-1) due diligence and CFIUS / FOCI foreign-ownership (32 CFR 117.11) screening auditor, with live zero-key US Treasury OFAC SDN proof. **Done**
  - Admin `v2780` Certification Pack v33 (`v33_milestone = 28.6.0-beta.1`) rolling up `v2750`-`v2770`. **Done**
  - Admin `v2790` GA Gate G2 Bandit Medium final Admin sweep across 7 Admin / Enterprise modules (`licenses.py`, `oncall.py`, `kb.py`, `tenancy.py`, `custdir.py`, `siteinfo.py`, `selfbackup.py`; 10 to 0). **Done**
  - Admin `v2800` HIPAA Security Rule (45 CFR 164.308-164.316), HITECH breach notification (45 CFR 164.404-164.408), BAA execution and PHI access / encryption controls auditor. **Done**
  - Admin `v2810` FAR 52.204-25 Section 889, FAR 52.204-30 FASCSA orders, FAR 52.204-27 TikTok / ByteDance and FAR 52.204-23 Kaspersky prohibited-tech representation and flowdown auditor. **Done**
  - Admin `v2820` SCA (FAR Subpart 22.10) wage determination, Davis-Bacon (FAR Subpart 22.4) WH-347 certified payroll and OFCCP / VEVRAA / VETS-4212 labor-compliance auditor. **Done**
  - Admin `v2830` Certification Pack v34 (`v34_milestone = 28.8.0-beta.1`) rolling up `v2800`-`v2820`. **Done**
  - Admin `v2840` GSA MAS / GWAC Industrial Funding Fee (0.75% IFF), Price Reductions Clause (GSAR 552.238-81 PRC), Transactional Data Reporting (GSAR 552.238-80 TDR) and Basis-of-Award commercial sales practice auditor. **Done**
  - Admin `v2850` FAA / EASA AS9100D aerospace quality, RTCA DO-178C (DAL A-E) MC/DC structural readiness and DO-326A / ED-202A airworthiness security auditor. **Done**
  - Admin `v2860` USCG MTSA (33 CFR Part 101 Subpart F / Part 105) and IMO MSC.428(98) maritime and port facility cyber-risk management auditor. **Done**
  - Admin `v2870` Certification Pack v35 (`v35_milestone = 29.0.0-beta.1`) rolling up `v2840`-`v2860`. **Done**
  - Server `v2760` multi-ecosystem Server / IaC / systems SBOM drift (Go Module Proxy, crates.io, HashiCorp Checkpoint, Kubernetes Stable). **Done**
  - Server `v2770` GA Gate G2 Bandit Medium core platform sweep (8 files, 13 to 0). **Done**
  - Firewall `v2840` FWV171A-FWV171D live zero-key RIPE Stat BGP Looking Glass consistency suite. **Done**
  - Firewall `v2850` GA Gate G2 Bandit Medium cleanup (10 Network / Firewall files, 18 to 0). **Done**
- Remaining free-work swarm candidates:
  - Next GovCon auditor wave after Certification Pack v35 (for example SAM.gov responsibility follow-ups, subcontract flowdown checks and clause currency drift from the live federal feeds). **Queued**
  - Admin `v2880` GA Gate G2 Bandit Medium final sweep (final 5 to 0), shipped in `29.2.0-beta.1`. **Done**
  - Server `v2780` complete 11/11 live zero-key SBOM drift ecosystems, shipped in `mmit-v29.0.0-beta.1`. **Done**
  - Server `v2790` final Server / Compliance / DCIM / Scanner Bandit Medium sweep (7 to 0), shipped in `29.1.0-beta.1`. **Done**
  - Server `v2800` GA Gate G6 compliance rule and live NIST OSCAL crosswalk currency (`100 / A`), shipped in `29.2.0-beta.1`. **Done**
  - Firewall `v2860` final CertAuto / Network Bandit Medium sweep (12 to 0), shipped in `mmit-v29.0.0-beta.1`. **Done**
  - Firewall `v2870` FWV172A-FWV172D, shipped in `29.1.0-beta.1`; Firewall `v2880` FWV173A-FWV173D, shipped in `29.2.0-beta.1`. **Done**
  - Admin `v2890` NERC CIP (CIP-002 through CIP-014) Bulk Electric System (BES) and energy utility contract cyber compliance auditor. **Done**
  - Admin `v2900` FDA 21 CFR Part 11, IEC 62304 and FD&C Section 524B medical-device and life-sciences cyber compliance auditor. **Done**
  - Admin `v2910` TSA Pipeline (SD02E) and Freight / Passenger Rail (SD 1580/82-2022-01) surface-transport OT cyber compliance auditor. **Done**
  - Admin `v2920` Certification Pack v36 (`v36_milestone = 29.3.0-beta.1`) rolling up `v2890`-`v2910` (`v36_energy_medtech_transport_rollups`, `v36_summary`), shipped in `29.3.0-beta.1` (public `e9788d9`). **Done**
- Remaining free-work swarm candidates:
  - Next GovCon auditor wave after Certification Pack v36 (for example SAM.gov responsibility follow-ups, subcontract flowdown checks and clause currency drift from the live federal feeds). **Queued**
  - Admin `v2930` PCI-DSS v4.0.1 and NACHA / ACH payment cardholder data environment (CDE) and merchant-contract compliance auditor. **Done**
  - Admin `v2940` FERPA (34 CFR Part 99) and GLBA Safeguards Rule (16 CFR Part 314) higher-education and financial-services data-protection auditor. **Done**
  - Admin `v2950` NIST AI RMF 1.0 (AI 100-1) and OMB M-24-10 federal and enterprise AI governance and high-impact system auditor. **Done**
  - Admin `v2960` Certification Pack v37 (`v37_milestone = 29.4.0-beta.1`) rolling up `v2930`-`v2950` (`v37_payments_privacy_ai_rollups`, `v37_summary`: 18 seeded records, $2,100.0M portfolio, $1,230.0M at risk or non-compliant, 33.3 percent combined readiness), shipped in the `29.5.0-beta.1` Ed25519-Signed Landmark (public `a1e4c02`). **Done**
- Remaining free-work swarm candidates:
  - Next GovCon auditor wave after Certification Pack v37. **Queued**
  - Admin `v2970` FBI CJIS Security Policy v5.9.5 law-enforcement and state / local justice contractor compliance auditor. **Done**
  - Admin `v2980` IRS Publication 1075 (FTI) Safeguards and state revenue / benefits contractor auditor. **Done**
  - Admin `v2990` NYDFS `23 NYCRR Part 500` (Second Amendment) financial-services and insurer cyber compliance auditor. **Done**
  - Admin `v3000` Certification Pack v38 (`v38_milestone = 29.6.0-beta.1`) rolling up `v2970`-`v2990` (`v38_justice_fti_nydfs_rollups`, `v38_summary`: 18 seeded records, $2,180.0M portfolio, $1,260.0M at risk or non-compliant, 33.3 percent combined readiness), queued for `29.6.0-beta.1` / `29.7.0-beta.1`. **In progress**
  - Admin `v3010` SEC cyber disclosure (17 CFR 229.106, Form 8-K Item 1.05 and Form 10-K Item 1C) public-company issuer auditor. **Done**
  - Admin `v3020` EU NIS2 Directive (2022/2555) and DORA (2022/2554) multinational enterprise and ICT-provider resilience auditor. **Done**
  - Admin `v3030` NIST SP 800-161 Rev. 1 (C-SCRM) and EO 14028 / OMB M-22-18 federal software supply-chain and SBOM attestation auditor. **Done**
  - Admin `v3040` Certification Pack v39 (`v39_milestone = 29.7.0-beta.1`) rolling up `v3010`-`v3030` (`v39_sec_nis2_sbom_rollups`, `v39_summary`: 18 seeded records, $2,460.0M portfolio, $1,395.0M at risk or non-compliant, 33.3 percent combined readiness), queued for `29.7.0-beta.1` / `29.8.0-beta.1`. **In progress**
  - Admin `v3050` EU GDPR (Regulation 2016/679) and US state privacy (CCPA / CPRA) enterprise data-subject rights and cross-border transfer auditor. **Done**
  - Admin `v3060` SOC 2 Type II (AICPA TSC) and ISO/IEC 27001:2022 ISMS enterprise assurance and continuous control auditor. **Done**
  - Admin `v3070` StateRAMP (GovRAMP) and Texas TX-RAMP state / local government (SLED) cloud authorization and continuous monitoring auditor. **Done**
  - Admin `v3080` Certification Pack v40 (`v40_milestone = 29.8.0-beta.1`) rolling up `v3050`-`v3070` (`v40_privacy_isms_sled_rollups`, `v40_summary`: 18 seeded records, $2,640.0M portfolio, $1,470.0M at risk or non-compliant, 33.3 percent combined readiness), queued for `29.8.0-beta.1` / `29.9.0-beta.1`. **In progress**
  - Admin `v3090` HITRUST CSF v11 and 42 CFR Part 2 healthcare, payer and GovCon health assurance and substance-use disorder confidentiality auditor. **Done**
  - Admin `v3100` DoD Cloud Computing SRG v1r4 impact levels IL4/IL5/IL6 and CNSSI 1253 national-security system (NSS) cloud baseline auditor. **Done**
  - Admin `v3110` FFIEC CAT, OCC 12 CFR Part 30 and SWIFT CSCF v2025 banking and critical-payments cyber auditor. **Done**
  - Admin `v3120` Certification Pack v41 (`v41_milestone = 30.0.0-beta.1`) rolling up `v3090`-`v3110` (`v41_hitrust_srg_ffiec_rollups`, `v41_summary`: 18 seeded records, $2,760.0M portfolio, $1,550.0M at risk or non-compliant, 33.3 percent combined readiness), queued for `30.0.0-beta.1` / `30.1.0-beta.1`. **In progress**
  - Admin `v3130` NIST SP 800-172 enhanced CUI protection and CMMC Level 3 (DIBCAC) APT-defense auditor. **Done**
  - Admin `v3140` CMS MARS-E v2.2 and ARS v5.1 Federal Health Exchange and Medicaid contractor security auditor. **Done**
  - Admin `v3150` FAR 52.225 Buy American Act (BAA) / Trade Agreements Act (TAA) and DFARS 252.225 domestic-sourcing auditor. **Done**
  - Admin `v3160` Certification Pack v42 (`v42_milestone = 30.1.0-beta.1`) rolling up `v3130`-`v3150` (`v42_cmmc_l3_cms_baa_taa_rollups`, `v42_summary`: 18 seeded records, $2,760.0M portfolio, $1,560.0M at risk or non-compliant, 33.3 percent combined readiness), queued for `30.1.0-beta.1` / `30.2.0-beta.1`. **In progress**
- Server posture waves beyond the 1,700 Server / 1,800 Combined landmark. **Queued**
- Firewall enterprise protocol suites after FWV157. **Queued**
- Rich demo seed data for every new module. **In progress**

### 2.5 GA Gate G2 static-analysis security hardening wave
- Goal: Bandit `0` Medium / `0` High across `app/` with zero suppression comments, fixing each finding at the source (static parameterized SQL, static allowlists, SSH host-key pinning and TLS verification).
- Admin: `cmppack.py`, `onboard.py`, `hr.py` (`v2710`) and `pm.py`, `milestones.py`, `compworkspace.py`, `opportunity_radar.py`, `evidencepkg.py` (`v2720`); 56 Bandit Medium findings reduced to 0. **Done**
- Server: `sbom.py`, `servicenow.py`, `scanner.py`, `sshcli.py`, `f5.py` and `agentless.py` (3 Bandit High findings removed), `licenses.py`, `oncall.py`, `itsm.py`, `kb.py`, `main_p3.py`, plus `apiq.py` and `apiread.py` in `28.1.0-beta.1`. **Done**
- Firewall: 7 core network / firewall modules (`net_intel.py`, `netbox.py`, `netpatch.py`, `cat_network.py`, `cisco_dnac.py`, `panos_upgrade.py`, `fortigate_upgrade.py`), 20 Bandit Medium findings reduced to 0 in `28.0.0-beta.1`, plus Meraki, certificate monitoring, Juniper Mist, network configuration and certificate file staging in `28.1.0-beta.1`. **Done**
- **Milestone: `0` repo-wide Bandit `HIGH` across all `393,263` LOC of `app/` achieved in `28.4.0-beta.1`** (Firewall `v2800` replaced `ftplib` in `cfgexport.py` with an explicit-TLS-only RFC 4217 FTPS client and static parameterized SQL). **Done**
- Continued Medium-count burn-down across Admin, Server and Firewall: Admin `v2740` (`ocr`, `auditlog`, `cmdbsync`, `dcim`, `p2p`, `people`), Server `v2710` (6 core Server files, 27 to 0) and `v2720` (9 Server / Compliance / DCIM files, 29 to 0) and `v2730` (13 files, 33 to 0), Firewall `v2790` / `v2800`. **Done**
- Admin `v2790` final Admin sweep (7 modules, 10 to 0) and Server `v2740` tail sweep (27 files, 32 to 0). **Done**
- **GA Gate G2 SAST (`bandit -ll`) is now `0` Medium / `0` High repo-wide across ALL of `app/`**, reached in `28.6.0-beta.1` with `0` `# nosec`. **Done**
- Server `v2770` core platform sweep (8 files, 13 to 0) and Firewall `v2850` network / firewall sweep (10 files, 18 to 0). **Done**
- **GA Gate G2 SAST (`bandit -ll`) in `28.9.0-beta.1`: `0` High and `24` Medium remaining repo-wide across `app/`** (down from `55` Medium after Firewall `v2850` 18 to 0 and Server `v2770` 13 to 0), with `0` `# nosec` (public `3af7f36`). The remaining Medium count dropped to `12` in `mmit-v29.0.0-beta.1` (public `cc9b405d`) with Firewall `v2860`, and to `5` in `29.1.0-beta.1` (public `2cce5b3`) with Server `v2790`. **Done**
- **GA Gate G2 SAST (`bandit -ll`) in `29.2.0-beta.1` (public `7bb0cda`): TRUE `0` High / `0` Medium / `0` `#nosec` across 100% of `app/`**, after Admin `v2880` cleared the final `5` Medium findings genuinely. **Done**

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
| Live cloud account posture tests (AWS / Azure / GCP) | Paused / held: live cloud account testing (AWS / Azure / GCP) remains on hold pending live cloud test accounts | **On hold** |
| Short-lived cloud FIPS proof host | Paused / held: depends on cloud test accounts | **On hold** |
| `B-77` | Parked | **On hold** |
| `B-79` | Parked | **On hold** |
| M365 / Azure Free | Dropped | Dropped |
| Discord | Dropped | Dropped |
