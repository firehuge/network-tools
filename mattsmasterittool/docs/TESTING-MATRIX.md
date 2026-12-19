# MMIT Testing & Verification Matrix

**Version:** `0.50.0-beta.1` (Public Beta) · **Updated:** 2026-12-19

Every integration and major feature below is labeled honestly with how it has been verified by the maintainers (not vendor certification). Lists are alphabetical within each table.

## Status legend

| Status | Meaning |
|---|---|
| **Live-tested (real device / lab)** | Verified end-to-end against real hardware, lab VMs, or a real self-hosted service. |
| **Live-tested (public / dev API)** | Verified end-to-end against an official vendor sandbox, developer instance, or live cloud API (cited by service name only). |
| **Simulated / automated tests** | Verified through unit, contract, or e2e test suites (or local emulators), not yet against live vendor hardware/cloud. |
| **Inferred / not live-tested** | Implemented from vendor API/CLI documentation; not yet verified against a real device or sandbox. |

---

## Network & Security Devices

| Vendor / Platform | What is covered | Verification status | Notes |
|---|---|---|---|
| Cisco ACI (APIC) | Inventory & read-only device source | **Live-tested (public / dev API)** | Verified against Cisco DevNet Always-On APIC sandbox. |
| Cisco ASA | Config parsing & STIG/compliance evidence | **Simulated / automated tests** | Deterministic parser tested on fixtures; not live-tested on ASA hardware. |
| Cisco FTD / FMC | Certificate inventory/deploy (ACR core), config/compliance | **Live-tested (real device / lab)** (certs) / **Simulated / automated tests** (controller push) | Standalone FTD cert lifecycle live-tested in lab; FMC policy push simulated. |
| Cisco IOS-XE (Catalyst / C8000V) | Inventory, config backup, STIG/compliance, cert deploy, switch-port catalog handler | **Live-tested (public / dev API)** & **Live-tested (real device / lab)** | Verified against Cisco DevNet Always-On IOS-XE sandbox and lab IOS-XE VM (standalone C8kv connector held from public beta). |
| Cisco Meraki | Cloud inventory & switch-port catalog handler | **Live-tested (public / dev API)** | Verified against Cisco Meraki developer sandbox API. |
| Cisco NX-OS | Inventory & read-only device source | **Live-tested (public / dev API)** | Verified against Cisco DevNet Always-On NX-OS sandbox. |
| F5 BIG-IP | Certificate deploy/rotation (ACR core), config/STIG parsing, VIP catalog handler | **Live-tested (real device / lab)** (certs/inventory) / **Simulated / automated tests** (catalog VIP push) | BIG-IP client-SSL cert rotation live-verified in lab. |
| Fortinet FortiGate / FortiManager | Monitoring, config backup, firmware check, STIG/compliance, cert deploy, firewall-rule catalog handler | **Live-tested (real device / lab)** (FortiGate) / **Simulated / automated tests** (FortiManager) | FortiGate 61E live-tested in lab; FortiManager ADOM push guardrail & tests verified via automated suite. |
| Juniper Junos (vSRX) | SSH/NETCONF inventory, STIG/compliance, cert deploy, firewall-rule catalog handler | **Live-tested (real device / lab)** | Verified on lab Junos vSRX VM. |
| Juniper Mist | Cloud inventory & switch-port catalog handler | **Live-tested (public / dev API)** | Verified against Juniper Mist cloud API. |
| MikroTik RouterOS (CHR) | SSH inventory, cert import | **Live-tested (real device / lab)** | Verified on lab MikroTik CHR VM. |
| Palo Alto PAN-OS & Panorama | Monitoring, config backup, firmware check, STIG/compliance, cert deploy (direct & Panorama template-stack), firewall-rule catalog handler, FIPS target | **Live-tested (real device / lab)** | Verified on lab PA-440, PA-VM, and Panorama (standalone + controller-managed). |
| pfSense | Monitoring, cert deploy, firewall-rule catalog handler | **Live-tested (real device / lab)** (certs/basic) / **Simulated / automated tests** (catalog push) | Real-status pfSense connector held from public beta; DISA has no pfSense STIG so non-FIPS compliance checks remain manual. |
| Ubiquiti UniFi | Device inventory / UI support | **Simulated / automated tests** | Simulated only; never run against live UniFi hardware. |
| VyOS | SSH inventory, cert deploy | **Live-tested (real device / lab)** | Verified on lab VyOS VM. |

---

## Server & OS Platforms

| Platform | Installer & Container | Agent & Compliance | Verification status |
|---|---|---|---|
| Fedora 45 Server (SELinux enforcing) | Native `install.sh` + rootless Podman | Linux agent 2.4.x | **Live-tested (real device / lab)** |
| macOS | Not applicable (server app is Linux/Windows) | Agent build/enrollment | **Simulated / automated tests** (pinned install not yet live-tested) |
| Rocky Linux 9.9 (SELinux enforcing, FIPS tested) | Native `install.sh` + rootless Podman | Agent, `rpm`/`dnf`, OpenSCAP, FIPS runtime tested | **Live-tested (real device / lab)** |
| Rocky Linux 10.3 (SELinux enforcing) | Native `install.sh` + rootless Podman | Agent, `rpm`/`dnf`, OpenSCAP (Rocky 10 FIPS untested) | **Live-tested (real device / lab)** |
| Ubuntu 24.04 LTS | Native `install.sh` + Docker | Agent, `apt` patch parsing, `ufw`/`nftables` & FIPS fallback | **Live-tested (real device / lab)** |
| Windows Server 2025 | Native `install-windows.ps1` (`LocalService`) | Pinned TLS agent, deterministic Windows config evidence (`secedit`/`auditpol`/`gpresult`), IIS cert deploy | **Live-tested (real device / lab)** |

---

## External Integrations (SSO, ITSM, DNS, CA, Cloud, Feeds)

| Integration | Scope | Verification status | Notes |
|---|---|---|---|
| Active Directory / AD CS | Read-only inventory / cert issuance (ACR core) | **Live-tested (real device / lab)** | Verified against lab Windows Server AD/IIS/WinRM. |
| AWS Cloud Posture (IAM, S3, EC2, SG, CloudTrail, KMS) | 16 read-only NIST 800-53 / CIS AWS checks + `/api/v1/cloud/aws/*` | **Simulated / automated tests** | Verified end-to-end against Moto (`@mock_aws`) with real `boto3` calls, tenant isolation, and missing-`boto3` fallback. |
| AWS Route 53 (DNS) | Approval-gated `dns_change` catalog fulfillment (create/verify/delete + PTR validation) | **Live-tested (public / dev API)** | Verified end-to-end against live AWS Route 53 API with isolated test record cleanup. |
| Azure Cloud Posture (IAM/MFA, Storage, Logging, Encryption, Network) | 14 read-only NIST 800-53 / CIS Azure checks + `/api/v1/cloud/azure/*` | **Simulated / automated tests** | Verified end-to-end against simulated ARM/Graph REST (`httpx.MockTransport`), FAIL->PASS transitions, tenant isolation, and Azure Gov endpoints. |
| Cloudflare DNS | Approval-gated `dns_change` catalog fulfillment | **Simulated / automated tests** | Built and unit-tested; awaiting scoped Cloudflare API token for live verification. |
| Entra ID (Azure AD) SSO | OIDC / SAML SSO | **Inferred / not live-tested** | Standards-based OIDC/SAML path; not yet live-tested against an Entra tenant. |
| GCP Cloud Posture (IAM/MFA, Storage, Logging, Encryption, Network) | 15 read-only NIST 800-53 / CIS GCP checks + `/api/v1/cloud/gcp/*` | **Simulated / automated tests** | Verified end-to-end against simulated GCP REST APIs (`httpx.MockTransport`), FAIL->PASS transitions, tenant isolation, and missing-`google-auth` fallback. |
| Google Workspace SSO | OIDC / SAML SSO | **Inferred / not live-tested** | Standards-based OIDC/SAML path; not yet live-tested against a Google Workspace tenant. |
| Internal / Lab PQC CA (WinRM HTTPS) | Approval-gated `cert_request` fulfillment (`pqc_ca`) | **Simulated / automated tests** + **Live-tested (real device / lab)** (TLS 5986 reachability & tier/extension verification) | Adapter verified against lab PQC CA scripts & WinRM 5986 TLS 1.3; full live issuance pending PC-side credential staging. |
| Jira Cloud | Opt-in beta issue sync & alert escalation with deduplication + `/api/v1` | **Live-tested (public / dev API)** | Verified end-to-end against Jira Cloud Free developer sandbox (`/rest/api/3/search/jql`, create, dedupe, cleanup). |
| Kubernetes TLS Secret (ACR 1.0.2) | Automated TLS Secret deployment & renewal (vendored ACR 1.0.2 core) | **Live-tested (real device / lab)** | Vendored ACR 1.0.2 K8s TLS Secret adapter verified against lab Kubernetes cluster. |
| Let's Encrypt / ACME | Automated certificate issuance & renewal (ACR core) | **Live-tested (public / dev API)** | Verified against Let's Encrypt staging & production (DNS-01 / ARI). |
| NetBox (CMDB / IPAM) | Read-only CMDB & IPAM sync (sites, devices, prefixes, IPs) + `/api/v1/netbox/*` | **Live-tested (public / dev API)** | Verified live against public NetBox Demo API (`v4.7.7`): idempotent sync and token masking confirmed. |
| Okta SSO | OIDC / SAML login & group mapping | **Live-tested (public / dev API)** | Verified live against Okta developer tenant. |
| PagerDuty | Opt-in beta service/incident sync & connection test + `/api/v1` | **Live-tested (public / dev API)** | Verified end-to-end against PagerDuty Free Developer sandbox (`/users`, `/services`, `/incidents`). |
| SAM.gov / Vendor Feeds | Entity / procurement lookup | **Live-tested (public / dev API)** | Verified against public SAM.gov API. |
| ServiceNow | Bidirectional ITSM / CMDB integration | **Live-tested (public / dev API)** | Verified against ServiceNow Personal Developer Instance (PDI). |

---

## Core Platform Features

| Feature Area | Verification status | Notes |
|---|---|---|
| Agent Telemetry Suite (B-92) | **Live-tested (real device / lab)** (Linux `agent/mmit-agent.sh` collector) & **Simulated / automated tests** (ingest, hygiene scrubbing, Windows/Python agents) | Tenant-scoped `/api/agent/telemetry` ingest for `agent_listeners`, `agent_nics`, `agent_routes`, `agent_hygiene` (private-key scrubbing + weak SSH key escalation), `agent_local_certs`, and `agent_sbom_snapshots`, plus `/agent-telemetry` UI verified by `test_b92_b94_telemetry_restarter.py`. |
| Application Path Tracing & SPOF Change Impact (B-95) | **Simulated / automated tests** | Offline hop solver (DNS -> PAN-OS/FortiGate/Junos/pfSense/Cisco perimeter DNAT & policy -> F5 BIG-IP VIP/pool/members -> B-91/B-92 host firewall & listeners), SPOF vs. HA scoring, `/pathtrace` UI, CSV + offline SVG SSP exports, B-34 change blast-radius integration, and `/api/v1/pathtrace*` verified by `test_b95_pathtrace.py`. |
| Approval-Gated Service Restarter (B-94) | **Simulated / automated tests** | Per-host `service_restart_allowlist`, strict service-name regex + critical-service denylist (`sshd`, `systemd-journald`, `mmit-agent`, `WinDefend`), two-person approval (self-approval blocked HTTP 403), HMAC-SHA256 signed job dispatch (`/api/agent/service-restart/pending`, `/report`), and `/service-restarter` UI verified by `test_b92_b94_telemetry_restarter.py`. |
| Auditor Assessment View & PBC Checklist (B-82) | **Simulated / automated tests** | Full unit + isolation + scoped ZIP/PDF tests passing; ready for live admin/auditor walkthrough. |
| CI AppSec Gates (B-84) | **Simulated / automated tests** | Bandit baseline, Semgrep ERROR gate, `pip-audit`, Trivy SBOM + OpenVEX, OWASP ZAP baseline templates under `docs/security/workflows/`; `test_b84_ci_security.py`. |
| Compliance Crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0) & Overlays (FedRAMP Rev 5, DoD IL4/5) | **Simulated / automated tests** | Rollup verified across all 6 network vendors + Linux/Windows fixtures; licensed standards ship IDs/crosswalks only (zero copyrighted text). |
| Compliance Workspace, NIST 800-53 / OSCAL 1.2.3, CMMC / SPRS, CIS v8.1, NIST CSF 2.0, Auditor Evidence ZIP/PDF | **Live-tested (real device / lab)** & **Simulated / automated tests** | 3-click ISSO flow verified in automated browser e2e; live scans verified on lab network & Linux hosts. |
| Container & Kubernetes Agent — DaemonSet & Sidecar (B-96) | **Simulated / automated tests** | Monitor-only `agent/mmit_container_agent.py` (node DaemonSet + sidecar modes, live `--mode sidecar --dry-run`), `POST /api/v1/containers/checkin` with secret/env/PEM scrubbing, 12 security-context & TLS finding checks, `/containers` UI, read-only `/api/v1/containers*` with `ETag`/`304`, and read-only K8s/Helm/Docker manifests verified by `test_b96_container_agent.py`. |
| CSP Hardening (`style-src-attr 'none'`), Upload Bounds & Encryption-at-Rest (B-50, B-51) | **Simulated / automated tests** | Zero inline `style=` across all 213 browser templates, bounded chunked uploads, Linux mount/SQLite at-rest check & `/api/v1/security/encryption-at-rest` verified (17/17 + e2e). |
| Database Backend Abstraction & `/api/v1` Contract Freeze (B-87) | **Simulated / automated tests** | SQLite default unchanged; opt-in SQLCipher verified against a mocked driver (lab/evaluation only); PostgreSQL schema validator translates tables/indexes over TLS `verify-full` prep (PostgreSQL not yet a runtime backend); `/api/v1` snapshot gate (78 operations, 68 paths). |
| Encrypted Database Backends Live Proof & B-84 Release Gate (B-90) | **Live-tested (real device / lab)** (local SQLCipher 4.12.0 and PostgreSQL 17.12 engines) | `test_b90_encrypted_db_live.py`: real SQLCipher driver creates the MMIT schema and runs CRUD; raw file is not readable by plain `sqlite3`; `atrest.py` reports `encrypted` / `sqlcipher`; SQLCipher-safe self-backup, restore, download copy, key-vault inventory and `PRAGMA rekey` rotation keep data and integrity. Ephemeral TLS PostgreSQL 17.12: `sslmode` disable/prefer/require rejected, verify-full and verify-ca connect over TLSv1.3, untrusted CA rejected; translated schema applied 579/637 objects (all ordinary tables and indexes, the view, FTS5 shadow tables) after fixing reserved-word columns (`end`), single-quoted identifiers, untyped columns and `WITHOUT ROWID`; remaining 58 failures are the 57 SQLite triggers and the FTS5 virtual table. Full-app PostgreSQL runtime (about 280 SQLite query files) is **not** ported and is still refused. `build_beta_release.sh` and `release.sh` run `test_b84_ci_security.py` as a release gate. |
| Hardened Deploy: `systemd`, Container, TLS 1.3 Proxy Templates (B-83) | **Live-tested (real device / lab)** & **Simulated / automated tests** | Unit/container/compose/proxy templates checked by `test_b83_hardened_deploy.py`. Live on two Ubuntu 24.04.5 LTS lab servers (systemd 255): `systemd-analyze security --offline=true` rates `deploy/systemd/mmit.service` **1.3 OK** on both, against **6.6 MEDIUM** for the stock installed unit; `systemd-analyze verify` reports no syntax errors. A host where another installed unit is unreadable to the test user no longer fails the verify check. |
| Host-Based Firewall Controller (B-91) | **Simulated / automated tests** | Desired-state host firewall management for Linux (`nftables` atomic `nft -f -` with top-of-chain loopback + established/related baseline, `ufw`, `firewalld`) and Windows (HMAC-SHA256 signed desired state + outbound `-RemotePort`), `monitor_only` vs. `managed` modes, `/host-firewall` UI, and `/api/v1/host-firewall*` verified by `test_hostfw_controller.py` and `test_hostfw_hardening.py`. |
| IRS Pub 1075 FTI Tenant Mode (B-29) | **Simulated / automated tests** | Banners, export markings, forced MFA, FIPS posture warning, and 7-year retention verified in automated suites. |
| ITIL 4 / ISO 20000-1 Ticketing, Changes, Workflow Bar, Work Notes vs Customer Comments, Change Calendar | **Live-tested (real device / lab)** & **Simulated / automated tests** | Verified with 35/35 `e2e_itil_change` + `test_itsm_servicenow_polish` suites. |
| Juniper Junos NETCONF Client, Firmware/EoL, Log Collection & Dry-Run Check (B-62) | **Live-tested (real device / lab)** | Read-only NETCONF over SSH port 830 verified against a real lab Junos 23.2R2.21 vSRX VM with zero mutations (`<hello>` handshake, `get-software-information` + EoL classification, redacted `get-log` for `messages` and `interactive-commands`, `get-configuration format="set"`, candidate diff, and `commit-configuration check`), plus offline automated suite `test_b61_b62_junos_round2.py` and read-only `GET /api/v1/network/junos/eol` and `/logs`; Junos branch EoL catalog wired into `lifecycle.py` and `GET /api/v1/lifecycle` (automated tests). |
| Juniper Junos STIG Apply-Path & Rollback (B-61) | **Simulated / automated tests** | Encrypted pre-flight backup, `commit confirmed 5` apply, auto-rollback on failed health check, and explicit rollback on `/netcfg/{aid}/junos` verified offline against a mock NETCONF server by `test_b61_b62_junos_round2.py`. Write apply/rollback not yet run against a live Junos device. |
| NIST SP 800-63B-4 Password Polish & WebAuthn/FIDO2 Passkeys (B-06) | **Simulated / automated tests** | Opt-in NIST profile, blocklist, history, opt-in passkeys/security keys (off by default) and `GET /api/v1/auth/mfa/status` verified by `test_b06_auth_webauthn.py`; virtual-authenticator browser flows not yet live-tested on hardware keys. |
| OIDC SSO (PKCE `S256`, JWKS) & mTLS/PIV Header Auth (B-85) | **Simulated / automated tests** | Break-glass local admin and fail-closed `MMIT_TRUSTED_PROXY_CIDRS` verified by `test_b85_sso_mtls.py`. |
| Perimeter vs. Host Exposure Cross-Check (B-93) | **Simulated / automated tests** | Correlates enabled PAN-OS, FortiGate, and Junos perimeter allow rules against host listening ports (`agent_listeners`/`host_listening_ports`/`asset_ports`) and B-91 host firewall policy (`managed` vs. `monitor_only`), classifying `stale_perimeter_allow`, `broad_perimeter_exposure`, `east_west_exposure`, and `verified_exposure`, with `/firewall/exposure-audit`, formula-safe CSV export, and `GET /api/v1/firewall/exposure-audit` verified by `test_b93_exposure_crosscheck.py`. |
| Release Archive Hygiene & Public-Tree Parity Gate (B-88) | **Simulated / automated tests** | `build_beta_release.sh` and `release.sh` build archives from the scrubbed public tree; `check_release_archives.py` verifies no held-back, handoff or private-only files and exact SHA-256 parity with the public tree (`test_b88_release_archive_hygiene.py`). |
| Reports Library, All-34 Report Scheduler, Webhook Delivery & Catalog Search/Favorites | **Simulated / automated tests** | All 34 reports verified schedule + Run now + 5 e2e suites. |
| REST API v1, Scoped PATs, Inbound/Outbound HMAC Webhooks (SSRF-hardened), Token Audit | **Simulated / automated tests** | Full OWASP API pass + DNS-rebinding IP-pinning verification passed. |
| Service Catalog ("Request something") Automated Fulfillment (B-81) | **Live-tested (public / dev API)** (Route 53) & **Simulated / automated tests** (Network/Server/CA handlers) | Approval-gated; controller-managed firewalls never receive direct pushes. |
| Service Dependency Map & Change Blast-Radius (B-34) | **Simulated / automated tests** | Tenant-scoped asset/service dependency CRUD, cycle-safe multi-hop blast-radius engine, offline SVG dependency map (`/service-map`), Change Management blast-radius preview, and `/api/v1/dependencies*` + `/api/v1/changes/{cid}/blast-radius` parity verified by `test_b34_service_dep_and_junos_eol.py`. |
| Signed Releases & CycloneDX 1.5 SBOM | **Live-tested (real device / lab)** | Ed25519-signed `SHA256SUMS` + `mmit-<version>.cdx.json` verified via in-app updater on lab server. |
| Upgrade, Backup/Restore, Rollback & WAL Soak (B-86) | **Live-tested (real device / lab)** & **Simulated / automated tests** | `0.42`/`0.44` upgrade fixtures, backup/restore, rollback and concurrent WAL soak verified by `e2e_upgrade_backup_restore.py` and `e2e_soak_concurrency.py`. Live runs from an isolated source copy on Ubuntu 24.04.5 LTS (Python 3.12.3, SQLite 3.45.1): upgrade/backup/restore/rollback 29/29 checks on both lab servers; 12 s WAL soak with 0 lock errors and `integrity_check` ok on both (server A: 294 ops, RSS +30.8 MiB, reads p50/p95 577/806 ms, writes p50/p95 153/410 ms; server B: 380 ops, RSS +28.9 MiB, reads p50/p95 427/815 ms, writes p50/p95 97/407 ms). Rocky Linux 9 live run of these harnesses: not yet done. |
| WCAG 2.1 AA Accessibility (B-35) | **Simulated / automated tests** | Verified with `axe-core` (`wcag2a/aa`, `wcag21a/aa`) across 13 pages/states: 0 rule hits / 0 node violations, plus live keyboard focus-trap checks. |
