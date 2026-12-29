# Matt's Master IT Tool (MMIT) — Public Beta

**Version 40.4.0-beta.1 · Public Beta · Apache-2.0 · free and open source**

MMIT is a self-hosted, offline-first IT operations, service management, and compliance platform: one web app that gives every part of an IT shop (network, servers, security/ISSO, service desk, finance, and leadership) a single pane of glass fed by live data. It replaces a pile of separate tools with one install you control.

> **Beta notice:** MMIT works and is actively tested in a lab and against vendor developer sandboxes, but it is still in beta and changing quickly. Try it in a lab or small environment first, keep backups, and send feedback through GitHub issues. MMIT is provided as-is (see [LICENSE](LICENSE) and [install/LEGAL_NOTICE.txt](install/LEGAL_NOTICE.txt)).

## Who it is for

| You are… | MMIT helps you… |
|---|---|
| Business Dev / Capture / GovCon | Run a full Tier-1 federal Capture-to-Delivery lifecycle: Opportunity Radar (SAM.gov, USAspending, Grants.gov, Federal Register), Gate 0–4 / `pWin` / Black Hat / OCI / Teaming, Section L/M RFP Shred & Color Teams (Pink/Red/Gold/White Glove), DCAA indirect-rate BOEs + live GSA CALC+ v3, Contracts/CLINs/CPARS, and DCAA timekeeping |
| Finance / TBM | See cost by customer and service, licenses, renewals, cloud spend, and end-of-life spending |
| Homelabber | Inventory, monitor, and back up everything in your lab from one place |
| IT manager | Track tickets, ITIL 4 changes, change calendars, projects, risk, and spend, with scheduled reports for leadership |
| Network engineer | Back up configs, build IPsec tunnels, map topology, review firewall rules, track IPs and circuits, and fulfill approved catalog requests |
| Security / ISSO / Auditor | Run scans, track CVEs and findings, STIG / CIS / NIST 800-53 / CSF 2.0 / FedRAMP / DoD IL4-5 / SOC 2 / ISO 27001 / HIPAA / PCI-DSS 4.0 rollups, IRS Pub 1075 FTI mode, POA&M, time-bounded Auditor Assessment Windows, and signed evidence packs |
| Server engineer | Outbound-443 agents, software inventory, Linux/Windows patch and compliance status, certificates, and automation |
| Solo IT admin / MSP | Run a multi-tenant service desk, CMDB, monitoring, and compliance stack without buying 20 tools |

## Quick start

Pick one. All three run the same app. Commands are copy-paste ready; change the port if 8080 is taken.

### Container / Docker (or Podman)

```bash
git clone https://github.com/firehuge/network-tools.git && cd network-tools/mattsmasterittool
bash install/container/install-container.sh --accept-license --port 8080
# open http://127.0.0.1:8080/  (add --bind 0.0.0.0 to reach it from other machines)
# remove:  bash install/container/install-container.sh --uninstall [--purge-data]
```

For TLS on 443 with nginx in front: `cd install/container && MMIT_ACCEPT_LICENSE=yes docker compose up -d --build` (see [install/container/README.md](install/container/README.md)). The app runs as the non-root user `mmit` and keeps its data in the `mmit-data` volume (`/data`).

### Linux (Debian / Ubuntu / Fedora / RHEL / Rocky / Alma)

The installer needs Python 3.10 or newer. On RHEL / Rocky / Alma 9 (system Python 3.9) it installs `python3.12` with `dnf` automatically.

```bash
git clone https://github.com/firehuge/network-tools.git && cd network-tools/mattsmasterittool
# Full install: nginx TLS on https://<server>/, NTP and update helpers
sudo bash install/server/install.sh --accept-license
# Or app only on a custom port (no nginx; nothing else on the server changed)
sudo bash install/server/install.sh --accept-license --standalone --port 18080 --prefix /opt/mmit-test --service mmit-test
# Uninstall:  sudo bash install/server/install.sh --uninstall [--prefix /opt/mmit-test --service mmit-test] [--purge-data]
```

Options: `--port` (`MMIT_PORT`), `--prefix`, `--service`, `--bind`, `--standalone`, `--skip-content`, `--uninstall`, `--purge-data`. Run `install.sh --help` for details.

### Windows (Server 2019 / 2022 / 2025, Windows 10 / 11)

Needs [Python 3.10+](https://www.python.org/downloads/windows/) installed for all users. In an **elevated** PowerShell from the extracted folder:

```powershell
powershell -ExecutionPolicy Bypass -File install\server\install-windows.ps1 -AcceptLicense -Port 8080
# custom folder / port:  -InstallDir C:\mmit-test -Port 18080 -TaskName "MMIT Test"   (add -OpenFirewall and -Bind 0.0.0.0 for LAN access)
# uninstall:             -Uninstall -InstallDir C:\mmit-test -TaskName "MMIT Test" [-PurgeData]
```

It creates a virtual environment and a Scheduled Task that starts MMIT at boot as `NT AUTHORITY\LocalService` (not an administrator).

### After installing

1. Open the address the installer printed. A fresh install has no default password: you are sent to **/setup/first-admin** to create the platform admin.
2. Follow **Admin → First-run checklist**.
3. Read the [User Guide](docs/USER_GUIDE.md).

### Get the latest version and verify it

- **Get the latest version:** <https://github.com/firehuge/network-tools/tree/main/mattsmasterittool>
- Releases are tagged `mmit-v<version>` on [network-tools Releases](https://github.com/firehuge/network-tools/releases) with the installer bundle (`mattsmasterittool-<version>.tar.gz` and `.zip`), the update source (`mmit-src-<version>.tar.gz`), `SHA256SUMS.txt`, signed `SHA256SUMS` + `SHA256SUMS.sig`, and a signed CycloneDX 1.5 SBOM (`mmit-<version>.cdx.json` + `.sig`). The signed `SHA256SUMS` lists both installer archives, the update source, the SBOM, the OpenAPI document, `release.json` and the public key. `SHA256SUMS.txt` is an identical copy kept for compatibility.
- Verify before installing:

```bash
tar -xzf mattsmasterittool-0.90.0-beta.1.tar.gz     # unpacks mattsmasterittool-0.90.0-beta.1/ (holds scripts/sign_sums.py)
python3 mattsmasterittool-0.90.0-beta.1/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS            # verify the installer and every other downloaded file against the signed list
python3 mattsmasterittool-0.90.0-beta.1/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify mmit-0.90.0-beta.1.cdx.json mmit-0.90.0-beta.1.cdx.json.sig
```

- Already running MMIT? Platform admins click **Check for updates** in the footer. MMIT accepts only releases signed with its pinned Ed25519 key.

---

## Tested Integrations & Verification Status

See the full, item-by-item **[Testing & Verification Matrix](docs/TESTING-MATRIX.md)** for every device vendor, OS platform, external integration, and core feature labeled honestly as:
- **Live-tested (real device / lab)** — verified on real lab hardware/VMs (PAN-OS & Panorama, FortiGate, Juniper vSRX, F5 BIG-IP, Cisco FTD/IOS-XE, MikroTik CHR, VyOS, pfSense, AD/IIS, Rocky Linux 9.9 FIPS & 10.3, Ubuntu 24.04 LTS, Fedora 45, Windows Server 2025, Kubernetes TLS Secret via ACR 1.0.2).
- **Live-tested (public / dev API)** — verified against official developer sandboxes or live APIs (Cisco DevNet APIC/IOS-XE/NX-OS, Cisco Meraki, Juniper Mist, Okta SSO, ServiceNow PDI, AWS Route 53, Jira Cloud, Let's Encrypt ACME, NetBox, PagerDuty, SAM.gov).
- **Simulated / automated tests** — verified by automated test suites/emulators (Cloudflare DNS, FortiManager/FMC controller push, Ubiquiti UniFi, Cisco ASA parser, commercial compliance crosswalks, IRS FTI mode, Auditor Assessment Windows, AWS Cloud Posture via Moto).
- **Inferred / not live-tested** — built from standards/docs, not yet live-tested (Entra ID SSO, Google Workspace SSO).

---

## Security and design highlights

- **Non-root web app.** Linux and container installs run as the system user `mmit`; Windows runs as `NT AUTHORITY\LocalService`. Root helpers live outside the app folder.
- **Encrypted credential vault.** Device passwords, API keys, SSH keys, IPsec PSKs, and tokens are encrypted at rest and never shown in full again.
- **Click-only signed updates & SBOM.** MMIT and agent updates run only when an admin clicks, verified by Ed25519 signature and SHA-256, with a signed CycloneDX 1.5 SBOM per release.
- **Everything OFF by default.** Scans, discovery, certificate checks, topology refresh, CMDB sync, patching, API writes, and config exports never run until an admin enables them.
- **Outbound-443 pull agents.** Server agents call home over pinned HTTPS 443; network appliances are monitored agentlessly (Device API, SSH, SNMPv3).
- **RBAC, tenants, SSRF & audit.** Role-based menus and strict per-tenant isolation, CSRF protection, scoped API tokens with per-tenant write toggles, SSRF-hardened pinned-IP outbound webhooks, optional MFA / SSO / CAC, IRS Pub 1075 FTI mode, and a hash-chained tamper-evident audit log.
- **New in 0.90.0-beta.1 (Public Beta).** Proposal Suite (E-03/E-04 RFP shred, compliance matrix & Content Library; E-05 Labor Pricing, BOE, Teaming & opt-in GSA CALC+), Unified Report Registry/formula-safe exports & shared list query grammar (B-12/B-13), `MMIT_FIPS=1` runtime switch & `/compliance/crypto-inventory` (B-20), import-only SCSEM/agency checklist importer (B-30), optional off-by-default local/BYO AI compliance evaluator (B-23), WCAG 2.1 AA / Section 508 pass (B-14/B-35), standardized `/api/v1/*` JSON error envelope & `docs/api/VERSIONING.md` (B-36), and strict `style-src-attr 'none'` CSP + bounded uploads (B-50). FIPS: tested on Rocky 9 FIPS; Rocky 10 untested.
- **Previously in 0.90.0-beta.1 (Public Beta).** Executive & Persona Dashboards + Quarterly Board Pack (`/exec`, `/persona`, `/exec/board-pack`, `/api/v1/exec/*`), Session Hardening (concurrent-session reject policy, per-role timeouts, `/session/lock`) and NIST SP 800-63B-4 MFA policy controls, Hardened Host Installer Profile (`install/hardened-install.sh`, `scripts/hardened_host_evidence.py`, `docs/HARDENED-INSTALL.md`), and OSCAL diff export, BOM PAN-OS/pfSense parser, and RBAC alignment fixes.

- **Previously in 0.90.0-beta.1 (Public Beta).** Service Dependency Map and change blast-radius preview (B-34, `/service-map`), multi-cloud posture for Microsoft Azure (including Azure Government endpoints) and Google Cloud alongside AWS (B-65), and Service Catalog improvements: a dedicated request page per catalog item, target servers shown as `hostname (IP)`, a grouped Private / AD and Public (Cloudflare / Route 53) domain picker for DNS change requests, and planned commands plus automation output shown on the linked Change Request. Junos: the read-only NETCONF client was verified live against a Junos vSRX (B-62), the Junos branch end-of-life catalog is wired into Lifecycle, and NETCONF honors a custom per-asset port; Junos write apply/rollback (B-61) remains verified offline only. Database: live proof of SQLCipher encryption at rest and of the PostgreSQL-over-TLS schema translation (B-90), plus an [upgrade guide](docs/UPGRADE-GUIDE.md). Network engineers get a new [Firewall & Network Port Requirements](docs/FIREWALL-PORTS.md) guide. Cloud posture for Azure and GCP and the Service Dependency Map are verified with automated / simulated tests; see the [Testing & Verification Matrix](docs/TESTING-MATRIX.md). FIPS: tested on Rocky 9 FIPS; Rocky 10 untested.
- **Previously in 0.90.0-beta.1 (Public Beta).** Hardened deploy templates (non-root `systemd`, read-only container, TLS 1.3 Nginx/Caddy), CI AppSec gates (Bandit, Semgrep, `pip-audit`, Trivy SBOM + OpenVEX, OWASP ZAP baseline), OIDC SSO with PKCE and a break-glass local admin, fail-closed mTLS/PIV proxy headers, upgrade/backup/rollback and WAL soak test harnesses, a database backend abstraction (SQLite default; opt-in SQLCipher for lab evaluation; PostgreSQL-over-TLS prep), a frozen `/api/v1` contract snapshot, NIST SP 800-63B-4 password-policy polish, and opt-in WebAuthn/FIDO2 passkeys and security keys. FIPS: tested on Rocky 9 FIPS; Rocky 10 untested.
- **Self-assessment docs.** Strict CSP (`style-src-attr 'none'`), chunked upload size/extension bounds, SQLite/host encryption-at-rest inspection, and WCAG 2.1 AA polish (0 `axe-core` violations across 13 pages/states). See [docs/security/](docs/security/) for MMIT's security architecture note, 0-Open DISA ASD STIG self-assessment CKLB, VPAT baseline, Ports/Protocols/Services Matrix (`MMIT-PPSM.md`), and VEX template.

## What's inside

Every section links to its chapter in the [User Guide](docs/USER_GUIDE.md).

| Section | What you get |
|---|---|
| [Admin](docs/USER_GUIDE.md#5-admin) | Users and roles, customers (including IRS FTI tenant mode) and scoped API clients, Settings, SSO / CAC, backup and HA, time sync, diagnostics, About and signed updates |
| [Assets & Network](docs/USER_GUIDE.md#6-assets--network) | CMDB, Master CMDB Sync, and read-only NetBox CMDB/IPAM connector, software inventory, config backups and Git / FTP / SFTP export, IPAM / DHCP / DNS, IPsec tunnels, topology map (Visio / SVG / PNG), certificates and auto-renewal (vendored ACR 1.0.2 core including Kubernetes TLS Secret adapter + `/certmon/expiring`), DCIM, circuits, lifecycle / EOL |
| [Monitoring](docs/USER_GUIDE.md#7-monitoring) | Agents for servers and PCs (Linux, macOS, Windows) with 1-click self-update, agentless monitoring for firewalls and appliances (Device API, SSH, SNMPv3, native SNMP trap receiver), logs / SIEM, backup jobs |
| [Operations](docs/USER_GUIDE.md#8-operations) | Server patching, Ansible automation, cloud posture (AWS IAM/S3/EC2/SG/CloudTrail/KMS) and FinOps, finance, TBM cost showback, licenses, property, SBOM and vendor risk, vendors and support cases, contacts |
| [Reports](docs/USER_GUIDE.md#9-reports) | Searchable report catalog with categories and favorites, scheduler for all 34 reports with run history and webhook delivery, customer reports, CVE posture |
| [Security & Compliance](docs/USER_GUIDE.md#10-security--compliance) | Compliance Workspace, NIST 800-53 Rev 5 + OSCAL 1.2.3, CMMC / SPRS, CIS Controls v8.1, NIST CSF 2.0, FedRAMP Rev 5 & DoD IL4/5 overlays, SOC 2 / ISO 27001 / HIPAA / PCI-DSS 4.0 crosswalks (IDs/mappings only), STIG / OpenSCAP / Windows config evidence, POA&M, time-bounded Auditor Assessment View + PBC checklist, signed Auditor Evidence ZIP/PDF packs, hash-chained audit log |
| [Service Desk](docs/USER_GUIDE.md#11-service-desk) | Tickets with visual workflow bar, Work Notes vs. Customer Comments, "My Group's Unassigned" queue, ITIL 4 / ISO 20000-1 Changes with multi-stage approvals, Standard Change templates, Change Calendar with CI/freeze conflict detection, approval-gated Service Catalog ("Request something") with automated fulfillment, knowledge base, major incidents, on-call, Jira Cloud & PagerDuty beta connectors, projects, status page |

## Ports

| Port | Use |
|---|---|
| 162/udp | Native SNMP trap receiver (optional) |
| 2055/udp | NetFlow / IPFIX |
| 443 / 80 | Web UI through nginx (Linux full install, compose) |
| 5514/udp + tcp | Syslog |
| 6343/udp | sFlow |
| 6514/tcp | Syslog over TLS |
| 8080 (or your port) | Web app (standalone, container, Windows) |

**Network and firewall engineers:** see the [Firewall & Network Port Requirements guide](docs/FIREWALL-PORTS.md) for every inbound listener, MMIT agent, SNMP/syslog flow, and supported device or integration, with direction and TCP/UDP, using industry-standard ports (custom per-asset ports are supported).

## More documentation

- **[Executive Overview & Buyer Value Brief](docs/EXECUTIVE-OVERVIEW.md):** problem solved, SMB-to-Enterprise/Federal fit, and 15-minute evaluation path
- **[US Federal & Industry Standards Crosswalk](docs/STANDARDS-CROSSWALK.md):** module-by-module coverage across NIST 800-53 Rev 5, CMMC 2.0, FedRAMP, DISA STIG, FIPS, IRS Pub 1075, SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0, and ITIL 4
- **[Buyer & Deployment Guide](docs/BUYER-DEPLOYMENT-GUIDE.md):** deployment tiers (small business/MSP through large enterprise & federal/defense), US federal/industry standards alignment, and 30-day pilot path
- **[Federal & Enterprise Capture-to-Delivery Playbook](docs/GOVCON-CAPTURE-TO-DELIVERY.md):** end-to-end Shipley-aligned BD, Capture, RFP Shred/Color Teams, DCAA BOE Pricing, and Contracts/CLIN/CPARS governance
- **[Testing & Verification Matrix](docs/TESTING-MATRIX.md): exact live-tested vs. sandbox vs. simulated vs. inferred status for every integration and feature
- [Firewall & Network Port Requirements](docs/FIREWALL-PORTS.md): ports, protocols (TCP/UDP), and directions for connecting MMIT to internal and external devices, agents, and integrations
- [User Guide](docs/USER_GUIDE.md): every page, step by step
- [REST API v1 Reference](docs/api/README.md): endpoints, scopes, webhooks, and OpenAPI spec
- [Network patching](docs/NETWORK-PATCHING.md): firmware compliance, vendor support, Palo Alto and FortiGate upgrades, lab live-verification
- [Upgrading](docs/UPGRADING.md) · [Upgrade, backup, rollback & hardened migration guide](docs/UPGRADE-GUIDE.md) · [Container install](install/container/README.md) · [Linux install notes](install/server/INSTALL.md)
- [Security policy](SECURITY.md) · [Security self-assessment pack](docs/security/) · [Procurement Security Questionnaire](docs/security/MMIT-SECURITY-QUESTIONNAIRE.md) · [Cert Rotation Security](docs/CERT-ROTATION-SECURITY.md) · [Agent Script Security](docs/AGENT-SCRIPT-SECURITY.md) · [Changelog](CHANGELOG.md)

## Feedback and contributing

MMIT is built in the open and grows with its users. Open an issue with features you want, bugs you hit (include the version from **About**), or how a part of your business should be designed in the tool.

## Name & logo use

The Apache License 2.0 grants no trademark rights (section 6). A fork or rebrand must use a different name and logo and must keep the [NOTICE](NOTICE) attribution ("Original project: MMIT (Matt's Master IT Tool) — https://github.com/firehuge/network-tools") as section 4(d) requires.

## License

Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
