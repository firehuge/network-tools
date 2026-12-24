# MMIT Enterprise & Federal Security Questionnaire (Pre-Filled)

**Product:** Matt's Master IT Tool (MMIT) · **Release Line:** `0.66.0-beta.1` · **Updated:** 2026-12-23
**Purpose:** Pre-filled SIG-Lite / CAIQ / Federal InfoSec procurement Q&A so security reviewers can evaluate MMIT on Day 1. Every answer maps to verifiable controls in this repository.

---

## 1. Architecture & Hosting Model

| # | Question | Answer | Evidence / Reference |
|---|---|---|---|
| 1.1 | Is MMIT SaaS or self-hosted? | **100% self-hosted and offline-first.** All data stays on infrastructure owned and operated by the buyer. No vendor cloud dependency or telemetry phone-home. | `README.md`, `docs/BUYER-DEPLOYMENT-GUIDE.md` |
| 1.2 | Does the web UI load external CDNs, fonts, or third-party scripts? | **No.** Zero external CDNs; all CSS, JS, and assets are served locally under strict Content Security Policy (`style-src-attr 'none'`, nonce-gated scripts). | `docs/security/MMIT-OWASP-ASVS-L2.md` |
| 1.3 | Does the web application run as `root` or `SYSTEM`? | **No.** Linux and container installs run as the unprivileged system user `mmit`; Windows runs as `NT AUTHORITY\LocalService`. | `install/server/install.sh`, `install/server/install-windows.ps1` |
| 1.4 | What database backends are supported? | SQLite WAL (default), opt-in SQLCipher encrypted-at-rest, and PostgreSQL over TLS (`sslmode=verify-full`). | `docs/UPGRADE-GUIDE.md`, `docs/security/MMIT-SECURITY-ARCHITECTURE.md` |

---

## 2. Authentication, Access Control & Multi-Tenancy

| # | Question | Answer | Evidence / Reference |
|---|---|---|---|
| 2.1 | Are there any default passwords on a fresh install? | **No.** First boot redirects to `/setup/first-admin` to create the initial platform administrator. | `README.md` |
| 2.2 | Which authentication methods are supported? | Local accounts (NIST SP 800-63B-4 password policy), TOTP MFA, WebAuthn/FIDO2 passkeys, OIDC SSO (`PKCE S256` + JWKS, live-verified on Okta & Auth0), SAML SSO, and fail-closed mTLS/PIV smart-card proxy auth (`MMIT_TRUSTED_PROXY_CIDRS`). | `docs/security/MMIT-SECURITY-ARCHITECTURE.md`, `docs/TESTING-MATRIX.md` |
| 2.3 | How is RBAC and tenant isolation enforced? | Server-side role checks and per-tenant (`org_id`) query scoping on every UI and `/api/v1/*` route, including read-only Auditor roles and time-bounded Auditor Assessment Windows. | `docs/security/MMIT-SECURITY-ARCHITECTURE.md` |
| 2.4 | How are API tokens secured? | Scoped Personal Access Tokens (PATs) with expiration, optional IP allowlists, per-token usage audit (`/api/v1/audit/tokens`), per-tenant write toggles (OFF by default), and write rate limiting. | `docs/api/README.md` |

---

## 3. Cryptography, Secrets & Certificate Management

| # | Question | Answer | Evidence / Reference |
|---|---|---|---|
| 3.1 | How are credentials and API keys protected at rest? | Encrypted at rest in the local vault (`cloud.enc` / Fernet-AES) and never displayed in full again after save. | `docs/security/MMIT-DATA-FLOW.md` |
| 3.2 | Does MMIT support FIPS 140-3 / FIPS-validated host modes? | **Yes.** `MMIT_FIPS=1` runtime switch + `/compliance/crypto-inventory` verification (live-tested on Rocky Linux 9 FIPS; `install/hardened-install.sh`). | `docs/HARDENED-INSTALL.md`, `docs/TESTING-MATRIX.md` |
| 3.3 | How does 1-click certificate rotation avoid exposing private keys? | CSR-only issuance via internal AD CS (pinned WinRM TLS SHA-256 + least-privilege JEA) or external Let's Encrypt ACME (DNS-01), with live TLS SHA-256 readback verification and atomic rollback. | `docs/CERT-ROTATION-SECURITY.md` |

---

## 4. Agents, Network Integrations & External Egress

| # | Question | Answer | Evidence / Reference |
|---|---|---|---|
| 4.1 | How do server agents communicate with MMIT? | Outbound-only HTTPS/443 pull agents with pinned TLS, 1-click Ed25519-signed self-update, and zero inbound agent ports required. | `docs/FIREWALL-PORTS.md` |
| 4.2 | Is remote script execution enabled by default? | **No — fail-closed dual opt-in.** Requires both server-side host enablement and local host `allow-scripts` sentinel, Admin/Server RBAC, SHA-256 script pinning, HMAC-SHA256 job signatures, and two-person approval for maintenance/custom scripts. | `docs/AGENT-SCRIPT-SECURITY.md` |
| 4.3 | How does MMIT prevent SSRF on webhooks, threat intel, and external backups? | DNS-pinned outbound URL validation blocking loopback, link-local, cloud metadata, and private/RFC 1918 targets where appropriate; Threat-Intel IP lookups refuse RFC 1918/reserved IPs locally so internal addresses never leave the enclave. | `app/p4/threat_intel.py`, `app/p4/cfgexport.py`, `app/p4/tenancy.py` |
| 4.4 | Do Vendor Ticket diagnostic bundles scrub secrets? | **Yes.** Automatic secret/key/PSK/password/SNMP community redaction before archiving into a bounded (`10 MiB`), `0600` `.tar.gz` with a SHA-256 `MANIFEST.json`. | `app/p4/vendor_diag.py`, `docs/TESTING-MATRIX.md` |

---

## 5. Logging, Backups, Compliance & Supply Chain

| # | Question | Answer | Evidence / Reference |
|---|---|---|---|
| 5.1 | Is the audit log tamper-evident? | **Yes.** Hash-chained audit log recording actor, action, target, timestamps, and outcomes across UI, API, script execution, and cert rotations. | `docs/security/MMIT-SECURITY-ARCHITECTURE.md` |
| 5.2 | What off-box backup options are supported? | Encrypted MMIT self-backup archives (`MMITBK1` scrypt+Fernet) and device config exports to **S3 / S3-compatible**, **Azure Blob**, **SFTP** (pinned host key), **FTPS**, and **Git** — all live-tested. | `docs/TESTING-MATRIX.md`, `app/p4/selfbackup.py`, `app/p4/cfgexport.py` |
| 5.3 | Which compliance and accessibility standards are aligned? | NIST SP 800-53 Rev 5 + OSCAL 1.2.3, CMMC 2.0 / SPRS, FedRAMP Rev 5, DoD IL4/5, DISA STIG, CIS Controls v8.1, NIST CSF 2.0, IRS Pub 1075 FTI mode, SOC 2 / ISO 27001 / HIPAA / PCI-DSS 4.0 crosswalks (IDs only, no licensed text), and Section 508 / WCAG 2.1 AA. | `docs/BUYER-DEPLOYMENT-GUIDE.md`, `docs/security/MMIT-VPAT-BASELINE.md` |
| 5.4 | How is software supply-chain integrity verified? | Ed25519-signed release `SHA256SUMS`, signed CycloneDX 1.5 SBOM, OpenVEX template, pinned-key click-only updates, and CI gates (Bandit, Semgrep, `pip-audit`, Trivy, `public_scrub`). | `README.md`, `docs/security/MMIT-ASD-STIG-SELF-ASSESSMENT.cklb` |
