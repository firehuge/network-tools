# MMIT Security Architecture & Self-Assessment Summary (B-11)

**Product:** MMIT (Public Beta, `0.53.0-beta.1` line) | **Updated:** 2026-12-20 | **Audience:** ISSOs, Enterprise Security Architects, Auditors

## 1. Purpose & Deployment Model
MMIT is an offline-first IT operations, service management (ITIL 4 / ISO/IEC 20000-1), asset/configuration monitoring, and compliance platform. It runs as an unprivileged service user (never root) on Linux behind TLS 1.3 (Nginx/Caddy reverse proxy with optional mTLS/PIV) with zero external CDN dependencies and a local SQLite WAL database (with opt-in SQLCipher or PostgreSQL over TLS).

## 2. Authentication, Session & Access Control
- **Authentication:** Local accounts with NIST SP 800-63B-4 aligned password policy, TOTP MFA (mandatory in IRS Pub 1075 FTI mode and admin-enforced profiles), WebAuthn/FIDO2 passkeys, OIDC SSO (PKCE S256 + JWKS), SAML SSO, and optional trusted-proxy mTLS/PIV client-certificate auth (fail-closed `403` outside `MMIT_TRUSTED_PROXY_CIDRS`).
- **RBAC & Multi-Tenancy:** Strict server-side role checks and per-tenant (`org_id`) scoping enforced on every UI and API route, including read-only Auditor roles and time-bounded Auditor Assessment Windows (`B-82`) isolated from live operational routes.
- **API Security:** Scoped Personal Access Tokens (PATs) with expiry, optional IP allowlists, per-token usage audit (`GET /api/v1/audit/tokens`), per-tenant write toggles (OFF by default), `Idempotency-Key` + `ETag`/`If-Match` support on mutations, and server-side write rate limits. Human compliance verdicts, attestations, and e-signatures remain UI-only.
- **CSRF & Browser Defenses:** CSRF token validation on all browser mutations, `HttpOnly`/`SameSite=Lax`/`Secure` session cookies, strict CSP (`style-src-attr 'none'`, zero inline scripts/styles), upload size/extension caps, and WCAG 2.1 AA baseline (`0` automated `axe-core` violations).

## 3. Auditability, Cryptography & Supply Chain
- **Tamper-Evident Audit Log:** Hash-chained audit log (`audit_log`, `v2` schema) with event type, actor, outcome, source IP, session, and target object, plus optional RFC 5424 / CEF SIEM forwarding and 7-year retention floor for FTI tenants.
- **Stored Secrets & Database Encryption:** FIPS-approved **AES-256-GCM** secrets keyring (`keyring.json`, mode `0600`, rotatable via `CR-02`/`CR-03`, excluded from self-backups), host LUKS/dm-crypt at-rest detector (`B-51`), and opt-in SQLCipher / PostgreSQL-TLS database encryption (`B-90`).
- **Signed Evidence & Releases:** Auditor Evidence Packs (ZIP/PDF + OSCAL 1.2.3 + SHA-256 manifest), CycloneDX 1.5 SBOMs (`B-28`), and all public release archives are signed with Ed25519 keys, backed by CI SAST (Bandit `0` Medium/High, `0 # nosec`), secret scanning, and archive parity verification.
- **FIPS Posture:** FIPS-strict compliance profile supported; tested on Rocky Linux 9 FIPS mode (Rocky 10 FIPS untested).
- **Outbound Webhook / SSRF Controls:** Outbound webhooks enforce HTTPS-only, `follow_redirects=False`, private/loopback/link-local/metadata IP blocking, pinned-IP delivery with `Host` header + TLS SNI verification, and HMAC-SHA256 payload signing.

## 4. Agent & Container Security (`0.49`–`0.50`)
- **Host-Based Firewall Controller (`B-91`) & Service Restarter (`B-94`):** Outbound-only over HTTPS (`TCP 443`), Monitor-Only (`observe`) by default. Opt-in `enforce` and service restarts require two-person approval, constant-time HMAC-SHA256 job verification on Linux and Windows, atomic `nft -f -` transactions, hard lockout guardrails (`lo`, `established,related`, SSH `22`, WinRM `5985`/`5986`, RDP `3389`, outbound `443`, critical OS services denylist), and commit-confirm auto-rollback.
- **Agent Security Telemetry (`B-92`) & Offline Path Tracing (`B-95`):** Read-only collectors (listeners, NICs/routes, FIM, privilege/SSH hygiene with private-key scrubbing, local certs, package SBOM) and offline hop-by-hop path tracing + SPOF analysis against cached MMIT snapshots.
- **Container & Kubernetes Agent (`B-96`):** Non-root (`UID 65532`), read-only rootfs, all Linux capabilities dropped, read-only K8s RBAC (`0` `secrets`/`pods/exec` verbs), bounded check-in payloads, and server-side secret/PEM scrubbing.

## 6. `0.51.0-beta.1` – `0.53.0-beta.1` Security & Compliance Enhancements
- **Auth & Session Hardening (`B-27`, `B-06`):** Concurrent session limits (`evict`/`reject`), per-role idle lock vs `/logout`, last sign-in banner, and NIST SP 800-63B-4 offline password blocklist with MFA opt-out controls.
- **FIPS Runtime Mode & Crypto Inventory (`B-20`):** `MMIT_FIPS=1` runtime policy switch enforcing FIPS-approved algorithms across PBKDF2-HMAC-SHA256 password hashing (600,000 iterations with transparent audited re-hash on sign-in), `MMITBK2` backups, keyvault, outbound TLS/SSH, and SNMPv3; live `/compliance/crypto-inventory` & `/api/v1/compliance/crypto-inventory` reporting + nginx `fips.conf`/`cnsa.conf` profiles.
- **Hardened Host Installer (`B-32`):** `--hardened` installer profile (`install/hardened-install.sh`) applying systemd sandboxing, sysctl hardening, auditd rules, and automated host evidence verification (`scripts/hardened_host_evidence.py`).
- **Evidence Vault, Agency Checklists & Optional AI (`B-24`–`B-26`, `B-30`, `B-23`):** SHA-256 evidence custody vault with local OCR and OSCAL `assessment-results` diffing; import-only SCSEM/agency checklists (CSV/JSON/CKLB/XCCDF with strict XXE rejection and zero bundled licensed text); optional off-by-default local/BYO AI evaluator with admin kill switch, pre-egress redaction preview/audit, verbatim-quote citation check, and UI-only human attestation.
- **Export, API & Accessibility Hardening (`B-12`/`B-13`, `B-14`/`B-35`, `B-36`):** CSV/XLSX formula-injection neutralization across all registered reports, consistent `/api/v1/*` JSON error envelopes with `X-API-Version: 1` + `X-Request-Id`, static `docs/api/openapi-v1.json` release artifact, and WCAG 2.1 AA / Section 508 pass (`lang="en"`, table `scope="col"`, dialog focus traps, single-key shortcut disable, auto-reload pause).
