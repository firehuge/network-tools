# MMIT Security Architecture & Self-Assessment Summary (B-11)

**Product:** MMIT (Public Beta, `0.44.0-beta.1` line) | **Updated:** 2026-12-18 | **Audience:** ISSOs, Enterprise Security Architects, Auditors

## 1. Purpose & Deployment Model
MMIT is an offline-first IT operations, service management (ITIL 4 / ISO/IEC 20000-1), asset/configuration monitoring, and compliance platform. It runs as an unprivileged service user (never root) on Linux behind TLS (nginx or equivalent reverse proxy) with zero external CDN dependencies and a local SQLite database.

## 2. Authentication, Session & Access Control
- **Authentication:** Local accounts with strong password policy (NIST SP 800-63B-4 aligned profiles), TOTP MFA (mandatory in IRS Pub 1075 FTI mode and admin-enforced profiles), and SSO (OIDC/SAML, live-verified against Okta).
- **RBAC & Multi-Tenancy:** Strict server-side role checks and per-tenant (`org_id`) scoping enforced on every UI and API route, including read-only Auditor roles and time-bounded Auditor Assessment Windows (B-82) isolated from live operational routes.
- **API Security:** Scoped Personal Access Tokens (PATs) with expiry, optional IP allowlists, per-token usage audit (`GET /api/v1/audit/tokens`), per-tenant write toggles (OFF by default), `Idempotency-Key` support on mutations, and server-side write rate limits. Human compliance verdicts, attestations, and e-signatures remain UI-only.
- **CSRF & Browser Defenses:** CSRF token validation on all browser mutations, `HttpOnly`/`SameSite` session cookies, security headers, and strict server-side input validation.

## 3. Auditability & Cryptographic Controls
- **Tamper-Evident Audit Log:** Hash-chained audit log (`audit_log`) with event type, actor, outcome, source IP, session, and target object, plus optional RFC 5424 / CEF SIEM forwarding and 7-year retention floor for FTI tenants.
- **Signed Evidence & Releases:** Auditor Evidence Packs (ZIP/PDF + OSCAL 1.2.3 + SHA-256 manifest) and public release artifacts are signed with Ed25519 keys.
- **FIPS Posture:** FIPS-strict compliance profile supported; tested on Rocky Linux 9 FIPS mode (Rocky 10 FIPS untested).
- **Outbound Webhook / SSRF Controls:** Outbound webhooks enforce HTTPS-only, `follow_redirects=False`, private/loopback/link-local/metadata IP blocking, and pinned-IP delivery with `Host` header + TLS SNI verification, plus HMAC-SHA256 payload signing.

## 4. Known Open Hardening Items (Honest Status)
- **CSP `style-src-attr 'unsafe-inline'` removal & remaining upload bounds** (tracked as B-50).
- **SQLite application-level encryption at rest** (tracked as B-51; host full-disk encryption recommended today).
- **Signed CycloneDX SBOM per release** (in progress as B-28).
- **WebAuthn / FIDO2 passkey MFA** (built on private branch, held from public beta pending broader live hardware-key validation).
