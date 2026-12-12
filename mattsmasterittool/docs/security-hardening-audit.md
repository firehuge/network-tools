# Security hardening audit (pre-public)

Date: 2026-11-09 (America/Chicago). Branch: `feature/security-hardening`.

Constraint honored: **no rotation** of existing passwords, sessions, Fernet keys, or tokens on TEST; existing logins keep working.

## Findings

| ID | Area | Severity | Status |
|----|------|----------|--------|
| S1 | No CSRF on cookie-authenticated POST/PUT/PATCH/DELETE | High | **Fixed** — session CSRF + form/`X-CSRF-Token`; API Bearer / agent paths exempt |
| S2 | Session cookie lacked explicit Secure-behind-TLS; idle timeout absent | Medium | **Fixed** — `MMIT_COOKIE_HTTPS`/`MMIT_TLS` → `https_only`; 2h idle (`MMIT_SESSION_IDLE_SECS`); httponly already default; SameSite=Lax kept |
| S3 | No login rate limit / lockout | Medium | **Fixed** — 8 fails / 15m window → 15m lockout; generic messages |
| S4 | New-user password policy only “12+ chars” | Low | **Fixed** — ≥12 + letter + digit on **new** passwords only (create/change); login of existing hashes unchanged |
| S5 | Missing CSP / HSTS / frame-ancestors | Medium | **Fixed** — CSP with `frame-ancestors 'none'`, XFO DENY, nosniff, Referrer-Policy, Permissions-Policy; HSTS when HTTPS / `X-Forwarded-Proto` |
| S6 | Unbounded `UploadFile.read()` on many import paths | Medium | **Partial** — helper `read_upload_limited` (32 MiB default) wired on main asset CSV; remaining call sites deferred |
| S7 | Path traversal on downloads | Low (mostly OK) | **Reviewed** — selfbackup `_bpath`, stigview realpath-under-ADIR already safe; backup download now uses `safe_under` |
| S8 | SQL injection via raw/f-string SQL | Low (reviewed) | **Reviewed / deferred deeper tooling** — values parameterized; f-strings used for identifiers from allowlists / internal maps, not raw request table names |
| S9 | Secrets at rest permissions | Medium | **Fixed** — `session_secret` / `secrets.key` chmod 0600 on create **and** existing open (no key rotation) |
| S10 | Installer shipped demo password file by default | High (for public) | **Fixed** — empty DB → `/setup/first-admin`; seed only with `MMIT_SEED_DEMO=1` or `MMIT_E2E=1` |
| S11 | Dependency CVEs | Info | **Checked** — `pip-audit -r install/requirements.txt` → no known vulnerabilities (2026-11-09) |
| S12 | No MFA option | Medium (for public) | **Fixed** — optional TOTP opt-in + recovery codes; per-tenant `require_mfa` opt-in (default off, not auto-enrolled) |

## Deferred

- Replace remaining unbounded `await file.read()` call sites with `read_upload_limited` / per-route caps.
- Tighten CSP (remove `'unsafe-inline'`) after template/script nonce pass.
- ~~Enforce per-tenant `require_mfa`~~ **Fixed** — tenant-admin opt-in, default off, no auto-enroll.
- ~~Persistent login lockout for multi-worker deployments~~ **Fixed** — SQLite `login_fail` / `login_lock`.
- Broader automated SQLi/static analysis in CI.

## Operator notes

See `SECURITY.md` and the hardening section in `install/server/INSTALL.md`.
