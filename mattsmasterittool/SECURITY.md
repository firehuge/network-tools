# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.44.x (beta) | Yes |
| 0.43.x (beta) | Until 0.44 is installed |
| < 0.43  | No (upgrade recommended) |

Security fixes ship on the current minor line. Upgrade with `install/server/upgrade.sh` (see `docs/UPGRADING.md`).

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security bugs.

Email the maintainer (repository owner contact on the GitHub profile) with:

- Affected version / commit
- Description and impact
- Reproduction steps or a proof-of-concept
- Whether you plan to disclose publicly and your preferred timeline

You should receive an acknowledgement within 7 days. We aim to ship a fix or mitigation for confirmed issues before any coordinated disclosure.

## Hardening summary (app defaults)

- **CSRF**: session token required on cookie-authenticated state-changing requests (form field `csrf_token` or `X-CSRF-Token` header). API Bearer / agent token paths are exempt.
- **Sessions**: signed cookie, `SameSite=Lax`, new session id at sign-in, server-side revocation at sign-out, 2h idle and 12h absolute timeouts (editable under Settings > Sign-in security). Set `MMIT_COOKIE_HTTPS=1` (or `MMIT_TLS=1`) behind TLS for the `Secure` flag. HSTS is set automatically when the request is HTTPS / `X-Forwarded-Proto: https`.
- **Login**: three-scope lockouts (address+account, account, address) with exponential backoff, admin unlock, one generic error and equal timing for unknown names, brute-force alerts (one per day), fail2ban-format auth log, optional administrator network allowlist and MFA requirement. See [docs/security/DEPLOYMENT-SECURITY.md](docs/security/DEPLOYMENT-SECURITY.md).
- **Passwords**: new passwords must be ≥12 chars with a letter and a digit. **Existing hashes and sessions are not rotated** by upgrades.
- **Headers**: nonce-based CSP (no inline scripts or handlers, no external hosts, `frame-ancestors 'none'`), HSTS behind TLS, `X-Frame-Options: DENY`, `nosniff`, Referrer-Policy, Permissions-Policy, COOP/CORP, `Cache-Control: no-store` on pages.
- **Exposure**: keep MMIT behind a VPN, an identity-aware proxy (for example Cloudflare Access) or a TLS reverse proxy; do not publish the login page directly. API docs are administrator-only. CSV exports neutralise spreadsheet formulas.
- **Uploads**: default 32 MiB cap (`MMIT_MAX_UPLOAD_BYTES`) and extension allow-list on helpers.
- **Downloads**: path checks reject `..` / absolute escapes under data roots.
- **Secrets at rest**: `session_secret` and Fernet `secrets.key` are created mode `0600` (existing keys are chmod'd, never rotated in place by this hardening).
- **Bootstrap**: no shipped default admin password. Empty installs redirect to `/setup/first-admin`. Demo/e2e seeding requires `MMIT_SEED_DEMO=1` or `MMIT_E2E=1`.
- **MFA**: optional TOTP for local accounts (opt-in); per-tenant `require_mfa` exists but defaults off and is not enforced on existing accounts until an admin turns it on.

## Out of scope / deferred

See the hardening notes in `docs/INSTALL.md` for operator checklist items (TLS termination, firewall, backup encryption passphrase, dependency upgrades deferred by compatibility).

## Safe harbor

We consider good-faith security research conducted against your own self-hosted MMIT instance to be authorized. If you make a good-faith effort to avoid privacy violations, data destruction, and service disruption, and report findings privately through GitHub Security Advisories or the maintainer contact before public disclosure, we will not pursue legal action against you for your research. See `docs/security/security.txt` for machine-readable contact metadata.

## SBOM and release verification

Each signed public release attaches a CycloneDX 1.5 SBOM (`mmit-<version>.cdx.json`), a detached Ed25519 signature (`mmit-<version>.cdx.json.sig`), and a signed `SHA256SUMS` / `SHA256SUMS.sig` manifest. Verify both with the pinned public key:

```bash
sha256sum -c --ignore-missing SHA256SUMS
python3 scripts/sign_sums.py verify --pubfile mmit-release-ed25519.pub SHA256SUMS SHA256SUMS.sig
python3 scripts/sign_sums.py verify --pubfile mmit-release-ed25519.pub mmit-<version>.cdx.json mmit-<version>.cdx.json.sig
```

When a third-party dependency CVE does not affect MMIT, maintainers publish a CycloneDX VEX note based on `docs/security/VEX-TEMPLATE.cdx.json`.
