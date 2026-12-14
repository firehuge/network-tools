# 0.38.0-beta.1 release testing matrix

What was checked for this release and how. Everything ran in a private lab or an isolated temporary data folder with synthetic data; no customer data is used. Alphabetical by area.

| Area | How it was tested | Result |
|---|---|---|
| Access model (role templates, scopes, server-side section gate) | `tests/e2e_rbac_matrix.py` (every template against every menu page, customer A vs B data, API clients), `tests/e2e_tenancy.py`, `tests/e2e_tenancy_foundation.py`, `tests/e2e_authz_matrix.py`, `tests/e2e_norole_portal.py` | Pass |
| Active Directory (LDAPS, nested groups, group -> role / customer, no-group deny, removal) | Unit tests with a faked directory **and live against a lab Active Directory over LDAPS** with certificate validation | Pass |
| AD account management (write-back) | Mock-directory unit tests and a live smoke test against the lab Active Directory (OU-scoped test accounts only) | Pass |
| Forgot password / reset links | `tests/e2e_forgot_reset.py` (off by default, CSRF, same answer for every name, lockouts, single-use tokens) and `tests/e2e_users_access.py` | Pass |
| Full automated suite | `tests/test_all.sh` on the release candidate in an isolated data folder: pytest 136 passed; E2E pass=115 fail=0 skip=1 (nmap not installed on the test host) | Pass |
| Installers (custom ports; first admin, request without a CSRF token refused, page crawl, sign-in lockout, security headers, full uninstall) | `tests/installer_smoke/` on 7 platforms: `install.sh` on Rocky Linux 9.9, Rocky Linux 10.3 and Ubuntu 24.04; rootless Podman on Rocky Linux 9.9 and 10.3; Docker on Ubuntu 24.04; `install-windows.ps1` on Windows Server 2025 | Pass 17/17 on all 7 (Windows after the date-format fix below); nothing left behind |
| Keycloak SSO (OIDC / SAML) and Keycloak federated to AD over LDAPS | Live lab Keycloak; group mapper with nested groups; repeated SAML attributes merged | Pass |
| Okta, Microsoft Entra ID, Google Workspace, Ping Identity, Duo | Documented, not live-tested (see docs/IDP-GROUP-MAPPING.md) | Not live-tested |
| OWASP ZAP 2.17.1 | ZAP 2.17.1 against an isolated seeded instance of the release candidate (own data folder): unauthenticated spider + passive scan (including the Forgot password page with self-service reset on), then authenticated spider (1,912 URLs) + full active scan (about 31 minutes, 100 %) | Unauthenticated: 0 High, 0 Medium, 1 Low. Authenticated: **0 High**, 1 Medium type (Absence of Anti-CSRF Tokens: a known false positive, the page script adds the token on load and the server refuses tokenless POSTs, see tests/e2e_csrf_smoke.py), 3 Low (CSRF cookie readable by design, private addresses in seeded demo data, timestamp); the earlier Medium "CSP header not set" is gone |
| Sign-in security (lockouts, sessions, MFA limits, allowlist, fail2ban log) | `tests/test_authguard.py`, `tests/e2e_signin_security.py`, `tests/e2e_mfa_enforce.py`, installer smoke lockout check | Pass |
| Strict CSP (per-request nonce, no inline handlers) | `tests/e2e_csp_browser.py` in headless Chrome: every menu page plus Access & roles, Users & access (list and detail), AD account management, own password, and signed-out Forgot password / reset pages with self-service reset on; a negative control proves violations are caught | Pass |
| Windows date formatting | `tests/test_portable_strftime.py` fails on Linux-only date flags anywhere in the app | Pass |
