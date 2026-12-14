# External attack hardening (internet-facing login page and app)

Added 2026-12-13. Scope: an attacker on the internet reaching MMIT's web port. Full findings: [docs/security/external-threat-review.md](../security/external-threat-review.md).

## Setup
Isolated instance on a build box (seeded demo data, no customer data, no lab host). Real Chrome via Playwright for the CSP checks. OWASP ZAP 2.17.1 for the scans.

## Checked
| Area | How | Result |
|---|---|---|
| Lockouts (address+account, account, address), backoff and cap, unknown names, spoofed X-Forwarded-For | tests/test_authguard.py, tests/e2e_signin_security.py | Pass |
| Timing: unknown name vs real wrong password | test_authguard (bcrypt on both) | 1.00x |
| Sessions: rotation at sign-in, logout revokes a copied cookie, absolute timeout, sign out everywhere | test_authguard, e2e_signin_security | Pass |
| MFA: password alone opens nothing, one-time codes, 5 wrong codes lock the account, 5-minute pending window | same | Pass |
| Admin MFA requirement, admin network allowlist (self-lockout refused), RBAC on the settings page | e2e_signin_security | Pass |
| Strict CSP (nonce, no inline handlers, no external hosts), full header set, HSTS and Secure cookies behind TLS, no-store | e2e_signin_security, e2e_csp_browser (Chrome, with a negative control) | Pass |
| Early refusals (CSRF, size limit) carry baseline headers | e2e_signin_security | Pass |
| Open redirect guard | tests/test_redirect_guard.py | Pass |
| CSV formula injection | tests/test_csvsafe.py | Pass |
| Alerts: one AUTH_ATTACK per day, one suspect-login per account per day | test_authguard, e2e_signin_security | Pass |
| API docs hidden from anonymous callers; anonymous route inventory | e2e_signin_security, scripts/unauth_route_inventory.py | 9 routes, all intentional |
| pip-audit, Bandit, Semgrep | CLI | No known CVEs; outbound-only highs deferred |
| OWASP ZAP before/after | see the threat review | High 1 (false positive) to 0; Medium 4 to 2 (one fixed after the scan) |

## Not covered
Real nginx syntax of the sample throttle (not run on a live nginx), WebAuthn (not implemented), full-length ZAP rescan of the final build.

## Lessons
- A crawl of an unauthenticated-to-admin app exposed unclosed SQLite connections (memory growth until the box ran out); scanning is worth doing before any exposure.
- Moving to a nonce CSP touches every inline handler; a browser test (not just HTML greps) is what proves it.
