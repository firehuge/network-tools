# External threat review: MMIT login page and app

Scope: an attacker on the internet who can reach MMIT's web port (directly, or through a proxy). Date: 2026-12-13. Branch: `security-hardening` (cut from main at 0.37.0-beta.1).
Method: code review of the sign-in, session, MFA, header, upload and routing code; an anonymous route probe (`scripts/unauth_route_inventory.py`);
`pip-audit`; Bandit and Semgrep OSS; OWASP ZAP 2.17.1 (unauthenticated baseline, then authenticated spider and active scan) against an isolated seeded instance before and after the fixes.

**Bottom line.** The old sign-in had one brute-force limit (5 to 8 tries per address and user), no protection against a distributed guess against one account or a spray across accounts,
sessions that survived logout and never rotated, a CSP that allowed inline script, and a login timing difference that revealed which names exist. All of that is fixed.
The strongest protection is still not exposing the login page: see [DEPLOYMENT-SECURITY.md](DEPLOYMENT-SECURITY.md).

## Findings and status

Severity is for an internet-facing install.

| # | Area | Finding (before) | Severity | Status |
|---|---|---|---|---|
| 1 | Brute force | Only a per address+user counter. Guessing one account from many addresses, or one password across many accounts, was unlimited. | High | **Fixed.** Three scopes (address+account, account, address), exponential backoff to a cap, strikes remembered for 24 hours, correct password refused while locked, admin unlock, audit-logged. |
| 2 | Availability | Every database call left its SQLite connection open until garbage collection. A 20-minute crawl of the app grew memory without bound and could take the host down (reproduced, then proved by closing connections). | High | **Fixed** in `app/db.py`; connections close after use. |
| 3 | CSP | `unsafe-inline` for scripts and styles, and about 80 templates with inline handlers, so any HTML injection ran script. | High | **Fixed.** Per-request nonce, `script-src-attr 'none'`, handlers replaced by delegated `data-*` actions in `csp-actions.js`. Verified in real Chrome (negative control included). No external hosts, so it works offline. |
| 4 | Sessions | Cookie id never changed at sign-in (fixation), sign-out did not revoke a copied cookie, no absolute lifetime. | High | **Fixed.** Whole session replaced at sign-in, server-side revocation list, "sign out everywhere", 12 h absolute limit plus 2 h idle (both editable). |
| 5 | Enumeration | Unknown names skipped the bcrypt check, so the response was faster. Lockouts only applied to real accounts. | Medium | **Fixed.** Dummy hash check (measured 1.00x a real wrong password), one error message, identical pages, unknown names lock like real ones. |
| 6 | MFA | Code guessing counted nothing; a code could be replayed; a half-finished sign-in cookie lived as long as a session. | Medium | **Fixed.** Same lockouts as passwords, one-time codes, 5-minute pending window, pending state opens nothing. |
| 7 | MFA enforcement | No way to require MFA for administrators. | Medium | **Fixed (optional).** Setting "Require MFA for administrators" sends them to enrol first. |
| 8 | Admin exposure | Administrator accounts could sign in from anywhere. | Medium | **Fixed (optional).** Administrator network allowlist, checked at sign-in and on every request; refuses a list that would lock you out. |
| 9 | Info disclosure | `/docs`, `/redoc` and `/openapi.json` public: full route and parameter map for an attacker. | Medium | **Fixed.** 404 to anonymous callers, available to administrators; `MMIT_API_DOCS=1` restores public docs. |
| 10 | Open redirect | Several bulk-action forms redirect to a client-supplied `back` value (tickets, changes, others) with no check. | Medium | **Fixed.** `RedirectGuardMiddleware` replaces any off-site redirect with `/` (SSO hand-offs exempt); error-page "back" link accepts only the same host. |
| 11 | Request size | Sign-in and token bodies had no small cap. | Medium | **Fixed.** 64 KiB for sign-in, MFA, first-admin and token endpoints; 16 MiB other forms; 128 MiB uploads; refused before the body is read. |
| 12 | CSV injection | Exports wrote device, software and ticket text that starts with = + - @ straight into CSV (formula execution in Excel). | Medium | **Fixed.** `app/csvsafe.py` neutralises it for every export. |
| 13 | Headers | No `Cache-Control: no-store` on pages, no COOP/CORP, CSP missing on redirects, HSTS only with an env switch. | Low | **Fixed.** Full header set on every response; HSTS and `Secure` cookies whenever the request arrived over HTTPS (directly or via a trusted proxy). |
| 14 | Monitoring | Failed sign-ins were not logged in a machine-readable way and raised no alert. | Low | **Fixed.** `auth.log` one-line format with a fail2ban filter and jail (`docs/security/fail2ban`); at most one AUTH_ATTACK alert per day and one AUTH_SUSPECT_LOGIN per account per day. |
| 15 | Server banner | uvicorn `Server` header. | Low | **Fixed** in the shipped systemd unit, Windows launcher and container (`--no-server-header`); nginx samples set `server_tokens off`. |
| 16 | PDF export | `/export/<table>?fmt=pdf` returned HTTP 500 for an empty table (43 URLs in the scan). Not a leak (generic page), but noisy and a reliability bug. | Low | **Fixed.** |
| 17 | Sign-in flood | Nothing in front of the app to absorb floods. | Low | **Mitigated.** nginx samples throttle `/login` and `/login/mfa` (not syntax-tested on a live nginx in this pass). |
| 18 | LDAP | Filter and bind input not escaped; empty password could succeed as anonymous bind. | Medium | **Fixed on main** (hardened LDAP login) and kept here; filter escaping now has a fallback so tests with a stub library still run. |

### Checked and found fine

- **Default credentials / debug endpoints:** none. A fresh install has no users until `/setup/first-admin`. No debug or profiler routes. Error pages are generic (no stack traces).
- **CSRF:** double-submit token on every cookie-authenticated mutation (browser `/api/*` included since 0.37.0-beta.1); machine endpoints are exempt by exact path and use their own tokens. ZAP's "absence of anti-CSRF token" on forms is a false positive: the page script adds the hidden token to every POST form on load (see `base.html`); the server rejects a POST without it.
- **Cookies:** `HttpOnly` and `SameSite=Lax` on the session; the CSRF cookie is deliberately readable by script (double-submit) and `Secure` behind TLS.
- **Open redirects at sign-in:** there is no `next` parameter.
- **Path traversal on downloads:** checked in the 2026-11 audit (`safe_under`); unchanged.
- **Dependencies:** `pip-audit -r install/requirements.txt`: no known vulnerabilities (2026-12-13).
- **Unauthenticated routes:** nine method and path pairs answer an anonymous browser: `GET /login`, `POST /login`, `POST /setup/first-admin` (only while no user exists), `POST /api/agent/ingest` and `POST /api/snmp/ingest` (token required; 422 without a body), and `/docs`, `/docs/oauth2-redirect`, `/openapi.json`, `/redoc` (all 404). Re-run `scripts/unauth_route_inventory.py` after adding routes. Optional public pages (status page, forgot-password) appear only when an administrator turns them on.

## Scanner results

| Scanner | Result |
|---|---|
| pip-audit | No known vulnerabilities. |
| Bandit | 543 findings (19 high, 290 medium, 234 low). The highs are all **outbound** connector behaviour toward managed devices (SSH auto-accept host keys in Paramiko, TLS verification off for device APIs, FTP config export, SHA-1/MD5 used for fingerprints and dedupe, not security). Not reachable by an inbound attacker; tracked below. The 221 B608 mediums are SQL built with f-strings: values are bound parameters; the interpolated parts are table or column names from fixed allow-lists (reviewed 2026-11). |
| Semgrep OSS | 21 findings. Fixed: CSV formula injection (2). Same outbound/non-security classes as Bandit (SHA-1, RSA size in seed data, unverified TLS context in the agent's opt-in mode). Deferred: stdlib XML parsing of scanner output (expat does not fetch external entities; move to defusedxml), subprocess call with an admin-set chrony path. |
| OWASP ZAP | See below. |

### OWASP ZAP 2.17.1 (isolated seeded instance, own box, nothing else touched)

Alert types (instances in brackets). Same seeded instance and the same admin session for both runs; the unmodified main build exhausted memory during the crawl, so "before" is main plus only the connection-close fix.

| | Before | After |
|---|---|---|
| Unauthenticated baseline | 0 High, **2 Medium** (CSP script-src and style-src unsafe-inline), 1 Low, 4 Info | 0 High, **0 Medium**, 1 Low, 4 Info |
| Authenticated spider + active scan, High | **1**: "SQL Injection" on the `back` field of POST /alerts/{id}/action (false positive: the handler only accepts /alerts paths; the same field exposed the real open redirect, finding 10) | **0** |
| Medium | **4**: Absence of Anti-CSRF Tokens (5), CSP unsafe-inline script (5) and style (5), CSP header not set (5) | **2**: Absence of Anti-CSRF Tokens (1296, false positive: script adds the token on load, server rejects tokenless POSTs); CSP header not set (577, on 403 refusals from the CSRF layer to ZAP's tokenless POSTs; **fixed afterwards** in <commit> and covered by a test, not re-scanned) |
| Low | **5**: Application Error Disclosure (43) and Debug Error Messages (31) from the empty-table PDF 500s, cookie without HttpOnly (the readable CSRF cookie), Private IP Disclosure (312), Unix timestamp (3) | **3**: cookie without HttpOnly (1360, the CSRF double-submit cookie by design), Private IP Disclosure (78, seeded demo addresses), Unix timestamp (3) |
| Info | 7 | 7 |

Limits of this comparison: the "before" active scan ran about 55 minutes; the "after" active scan was capped at 14 minutes (ZAP reported no progress past 0 % for the whole window), so its coverage of injection rules is much thinner. Treat "0 High" after as "none found in a short scan", not as a full clean bill. A full-length rescan of the final build is the first item to repeat before a public release. ZAP ran from this box against an instance on this box; no lab host and no other MMIT instance was scanned.

## Deferred (not done in this pass)

- **WebAuthn / passkeys.** MMIT has TOTP and recovery codes only. A phishing-resistant second factor is the next step for exposed installs.
- **Outbound trust:** Paramiko `AutoAddPolicy` and `verify=False` toward managed devices. Not an inbound risk, but it should become pin-on-first-use with a visible fingerprint.
- **Rate limits on token endpoints** (`/oauth/token`, agent and SNMP ingest). Tokens are long random values and bodies are capped; only the proxy throttle applies.
- **Per-route upload caps.** The global 128 MiB multipart cap now covers every upload; tighter per-route limits remain open from the 2026-11 audit (S6).
- **defusedxml** for the scanner's XML parsing.
- **CAPTCHA:** deliberately not added (offline-first, no outside services).

## Behaviour changes operators will notice

- 5 wrong passwords from one address for one name lock that pair for a minute (then 2, 4, ... up to an hour). The previous limit was 8 tries then 15 minutes.
- Pages are `no-store`; pressing Back after sign-out shows nothing from the app.
- Existing sessions keep working after the upgrade (they are stamped on first use). A new idle limit of 2 hours was already in place; the 12-hour absolute limit is new.
- Integrations that scraped `/openapi.json` anonymously now need an administrator session or `MMIT_API_DOCS=1`.

## Merge notes for rbac-msp

Both branches touch sign-in and session code. Suggested order: **merge this branch first**, then rebase rbac-msp. Conflicts found in a trial merge (not committed):

| File | Overlap | Resolution |
|---|---|---|
| `app/main.py` (sign-in) | rbac sets `request.session["uid"]` then `bind_session()` (session epoch for revocation); this branch calls `ag.new_session(request, uid=...)`. | Keep `ag.register_success` and `ag.new_session`, then call `bind_session(request, u["id"])` **after** it (new_session clears the session, so the epoch must be written afterwards). Both revocation mechanisms can coexist; rbac's epoch also covers admin "revoke sessions". |
| `app/p4/mfa.py` (code step) | rbac adds `bind_session` after MFA success; this branch rewrote the step with lockouts, one-time codes and new_session. | Take this branch's block and add the `bind_session` call after `ag.new_session`. |
| `app/p4/__init__.py` | `MODULES` list: rbac adds "rbac", "useradmin"; this branch adds "signin". | Union, keep alphabetical. |
| `app/ldap_auth.py` | Comment-only after merging main's LDAP hardening. | Either side. |
| `tests/e2e_nav.py` | Both add menu entries and change the expected count. | Add both: `/settings/security`, `/settings/access`, `/admin/users`; recount. |
| `app/templates/users_admin.html` | One inline `onclick` (select-all checkbox) is blocked by the new CSP. | Use `data-onclick="checkAll" data-args='["[name=uid]"]'` (action already in `csp-actions.js`); `tests/e2e_csp_browser.py` will catch any template that regresses. |
| Forgot-password (rbac `/forgot`, `/me/password`) | rbac has its own 5-per-15-minutes limiter. | After merge, route it through `authguard.register_failure` / `blocked_seconds` (same lockouts, same log and alerts) and answer identically whether or not the account exists. Log it as an auth event for fail2ban. |
| New public routes | `/forgot` and the reset-link page are anonymous. | Re-run `scripts/unauth_route_inventory.py`; add them to the expected list. |
