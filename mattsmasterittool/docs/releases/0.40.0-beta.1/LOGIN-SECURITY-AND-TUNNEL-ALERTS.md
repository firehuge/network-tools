# Login security, session controls and tunnel alerts (BETA)

## 1. Sign-in consent banner

**Admin > Sign-in security > Sign-in consent banner** (global administrators): **Off** (default), **Standard DoD notice**, **Standard DoW notice**, or **Custom text** (plain text, up to 8,000 characters).

- When on, the local sign-in page, the MFA step and the SSO / CAC entry points send visitors to `/banner` until they tick "I have read and accept this notice". The customer portal uses the same sign-in page.
- Optional: show the banner again once per session after sign-in.
- A sign-in that skipped the banner before authentication (for example identity-provider initiated SAML) is shown the banner right after sign-in (`/banner/after`).
- Changing the text asks everyone again. Acknowledgements are recorded in the audit log with time and source address, and again with the user after sign-in.

## 2. Password and MFA policy

**Settings > Password policy** (`/settings/password-policy`, platform administrators) sets minimum length (and a separate minimum with MFA), composition, history, maximum age, blocklist and required MFA.

- Each rule comes from the explicit setting, then the compliance profile, then the built-in default. Defaults match earlier behaviour: 12 characters, a letter and a digit, no history, no expiry, blocklist on for new passwords.
- For a user in several organisations, the strictest value wins.
- Existing passwords are checked at the person's next sign-in, not retroactively. The age clock for existing accounts starts at their first sign-in after a maximum age is set.
- Break-glass accounts and the last active local platform administrator are never forced to change; their sign-ins write an audit warning instead.
- The blocklist is a shipped list of common passwords plus an optional uploaded file.
- **First run:** administrator MFA is required unless the installer ticks the acknowledgment box. The choice is audited.

## 3. Session controls

Pages:
- **My sessions** (`/me/sessions`): every signed-in account, including customer accounts. See your sessions, end one, end all others, or **lock now**. It also shows your last sign-in time and address, and failed attempts since then.
- **Settings > Session controls** (`/settings/sessions`, platform administrators): settings, all active sessions, end any session.

Features (all off by default):

| Setting | Default | What it does |
|---|---|---|
| Concurrent-session limit (global, plus per role class: platform administrator, tenant administrator, everyone else) | 0 = unlimited | When a new sign-in would go over the limit, the **oldest** sessions are ended and audited. The person signed out sees why on the sign-in page. A new sign-in is never refused. |
| Idle lock | 0 = off | After that many idle minutes, the next request goes to `/lock` (other methods and API calls get 423). The session is **not** ended. The password (plus the authenticator code for MFA accounts) unlocks it and returns to the page. The normal idle sign-out still applies. SSO accounts have no local password, so the lock page offers sign-out. |

- Last sign-in: the first page after sign-in shows the previous sign-in time and address, and failed attempts on the account since then.
- The lock is enforced on the next request. An unattended page that is already open stays visible until then.
- Session cookie: the cookie now lasts up to 72 hours (the largest absolute-lifetime setting), and the configured absolute and idle limits decide when a session ends. Before, the cookie stopped after 8 hours whatever the session settings said.

### The 8-hour old-cookie grace window

This release signs session cookies with SHA-256. For **8 hours after the first start of the version that introduced the SHA-256 signer**, cookies signed the old way (SHA-1) are still accepted and re-issued as SHA-256, so nobody is signed out at the upgrade. A restart does not extend the window. After it, an old cookie counts as no session and the user lands on the sign-in page.

- The 8-hour window is fixed and does not follow the 72-hour cookie lifetime.
- In FIPS-strict mode, on a FIPS host, or with `MMIT_SESSION_LEGACY=0`, old cookies are refused at once, which signs users out once at the upgrade.

## 4. IPsec tunnel-down alerts

Tunnel-down alerts are not new in this release; they shipped in 0.39.0-beta.1. This section is here for reference.

Tunnel monitoring is **opt-in**: tick **Alert me when this tunnel goes down** on a tunnel, or turn it on for all tunnels on **Operate > Monitoring > Threshold rules** (global admin).

- Checks are read-only and use each device's saved read connection.
- A tunnel going from Up to Down raises a high **IPSEC_TUNNEL_DOWN** alert. Recovery raises **IPSEC_TUNNEL_UP** and resolves the Down alert. Tunnel-down alerts are urgent and are not held for the daily digest.
- **Unknown is never treated as Down** unless there is positive evidence that the security association is missing ("no SA", "no IKE SA"). Permission or connection errors are reported as such, never as Down.
- **pfSense:** if the SSH account cannot read the strongSwan SA list, the check tries a non-interactive `sudo -n swanctl --list-sas`; if sudo is missing or refuses, the result is Unknown with the reason, never Down.
- **Juniper Junos (SRX / vSRX, beta):** read over SSH. Up means the IKE SA is up and an IPsec SA is installed for the peer. Down means the lists were read and no usable SA exists. A peer with no configuration is Unknown.
- Maintenance windows and alert routing (webhook, email, on-call group) apply as for other alerts.

Example: tunnel `site-a-to-site-b` between `192.0.2.10` and `192.0.2.20` goes down. After the next poll MMIT raises "IPsec tunnel site-a-to-site-b is down: ...", and when it recovers, "IPsec tunnel site-a-to-site-b recovered".
