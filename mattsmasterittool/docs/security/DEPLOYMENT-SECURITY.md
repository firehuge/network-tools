# Deploying MMIT where outsiders can reach it

**Recommendation: do not put MMIT's login page directly on the internet.** MMIT holds device credentials, configuration backups, vulnerability
data and compliance evidence. Even with the protections below, a login page that anyone on earth can reach is an attack surface you do not need.
Put one of these in front of it, in this order of preference:

1. **VPN only.** MMIT listens on an internal address; people reach it through the company VPN. Nothing is exposed.
2. **An identity-aware proxy (Cloudflare Access, Tailscale Serve, Azure AD Application Proxy, or similar).** The proxy authenticates the person first
   (SSO plus MFA) and only then forwards traffic. MMIT's own sign-in is a second layer. Restrict the tunnel/origin so MMIT only accepts the proxy.
3. **A TLS reverse proxy with an address allowlist.** nginx (sample in `install/server/nginx-mmit.conf`) terminating TLS, allowing only known
   source networks at the proxy or the host firewall.
4. **Directly on the internet** (not recommended). If you must, do all of "Before you expose it" below, run fail2ban, and watch the alerts.

## Before you expose it (any option)

| Step | Why |
|---|---|
| Complete **/setup/first-admin** first | A fresh install has no users until the first admin is created; whoever reaches the page first creates it. Do this before DNS or the firewall points at the server. |
| Terminate TLS at the proxy and set `MMIT_COOKIE_HTTPS=1` | The session cookie gets the `Secure` flag and HSTS is sent. The app also adds both when a trusted proxy sends `X-Forwarded-Proto: https`. |
| Bind MMIT to `127.0.0.1` (default for the systemd install) | The proxy is the only way in. The container image binds all interfaces on its private network only; do not publish its port 8080. |
| Make the proxy **overwrite** `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`) | MMIT's per-address lockouts and the auth log use the address uvicorn derives from it. The bundled configs do this. Never let a client-supplied value through. |
| Keep `--forwarded-allow-ips` at the proxy's address only | The shipped unit and the container images default to `127.0.0.1`. Set `MMIT_FORWARDED_ALLOW_IPS` for containers; the bundled Compose file sets it to the fixed address of its nginx container. Do not use `*`. See `install/container/README.md`, including the upgrade step that recreates an existing Compose network. |
| Run as the unprivileged `mmit` user | The web app never needs root. The installers already do this; the update/NTP helpers are separate root-owned units. |
| Turn on **Settings → Sign-in security → Require MFA for administrators** after every admin has enrolled TOTP | Passwords alone should not protect administrator accounts on a reachable login page. |
| Set the **admin network allowlist** if admins only work from known networks | Administrator accounts then sign in only from those addresses, even with the right password. MMIT refuses to save a list that would lock you out. |
| Install the **fail2ban** filter and jail from `docs/security/fail2ban` | Adds a firewall-level block for sources that keep failing. |
| Leave the API docs off | `/docs`, `/redoc` and `/openapi.json` answer 404 to anonymous callers (administrators can still open them). `MMIT_API_DOCS=1` publishes them; do not set that on an exposed server. |
| Start uvicorn with `--no-server-header` | The shipped unit, container and Windows launcher already do. |

## What MMIT itself does about attacks

- **Lockouts.** Failures are counted three ways in a 15-minute window: per address and account (default 5), per account from any address (default 10, stops
  distributed guessing) and per address across all accounts (default 30, stops spraying). A lock lasts 1 minute (5 minutes for an address), doubles with each repeat
  inside 24 hours, and tops out at 60 minutes. The correct password is refused while locked. Names that do not exist lock exactly like real ones, so lockouts reveal nothing about who has an account.
  Administrators see locks on **Settings → Sign-in security** and can clear one (audit-logged). Thresholds and the cap are editable there.
- **No account enumeration.** One error for every failure, a dummy password check for unknown names (same cost as a real wrong password), identical pages.
- **Sessions.** A new session id on every sign-in (pre-login cookies never gain access), 2 hours idle and 12 hours absolute by default (both editable),
  sign-out revokes the cookie server-side, "sign out everywhere" revokes older sessions, `HttpOnly` and `SameSite=Lax` always, `Secure` behind TLS.
- **MFA.** Optional TOTP with recovery codes. Code guessing is throttled by the same lockouts, a code cannot be replayed, and a half-finished sign-in (password accepted, code not yet entered) expires after 5 minutes and opens nothing.
- **Headers.** A strict Content-Security-Policy using a per-request nonce (no `unsafe-inline` scripts, no inline event handlers, no external hosts, so it works offline), HSTS behind TLS, `frame-ancestors 'none'`, `nosniff`, Referrer-Policy, Permissions-Policy, COOP/CORP, and `Cache-Control: no-store` on pages.
- **Request limits.** Sign-in and token bodies are capped at 64 KiB, other form bodies at 16 MiB, uploads at 128 MiB (all environment-tunable), refused before they are read.
- **Alerts without spam.** One `AUTH_ATTACK` alert per day however many lockouts occur, and one `AUTH_SUSPECT_LOGIN` per account per day when a sign-in succeeds right after a burst of failures. Details stay on the Sign-in security page; the alert only points to it.
- **Log for fail2ban and the SIEM.** `auth.log` in the data directory (also journald / `docker logs`): one line per event.

## Reverse-proxy sample

`install/server/nginx-mmit.conf` and the container's `nginx.conf.template` already include a 20-requests-per-minute-per-address throttle on `/login` and `/login/mfa`
(burst 10, status 429), `server_tokens off`, TLS 1.2/1.3 only and an overwritten `X-Forwarded-For`. Add your allowlist in the 443 server block, for example:

```
allow 192.0.2.0/24;     # office
allow 198.51.100.0/24;  # VPN egress
deny all;
```

Cloudflare Access: create a self-hosted application for the hostname, require your identity provider plus MFA, and make the origin accept only Cloudflare (tunnel, or firewall to Cloudflare ranges).
Use the tunnel's connecting-IP header only if uvicorn is told to trust the tunnel client; otherwise every user appears to come from the connector and per-address lockouts act on it.

## Client certificate sign-in

`/auth/mtls/login` requires both the existing `cac_proxy_key`, sent by the reverse proxy in `X-MMIT-Proxy-Key`,
and a connecting proxy address listed in `MMIT_TRUSTED_PROXY_CIDRS`. Set this to `127.0.0.1/32` for a proxy on the
same host, or to the proxy container's address. It is separate from the setting used for forwarded client addresses.
`/sso/cac` continues to use the same key. Always replace or clear incoming client-certificate headers at the proxy,
including when certificate sign-in is off, as the current shipped configurations do.
See *Security fix for client certificate sign-in* in `docs/user-guide/20-upgrades.md`.

## Upload limits

The shipped web server configurations keep a default request limit of 50 MiB (Caddy: 50 MB) and raise it only for these upload routes:

| Route | Application limit | Proxy limit |
|---|---|---|
| POST `/settings/backup/upload-restore` | 128 MiB | 129 MiB |
| POST `/settings/backup/restore-preview` | 128 MiB | 129 MiB |
| POST `/linux-scans/content/import` | 128 MiB | 129 MiB |
| POST `/netpatch/plans/{pid}/fortigate/execute` | 128 MiB | 129 MiB |
| POST `/proposals/feed/import` | 50 MiB | 51 MiB |
| POST `/capture/{tid}` | 32 MiB per file, 128 MiB total | 129 MiB |
| POST `/tickets/{tid}/notes` | 25 MiB per file, 128 MiB total | 129 MiB |
| POST `/findings/{fid}/evidence` | 25 MiB per file, 128 MiB total | 129 MiB |

The extra 1 MiB allows for multipart form fields and boundaries. Other upload routes keep their smaller application limits, normally 32 MiB.
The application limits the total content of these uploaded files to 128 MiB by default, even though the individual backup, Linux content and firmware handlers specify larger values.
The nginx upload locations stream request bodies to the application with `proxy_request_buffering off` and limit concurrent requests to two per client address and four in total.
The application refuses uploads larger than 50 MiB on these routes, and chunked uploads on these routes, unless the user is signed in, before reading the body.
If you customize `MMIT_MAX_MULTIPART_BYTES`, update the corresponding web server limits and replace the active web server configuration.

## What is not covered

- No CAPTCHA (MMIT is offline-first and calls no outside service). Lockouts, the proxy throttle and fail2ban take its place.
- MMIT does not terminate TLS itself. Use a proxy.
- A compromised administrator workstation or stolen valid cookie is outside what a login page can prevent; keep idle and absolute timeouts short and MFA on.
