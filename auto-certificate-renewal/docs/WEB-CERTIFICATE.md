# ACR's own web certificate

A certificate tool has to be able to renew its own certificate. ACR can: an **admin** replaces the certificate that
browsers see on ACR's web page from **Settings › Web certificate**, from the command line, or by letting ACR renew it
automatically like any other certificate.

- [How it starts](#how-it-starts)
- [Replace the setup certificate (Settings › Web certificate)](#replace-the-setup-certificate)
- [Internal, internet-facing, or both](#internal-internet-facing-or-both)
- [Advanced: import, CSR, self-signed](#advanced-import-csr-self-signed)
- [Automatic renewal](#automatic-renewal)
- [How the swap works, and how it rolls back](#how-the-swap-works-and-how-it-rolls-back)
- [Command line](#command-line)
- [Containers and reverse proxies](#containers-and-reverse-proxies)
- [Settings and environment](#settings-and-environment)
- [FIPS and crypto policy](#fips-and-crypto-policy)
- [Limits and things to know](#limits-and-things-to-know)

## How it starts

The installer creates a **self-signed certificate** so the page can open over HTTPS on the first run. Browsers warn about it.
That is expected. Once you have connected a certificate source (Let's Encrypt, AD CS, the internal CA, ...) or a DNS account,
the Home page shows a banner, **Replace the setup certificate**, that links to the page. Admins can dismiss the banner.
It never shows to non-admins, and it disappears by itself after the certificate is replaced.

## Replace the setup certificate

Settings › **Web certificate** (admins only; every change needs the CSRF token and is written to the audit log) shows
the certificate in use: subject, names (SANs), issuer, key type, expiry, SHA-256 fingerprint, plus any crypto-policy or
FIPS warnings. Below it are three plain steps:

1. **How do people reach ACR?** Internal only, from the internet, or both.
2. **Pick where the certificate comes from.** ACR lists the matching sources you have connected and what to type.
3. **Check the names, pick a key type, install.** The names are prefilled from this server (host name, the address you used to
   open the page, and its IP addresses, or the public name in `ACR_PUBLIC_HOSTNAME`). Key types: RSA 2048 (needs a written
   reason under the encryption policy), RSA 3072, RSA 4096, ECDSA P-256, ECDSA **P-384 (default)**.

The page reconnects by itself after the swap. Your browser must trust the new chain: a certificate from the company CA is
trusted only on computers that trust that CA, and the staging Let's Encrypt CA is never trusted by browsers.

![Settings › Web certificate: current certificate and the guided steps (synthetic data)](images/gui-webcert.png)

![Home banner while the setup certificate is still in use (synthetic data)](images/gui-webcert-banner.png)

![After a swap: current certificate, automatic renewal and history, including an automatic rollback (synthetic data)](images/gui-webcert-installed.png)

## Internal, internet-facing, or both

| ACR is reached... | Use | Names allowed | Notes |
|---|---|---|---|
| **Internal only** | The company CA (AD CS, internal CA, Vault PKI, ...) or the built-in lab CA | Internal names, `.local`, `.corp`, IP addresses | Public CAs refuse these names. ACR stops before ordering and says why. |
| **From the internet** | Let's Encrypt (or another ACME CA) through a connected DNS account | Public host names only (never IPs, never `.local`) | DNS-01 proves ownership, so ACR does not have to be reachable on port 80. |
| **Both** | A public name that also resolves internally (split-horizon DNS), with a public certificate | The same public name for everyone | Or keep two names and put the public one on the certificate that browsers on the internet see. |

The check that keeps public CAs away from internal names is the same one the Add-a-certificate wizard uses, so the messages match.
IP addresses are supported as names for internal CAs and for self-signed or CSR certificates.

If ACR is internet-facing, put it behind a reverse proxy or a firewall allow-list when you can. See
[Containers and reverse proxies](#containers-and-reverse-proxies).

## Advanced: import, CSR, self-signed

Under **Advanced** on the same page:

- **Import** a PEM chain (leaf first) with its key, or a **PFX/P12** (AES) with its password. ACR checks that the key matches,
  that the chain is complete and linked (signatures verified), that dates are valid, that the certificate is for server
  authentication and is not a CA, and that the key type is allowed. A leaf without its intermediate is refused with the CA name.
- **Make a CSR** for an outside CA: ACR makes the key (kept encrypted until the signed certificate is uploaded), shows the CSR to copy,
  then **Upload the signed certificate** (with the chain). A certificate signed for a different key is refused. Cancel any time.
- **Regenerate self-signed**: the fallback, for names and IPs you give it.

Importing, finishing a CSR, or regenerating a self-signed certificate means you took manual control, so **automatic renewal is
turned off** (and the page says so). Issue from a connected source again to turn it back on.

## Automatic renewal

Issuing from a connected source makes the web certificate a normal **managed certificate** called `acr-web-ui`, with a built-in
target `acr-web-ui-self` (device type `acr-self`). That means the scheduler renews it, and it shows up in reports,
monitoring, alerts and the audit log like every other certificate. Renewal is **opt-in**: tick *Renew automatically* on the
page (or run `acr web-cert auto-renew on`). While it is off the certificate is still listed, but the scheduler skips it.

Automatic renewal of ACR's own certificate is an explicit choice, so it is not held back by the global
`ACR_DRY_RUN_ONLY` switch that protects other devices. A failed renewal rolls back and the previous certificate keeps being served.

## How the swap works, and how it rolls back

Nothing needs root and ACR does not restart.

1. **Validate** (see above). Nothing on disk changes if validation fails.
2. **Back up**: the current good pair is copied to `fullchain.pem.bak` / `key.pem.bak`. A bad pair never replaces a good backup.
3. **Write atomically**: each file is written to a temp file, flushed, and renamed over the old one, with mode `0600` and the service
   user as owner. A crash never leaves a half-written file.
4. **Reload in place.** The running server gets a new TLS context built from the new files (same hardened ciphers and minimum
   version as at start-up). The next TLS handshake uses it, so there is no restart and no dropped session. Connections that
   are already open keep the old certificate until they reconnect. When the command line makes the change it leaves a
   `reload.request` file in the TLS folder and the running server picks it up within about a second and writes `reload.result`.
   If no server answers (ACR is stopped), the files are in place and are used at the next start.
5. **Verify** by connecting to ACR's own HTTPS port and comparing the certificate it presents to the new fingerprint.
6. **Roll back automatically** if any step fails: the `.bak` pair is restored, reloaded and verified the same way, and the page or CLI says
   whether it rolled back. If ACR is started with a damaged pair, the start-up guard restores the `.bak` pair before listening.

**Roll back by hand** any time: the button on the page or `acr web-cert rollback` (it swaps the pair with the previous one, so
running it twice undoes it). The last 25 changes are listed on the page.

## Command line

```
acr web-cert show
acr web-cert issue --issuer NAME --name HOST [--name HOST ...] [--key ec384] [--auto-renew] [--no-install]
acr web-cert import --cert chain.pem --key key.pem        (or --cert file.pfx --password-stdin)
acr web-cert csr --name HOST [--name IP] [--key ec384] [--out web.csr]
acr web-cert csr --signed signed-chain.pem
acr web-cert selfsign --name HOST [--name IP] [--days 397]
acr web-cert rollback
acr web-cert auto-renew on|off
```

Run it as the service user (for example `sudo -u acr acr web-cert show`). Passwords are read from stdin only, never from
an argument. Output never contains private keys.

## Containers and reverse proxies

When `ACR_TLS_CERT` and `ACR_TLS_KEY` are not set, ACR serves plain HTTP. That is how the container image runs behind a reverse proxy
(nginx, Apache, Traefik, a cloud load balancer). The certificate that browsers see then belongs to **the proxy**, so renew it there.
The page explains this and offers nothing to change. To get certificates for the proxy with ACR, add the proxy as a device
(nginx, Apache and others are supported targets), and ACR renews that certificate like any other.

The page is also disabled when `ACR_WEB_CERT_MANAGE=off`, or when ACR cannot write to the TLS folder (a read-only mount).
The reason is shown on the page.

If you want a container to terminate TLS itself, mount a writable folder, set `ACR_TLS_CERT` and `ACR_TLS_KEY` to files inside it,
and the feature turns on.

## Settings and environment

| Variable | Meaning |
|---|---|
| `ACR_TLS_CERT`, `ACR_TLS_KEY` | The certificate chain and key files the web server uses. Unset means plain HTTP and the feature is off. |
| `ACR_WEB_CERT_MANAGE` | `off` turns the feature off. Anything else (or unset) leaves it on when TLS is configured and writable. |
| `ACR_PUBLIC_HOSTNAME` | Optional public name used to prefill the names for an internet-facing certificate. |

Stored in the database: `webcert.autorenew` (on/off), `webcert.banner` (dismissed), `webcert.history`, and the pending CSR (key encrypted).

## FIPS and crypto policy

Keys and ciphers follow the same encryption-level policy as every other certificate ([ENCRYPTION-LEVELS.md](ENCRYPTION-LEVELS.md),
[FIPS-NIST.md](FIPS-NIST.md)). The page shows the crypto mode (FIPS-validated OpenSSL, FIPS required, or standard), that TLS 1.2 and 1.3 are served
with SP 800-52r2 cipher suites, and the key types the policy allows (ECDSA P-256/P-384, RSA 3072 and up; RSA 2048 only with a written reason).
Keys outside the policy, weak signatures and an old 3DES/RC2 PFX are refused or flagged with a plain message. Before the swap, ACR loads
the new pair into a TLS context with the policy ciphers, so a certificate the policy cannot serve never goes live. In FIPS environments use a certificate
from your company CA.

## Limits and things to know

- Browsers and API clients must trust the new chain. A staging or lab CA is for testing only.
- Open keep-alive connections finish on the old certificate. The page reconnects on its own.
- A reverse proxy in front of ACR keeps showing its own certificate.
- With several ACR servers (HA), run the change on each one that serves HTTPS.
- Only one change runs at a time (a lock file in the TLS folder).
