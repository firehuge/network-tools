# Vendor API setup: Palo Alto Networks, Fortinet, F5 BIG-IP, and Cisco ACI

Step-by-step setup of the account ACR uses on each device. [REQUIREMENTS.md](REQUIREMENTS.md) §4 has the
permission tables. This page is the how-to. Everything here works from the web UI. No SSH or console session is
needed first, except for the one FIPS-CC step marked below. For FIPS-CC devices also read
[FIPS-NIST.md](FIPS-NIST.md#device-fips-cc-modes).

General rules:

- One dedicated account per device, used only by ACR. PAN-OS partial commits rely on this.
- Allow only the ACR server's address (trusted hosts / permitted IPs).
- Generate the API key once, store it only in ACR (`acr add-device ... --creds-stdin` or the Add device form), and
  never put a password in a URL. ACR does not need the password once it has a key.
- Point the service (management UI, GlobalProtect, SSL inspection profile...) at an ACR-managed profile once by hand,
  or let ACR create a test profile (`"create": true`) first.

## Palo Alto Networks PAN-OS firewall (direct)

Tested live: PA-440 PAN-OS 11.1.6-h40 (normal mode) and PA-VM PAN-OS 11.1.6-h7 in **FIPS-CC mode** (standalone),
both with the least-privilege role below.

1. **Admin role.** Device → Admin Roles → Add, name `acr-cert`, role type Device.
   - XML API tab: enable **Configuration, Operational Requests, Commit, Import**. Disable Report, Log, User-ID,
     Export and IoT.
   - Web UI tab and REST API tab: disable everything. Command Line: **None**.
2. **Administrator.** Device → Administrators → Add, name `acr-cert`, Administrator Type **Role Based**, Profile `acr-cert`,
   a long random password (local authentication). Commit.
3. **Restrict the source.** Device → Setup → Interfaces → Management → Permitted IP Addresses: add the ACR server
   (this restricts every management service on that interface, so include your admin hosts too). Optionally set
   Device → Setup → Management → Authentication Settings → **API Key Lifetime** and plan to re-key.
4. **Generate the key** from the ACR server with POST (the password stays out of URLs and logs):

   ```
   curl -sk -X POST https://FIREWALL/api/ --data-urlencode type=keygen \
        --data-urlencode user=acr-cert --data-urlencode "password@/path/to/0600-password-file"
   ```

   Then add the device: `printf '{"api_key":"%s","username":"acr-cert"}' "$KEY" | acr add-device fw1 panos FIREWALL --settings '{"admin":"acr-cert"}' --creds-stdin`.
   `admin` must be the API admin's name: ACR commits only that admin's changes (partial commit).
5. **Preflight**: `acr preflight fw1` shows the version, HA state and `fips_cc`.

What the role can and cannot do (checked live on the FIPS-CC PA-VM with the `acr-cert` key): config get/set, op
commands, import and commit work; `type=export`, `type=log` and `type=report` are refused. The XML API cannot limit
`config` to an xpath, so the key can still change any configuration: treat it as privileged.

### PAN-OS in FIPS-CC mode: extra steps

- Turning FIPS-CC on is done from the Maintenance Recovery Tool and **factory-resets** the firewall (config, admins,
  licences applied locally, certificates). Create the role, admin and key after the reset. Do not restore a
  configuration backup taken before FIPS-CC: its admin password hashes do not work in FIPS-CC mode, and those admins
  cannot log in.
- **SSH** (only if you use it for anything else): after committing the FIPS-CC SSH settings, run
  `set ssh service-restart mgmt` once from the console or an existing SSH session. ACR itself only uses the XML API.
- ACR detects FIPS-CC from `show system info` (`operational-mode: fips-cc`) and then: checks RSA ≥ 2048 / ECDSA ≥ 256
  and SHA-256+ signatures before any change; imports the whole CA chain root first; imports the leaf as PEM with a
  PKCS#8 key encrypted with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) and a one-time passphrase.
- The firewall validates the chain up to a self-signed root on import. Let's Encrypt chains end in a cross-signed
  certificate, so add the root once:
  `acr set-device-settings fw1 --pem-file extra_ca_pem=isrgrootx1.pem` (staging: `letsencrypt-stg-root-x1.pem`,
  "(STAGING) Pretend Pear X1"). Without it ACR stops before any change and names the missing root.
- A Panorama that manages a FIPS-CC firewall must itself be in FIPS-CC mode, and at the same or a newer PAN-OS version.

## Palo Alto Networks Panorama (template push)

Tested live: Panorama 11.1.13-h17 → PA-VM (normal mode).

1. Panorama → Admin Roles → Add, type **Panorama**, name `acr-cert`; XML API: Configuration, Operational Requests,
   Commit, Import enabled, the rest disabled; Web UI / REST API disabled; CLI None.
2. Panorama → Administrators → Add `acr-cert`, Role Based, profile `acr-cert`. Commit to Panorama.
3. Key: same POST keygen against Panorama.
4. Device settings: `{"mode": "panorama", "template": "TPL-...", "template_stack": "TS-...", "devices": ["<serial>"], "admin": "acr-cert"}`.
   ACR imports into the template, commits Panorama (partial, its own changes), then pushes the template stack to the
   listed serials (HA peers are added automatically).

## Fortinet FortiGate (FortiOS REST API)

Tested live: FortiGate 61E FortiOS 7.4.9 in **FIPS-CC mode** (HA a-p cluster, one member), with the profile below.

1. **Admin profile.** System → Admin Profiles → Create New `acr-cert`: VPN **Read/Write**; Firewall → Custom →
   Other **Read/Write** (only for the `ssl-ssh-profile` binding); System → Custom → Configuration **Read/Write**
   (only for the `admin-gui` binding; also lets ACR read HA and FIPS-CC state); User & Device **Read/Write** (only
   for the `user-peer` binding); everything else None. The CLI form is in
   REQUIREMENTS.md §4.11.
2. **REST API admin.** System → Administrators → Create New → **REST API Admin**: username `acr-cert`, profile
   `acr-cert`, VDOM root (or the VDOM that owns the certificates), PKI group off, CORS off, **Trusted Hosts** = the ACR
   server /32. Save; the key is shown **once**. CLI: `config system api-user` + `execute api-user generate-key acr-cert`.
3. Add the device: `printf '{"api_key":"%s"}' "$KEY" | acr add-device fgt1 fortigate FGT-ADDRESS --port 443 --creds-stdin`.
4. **Preflight** shows the version, HA role and `fips_cc`. In a cluster point ACR at the primary/cluster address.

### FortiGate in FIPS-CC mode: extra steps

- Enabling FIPS-CC (`config system fips-cc`) reboots the unit; check your release's FIPS-CC guide for what is reset.
  Create or re-check the API admin afterwards, and do not rely on admin accounts from a configuration backup taken
  before FIPS-CC.
- The leaf needs the **Basic Constraints** extension. Let's Encrypt has it. The default AD CS policy module leaves it
  out: add CA:FALSE with TameMyCerts (see [ADCS.md](ADCS.md)). ACR refuses a leaf without it before any change.
- The CA chain must be present before the leaf; ACR imports it root first. Add the Let's Encrypt root with
  `acr set-device-settings fgt1 --pem-file extra_ca_pem=<root.pem>`.
- The local certificate is imported as PKCS#12 (PBES2/AES-256, HMAC-SHA256), which FIPS-CC FortiOS accepts.
- Changing `admin-server-cert` restarts HTTPS admin (and the REST API). Keep SSH/console access while testing.
- ACR does not use SSH on FortiGate.


## F5 BIG-IP (iControl REST)

Needs an Administrator (or equivalent) with iControl REST and bash (`util/bash`) so ACR can install crypto
objects and stage the management (httpd) certificate.

1. Create a local user with Administrator (bash). Restrict the user's allowed addresses to the ACR server if
   you can. Store the username and password in ACR; they are also used for the SSH fallback on the `httpd`
   binding, never to reconfigure sshd.
2. Verify iControl: `GET https://<mgmt>:443/mgmt/tm/sys/version` with a token from `/mgmt/shared/authn/login`.
3. For traffic certificates (`client-ssl`, `server-ssl`, `cert-references`) ACR uploads to
   `/var/config/rest/downloads` and `install sys crypto cert/key`.
4. For the Configuration utility certificate, use binding `httpd` (alias `management`). ACR copies the
   cert/key under `/config/httpd/conf/ssl.crt` and `ssl.key` using names other than `server.crt` /
   `server.key`, then runs `tmsh modify sys httpd ssl-certfile … ssl-certkeyfile …` together (K12522815).
   That rewrites `conf.d/ssl.conf` and restarts httpd; the GUI and REST drop for a few seconds. After the
   change, a TLS handshake to :443 must present the new leaf, and a new iControl login must succeed.
5. Keep SSH enabled and tested before the first rotation. If 443 does not return the new certificate, ACR
   restores the previous `ssl-certfile` / `ssl-certkeyfile` (over SSH if REST is down) and starts httpd
   again. Do not point this binding at a lab or production box that you can reach only over HTTPS.


## Cisco ACI (APIC)

Needs an APIC user with the `admin` role (or write on `pkiext` and the fabric communication policy) and domain `all`.
Store the username and password in ACR. Bindings: `https-keyring` (alias `management`), `ca-trust` (alias `pki-tp`),
`cert-auth-ca`, and `user-cert` (alias `aaa-user-cert`).

1. Verify API access: `POST /api/aaaLogin.json` then `GET /api/node/class/firmwareCtrlrRunning.json`. Writes need the
   `APIC-challenge` header (the login token); ACR sets this automatically.
2. `settings.comm_policy` is the fabric management access policy (default `default`). ACR does not change ports, TLS
   versions or ciphers on that policy.
3. ACR imports the issuing chain as `pkiTP` (`uni/userext/pkiext/tp-acr-ca-…`), creates a versioned `pkiKeyRing`
   with the leaf and key, and points `commHttps` `commRsKeyRing` at it. The key is sent as unencrypted PKCS#8 PEM
   (the APIC API has no encrypted-key import). Use `verify_tls` with the APIC certificate pinned or trusted.
4. Key rings accept RSA 1024/2048/4096 or ECC (`prime256v1`, `secp384r1`, `secp521r1`). ACR's default crypto
   policy does not allow RSA-2048 without a flagged exception; RSA-4096 and P-256/P-384 are the practical
   choices. RSA-3072 is refused before any key-ring or HTTPS change. An APIC holds at most 8 key rings and
   16 certificate authorities; ACR prunes unused ACR-managed objects (never `default`, the current HTTPS ring,
   or a trustpoint still in use) and refuses if the fabric is still full.
5. Certificate authorities (`pkiTP`) must include a self-signed root. Let's Encrypt ACME chains omit the trust
   anchor: set it with `acr set-device-settings <device> --pem-file extra_ca_pem=<root.pem>` (staging:
   `letsencrypt-stg-root-x1.pem` / `(STAGING) Pretend Pear X1`; production: `isrgrootx1.pem` / ISRG Root X1).
   Without the root, APIC returns "Failed to split certificate chain" and ACR rolls back.
6. Changing the key ring or the client-certificate CA restarts NGINX on the APIC (and on every fabric switch, if
   any). Management HTTPS drops briefly. Keep another path (SSH or a second APIC) before the first rotation.
   ACR waits for the new leaf and restores the previous key ring if 443 does not return it.
7. `ca-trust` imports or rotates a named `pkiTP` so LDAP-SSL, TACACS over TLS, and syslog TLS can trust that CA
   (providers pick a Certificate Authority from this store; ACR does not create the providers).
8. `cert-auth-ca` points `commRsClientCertCA` at that CA for HTTPS client-certificate login. Leave
   `clientCertAuthState` disabled unless you set `binding.enable_client_cert` — enabling it can require a client
   certificate and lock out password login.
9. `user-cert` attaches a **self-signed** leaf to a local user (`binding.user`) as `aaaUserCert` for
   signature-based API auth. Third-party-signed user certificates are not supported by APIC; use `cert-auth-ca`
   for CA-based client-certificate login. The private key never leaves ACR.

A simulator has no leaf switches, so only the APIC NGINX instance restarts. On a hardware fabric treat this as a
maintenance-window change.
