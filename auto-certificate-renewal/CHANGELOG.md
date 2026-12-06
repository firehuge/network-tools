# Changelog

All notable changes to Auto-Certificate-Renewal (ACR). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Pre-releases (`-beta.N`) can change behaviour between betas.
Database migrations are additive only: an upgrade never drops or rewrites data, and the previous version still opens a migrated DB.

## [Unreleased]

## [1.0.0-rc.1] - 2026-12-06

First release candidate for 1.0. No database changes.

### Fixed
- `acr update` without a terminal (service, scheduled task, remote shell) no longer ends in a Python traceback at the
  confirmation prompt. It stops with "re-run with --yes" (exit 2) and changes nothing.

### Changed
- Encryption-level rules from a live `acr level-test` on F5, Cisco, pfSense, VyOS and MikroTik: Cisco IOS XE takes RSA
  only (it refuses ECDSA PKCS#12), BIG-IP refuses P-521, FTD / pfSense / VyOS / MikroTik take P-521, and ML-DSA is
  refused before any change on all six. `deploy` now stops with the reason instead of failing part way.
- README rewritten for first-time visitors: what ACR does, the CA/Browser Forum 200 → 100 → 47-day schedule (with
  sources), supported devices with tested / inferred labels, quick start, screenshots (synthetic data).
- TESTING-STATUS: 1.0 readiness audit (advertised vs proven), the level-test matrix and the unattended renewal soak.
  Windows packaging is tested on Windows Server 2025 (Windows 10/11 not tested).
- The MSI is Authenticode-timestamped, so its signature stays valid after the signing certificate expires.

### Added
- Lab CA (`localca`) `minutes` setting for short-lived test certificates, used by the unattended renewal soak.
- `SECURITY.md`: how to report a vulnerability.

## [0.3.0-beta.12] - 2026-12-06

- **Windows upgrade now restarts the server.** Re-running `install.ps1` (what `acr update` and the MSI upgrade steps do) left the old web server running, so the old version kept answering. It now stops the server (`-m app.main`, never the CLI that runs `acr update`) before replacing the code.

## [0.3.0-beta.11] - 2026-12-06

Found in the live update test on a fresh Windows Server:

- **Update check on a fresh Windows server.** Python could fail with `CERTIFICATE_VERIFY_FAILED` because Windows adds a public root to its certificate store only when its own TLS stack first meets it. On Windows the check now makes one HEAD request to the same host through PowerShell (Windows' own stack) and retries once; nothing extra is trusted. The error message now explains certificate failures and names `ACR_UPDATE_CAFILE` (extra trusted root, for example a TLS-inspecting proxy).
- **`install.ps1 -Python "C:\Program Files\Python312\python.exe"`** failed because the path was split at the space. Existing paths are used as given; launcher forms such as `py -3.12` still work.

## [0.3.0-beta.10] - 2026-12-06

Click-to-update: a **Check for updates** button that only runs when an admin clicks it.

### Added
- About page > **Updates** (admins, CSRF-protected): asks GitHub Releases for the newest `acr-v*` release, shows its
  release notes, and **Download and verify** saves the package for this install type in `<data>/updates/gui-<version>/`
  only if the Ed25519-signed `SHA256SUMS` verifies against the pinned key and the package matches it. Installing stays
  `acr update` (backup, migrate, health check, automatic rollback). Every click is in the audit log.
- MSI updates also check Authenticode on Windows: intact signature and the pinned ACR release certificate as signer.
- `acr update --pre` (pre-releases are opt-in; a beta install already sees betas), release notes in `acr update --check-only`,
  and a clear offline / air-gapped message with the **Get the latest version** link.
- `ACR_UPDATE_PROXY` for the check and downloads (otherwise `HTTPS_PROXY` / `NO_PROXY`), `ACR_UPDATE_DISABLED=true`.
- The release lookup, signature and checksum code is now the shared `app/toolupdate.py` module, identical in PAAT and the other app tools.

### Removed
- The optional daily "update available" notice (`ACR_UPDATE_CHECK`) and its background thread: no background checks at all.

## [0.3.0-beta.9] - 2026-12-06

Encryption levels: test and push certificates at every key strength, including post-quantum ML-DSA.

### Added
- **Encryption levels** (`app/levels.py`, [docs/ENCRYPTION-LEVELS.md](docs/ENCRYPTION-LEVELS.md)): `rsa2048`, `rsa3072`,
  `rsa3072-sha384`, `rsa4096`, `rsa4096-sha512`, `ec256` (default), `ec384`, `ec521`, `mldsa44`, `mldsa65`, `mldsa87`,
  each with key, size, hash, security bits, FIPS and CNSA flags. Key type fields now take a level id.
- `acr levels [--kind --version --fips --json]`: what each device kind can take, with the reason.
- Device level gate: `deploy` refuses a level the device cannot use **before any change** (for example ML-DSA on PAN-OS,
  P-521 on browser-facing GUIs warns). `"force_level": true` on the binding overrides; dry runs log `PLAN would refuse`.
- `opensslca` issuer: a tiered OpenSSL CA with one `openssl ca` section per level, local or on a Windows CA host over pinned
  WinRM HTTPS (CA keys never leave the host). Profile `ike` issues IKE certificates (serverAuth + clientAuth).
- `acr level-test`: issue one certificate per level and push it to several devices, then print a level x device matrix.
- `acr add-cert --key-exception` for the `rsa2048` baseline.
- ML-DSA keys and CSRs (needs `cryptography` 47+); PKCS#12 export refuses ML-DSA with a clear message.

### Fixed
- WinRM scripts with large data (an ML-DSA-87 CSR is ~10 KB) failed with "The filename or extension is too long";
  files are now uploaded in pieces that fit the command line.
- `openssl ca` over WinRM failed with an empty error because PowerShell 5.1 treated openssl's stderr progress as a
  terminating error; success is now judged by the output file and openssl's own message is returned on failure.
- PAN-OS `install_signed` (CSR made on the firewall, signed by the CA) only imported the leaf, so PAN-OS rejected it with
  "Certificate chain cannot be validated, required CAs not found" when the issuing/root CAs were not already on the box.
  It now imports the trust-anchor CAs (root first) before the leaf, the same as the key+cert install path. Found and
  verified on a live PAN-OS 12.1.9 FIPS-CC PA-VM. (`tests/test_panos_fips.py`)

## [0.3.0-beta.8] - 2026-12-05

Windows MSI fixes from the first real install (Windows Server 2025, signed 0.3.0-beta.7 MSI).

### Fixed
- `install.ps1` aborted on every host without git (`git` CommandNotFoundException under `-ErrorAction Stop`), so the
  MSI install could not finish. The build stamp now comes from `BUILD_INFO` (shipped in the MSI, packages and source
  tarball); git is only used when present.
- `msiexec /x` left the scheduled task and web server running, the `ACR HTTPS` firewall rule, and
  `C:\Program Files\ACR` (code + venv). Uninstall now runs `install.ps1 -Uninstall` first (stops the task and its
  python.exe, removes the firewall rule and the code). Data in `C:\ProgramData\ACR` is kept unless `PURGE=1`
  (`msiexec /x <msi> /qn PURGE=1`). Major upgrades do not run it.
- Betas of the same x.y.z (MSI ProductVersion is numeric, e.g. 0.3.0) installed side by side. A newer MSI now replaces
  the older one (`AllowSameVersionUpgrades`).
- `install.ps1 -Uninstall` now uses the `-Prefix`/`-Data` recorded at install time (`HKLM\SOFTWARE\Auto-Certificate-Renewal`)
  and refuses to delete a drive root or system folder.

### Added
- Apps & features shows the full version and build date (ARP comments) and links to the network-tools folder.
- CLI JSON arguments (`--settings`, `--binding`, policy/window/group specs) accept `@file.json`. Windows PowerShell 5.1
  strips the double quotes inside native-command arguments, so inline JSON did not work there.

## [0.3.0-beta.7] - 2026-12-01

### Added
- Cisco ACI placements **live-tested** on the same APIC simulator 6.2(3g): `ca-trust` / `pki-tp` (import or
  rotate a fabric `pkiTP` so LDAP-SSL, TACACS over TLS, and syslog TLS can trust that CA), `cert-auth-ca`
  (point `commRsClientCertCA` at that CA; `clientCertAuthState` stays disabled unless
  `binding.enable_client_cert` is true), and `user-cert` / `aaa-user-cert` (self-signed leaf on a local user
  only — APIC does not accept CA-signed `aaaUserCert`).
- Cisco ACI management HTTPS also live-tested with AD CS (RSA-4096) and Let's Encrypt staging (Route 53
  DNS-01, RSA-4096) including deploy, renew and rollback.

### Fixed
- Cisco ACI: refuse an expired leaf, a wrong or incomplete issuing chain, or overwrite of a key ring ACR did
  not create (including factory `default`) before changing HTTPS. Validate the issuance chain before importing
  a trustpoint.
- Cisco ACI: RSA-3072 is skipped at key-ring upload (APIC has no `mod3072`); HTTPS bind is refused if the ring
  is missing, so the previous leaf keeps serving.
- Cisco ACI: prune unused ACR-managed key rings and trustpoints when the fabric is at the 8-key-ring or
  16-`pkiTP` cap (never `default`, the current HTTPS ring, or a trustpoint still referenced by a key ring or
  client-cert CA).
- Cisco ACI: retry `aaaLogin` on HTTP 404/500/502/503 and disconnects (the simulator returned 404 HTML after
  bursts of object changes).
- Cisco ACI: `commRsClientCertCA` is written at RN `rsclientCertCA` with `tDn` only (`tnPkiTPName` is not a
  writable attribute).
- Cisco ACI: `pkiTP` import requires a self-signed root. ACME chains that omit the trust anchor are completed
  from the `extra_ca_pem` device setting, or refused with a clear error before HTTPS changes.
- Cisco ACI: ECC P-256 key rings use `eccCurve=prime256v1` (APIC rejects cryptography's `secp256r1` name).

## [0.3.0-beta.6] - 2026-12-01

### Added
- Cisco ACI (`cisco-aci`) `https-keyring` (alias `management`) is now **live-verified** on an APIC simulator
  (6.2(3g), single controller, no leaf switches). ACR imports the issuing chain as a `pkiTP` trustpoint, creates
  or reuses a `pkiKeyRing`, and points `commRsKeyRing` at it. After the change it waits for management HTTPS to
  present the new leaf and for aaaLogin to work again; rollback restores the previous key ring (often `default`).
  RSA-3072 is rejected (APIC accepts RSA 1024/2048/4096 or ECC). The session sends the `APIC-challenge` token
  required for writes. See docs/PLACEMENT.md for simulator limits.

## [0.3.0-beta.5] - 2026-12-01

### Added
- F5 binding `httpd` (alias `management`) rotates the BIG-IP Configuration utility / iControl REST certificate.
  The cert and key are staged under `/config/httpd/conf/ssl.crt` and `ssl.key` (not the default `server.crt` /
  `server.key` names). ACR runs `tmsh modify sys httpd` with `ssl-certfile` and `ssl-certkeyfile` together so
  Apache `ssl.conf` is rewritten and httpd restarts. A pre-change snapshot is stored for rollback. After every
  change ACR waits until management HTTPS presents the new leaf (serial / SHA-256) and iControl login works
  again. SSH is not changed. If 443 does not come back with the new certificate, the previous cert is restored
  automatically (over SSH if REST is down). Leftover httpd processes that hold :443/:80 after a failed stop
  are reaped over SSH, then `bigstart start httpd`. Auth tokens are deleted on session reset so a restart
  cannot exhaust the login-token cap.

### Changed
- F5 `httpd` deploy, rollback, redeploy and renew-now were **tested live** on BIG-IP 17.1.2.2 (198.51.100.251,
  hostname F5.example.com) on 2026-12-01, 1:13–1:14 PM CST. The expired `*.example.com` wildcard was
  replaced with a lab-CA certificate for `F5.example.com` (AD CS denied that name — not in the permitted
  list; Let's Encrypt was not used). The renewed certificate (version 71) was left in place. See docs/PLACEMENT.md.

## [0.3.0-beta.4] - 2026-12-01

### Fixed
- F5 `server-ssl` rollback now restores the previous cert, key and chain as they were (a snapshot taken at bind time).
  Rolling back a profile that used BIG-IP's built-in `default.crt` + `default.key` no longer PATCHes the key as
  `default.crt`, which BIG-IP rejects with HTTP 400 ("File object by name ... is missing"). A legacy `prev_binding`
  that is only the cert name still resolves `.crt` to a matching `.key` when that key exists.

### Changed
- F5 `server-ssl` new placement, rotate-in-place, renew and rollback are **tested live** on BIG-IP 17.1.2.2
  (Let's Encrypt staging for a new profile; lab CA for rotation of an existing profile). See docs/PLACEMENT.md.

## [0.3.0-beta.3] - 2026-12-01

### Added
- docs/PLACEMENT.md: new placement vs rotate-in-place matrix for every adapter and binding (live / unit / inferred).
- PAN-OS GlobalProtect bindings, **tested live** on the FIPS-CC PA-VM (11.1.6-h7) and a PA-440 (normal mode):
  `gp-portal` / `gp-gateway` (point an existing portal or gateway at an ACR SSL/TLS profile, or rotate the certificate
  inside its existing profile; rollback restores the previous reference and certificate) and `certificate-profile`
  (CA chain for client-certificate auth: create a new profile, or replace an expiring CA named in `match_ca` and earlier
  `acr-ca-*` entries while keeping other CAs and their OCSP settings; rollback restores the exact CA list).
- GlobalProtect bindings also **tested live through Panorama** (11.1.13-h17, template-stack push to the PA-VM).
- FortiGate `sslvpn` binding **tested live** (FIPS-CC 61E, lab SSL VPN): deploy, renew, rollback.
- FortiGate `user-peer` binding: CA of a PKI user (`config user peer`) for certificate authentication; new acr-* peer or
  rotate the CA of an existing peer; rollback. Needs User & Device read-write on the API profile.
- F5 `server-ssl` binding: create a server-ssl profile from /Common/serverssl or swap cert/key/chain in place; rollback.

### Fixed
- Trust-list placements (PAN-OS certificate profile, FortiGate PKI peer) use only the certificate's own
  signature-checked issuance path, never an unrelated `extra_ca_pem` root (which would have trusted, for example,
  every Let's Encrypt client certificate).
- PAN-OS certificate-profile deploy when the keypair was already on the device (install skipped) now finds the chain.

## [0.3.0-beta.2] - 2026-12-01

### Added
- PAN-OS FIPS-CC support, **tested live** on a PA-VM running PAN-OS 11.1.6-h7 in FIPS-CC mode (standalone) with AD CS
  and Let's Encrypt (staging and production) certificates: FIPS-CC is detected from `show system info`; key size and
  signature digest are checked before any change; the CA chain is imported root first; the leaf is imported as PEM
  with a PKCS#8 key encrypted with PBES2/AES-256 (PKCS#12 stays the default in normal mode). Device settings
  `fips_cc` (override) and `import_format` (`pem` / `pkcs12`).
- PAN-OS: when the chain's root is neither issued nor on the device (ACME cross-signed chains), ACR stops before any
  change and names the root to add with `extra_ca_pem` (PAN-OS FIPS-CC otherwise refuses the import with "required CAs not found").
- `acr set-device-settings DEVICE --settings JSON [--pem-file KEY=PATH]` to change device settings (for example
  `extra_ca_pem`) without re-adding the device.
- FIPS-CC guidance in the GUI: devices list and device page show a FIPS-CC badge and the extra steps for that vendor
  (chain first, encrypted PKCS#8, key/digest minimums, Panorama must also be FIPS-CC, factory reset, SSH service
  restart, no pre-FIPS backup restore for admin accounts).
- docs/VENDOR-API-SETUP.md: step-by-step least-privilege API account setup for PAN-OS, Panorama and FortiGate.
- Cisco ACI (APIC) adapter `cisco-aci`, **inferred / untested** (built from Cisco's public APIC REST docs, mock-tested
  only): pkiTP trustpoint, pkiKeyRing, commHttps key ring rebind and rollback.
- FortiGate FIPS-CC: Let's Encrypt staging and production tested live (FortiOS 7.4.9) with `extra_ca_pem`.

### Fixed
- Post-deploy cleanup could delete the object the deploy had just replaced when a renew followed a manual rollback,
  so the next `acr rollback` failed (seen live on PAN-OS). Cleanup now never removes the rollback target.
- PAN-OS FIPS-CC: a rejected PKCS#12 import (PAN-OS 11.1: "format 'pkcs12' is not an allowed keyword") now says to
  drop `import_format`; the chain hint is only added to chain errors.

### Fixed
- FortiGate: live-tested on a FortiGate 61E (FortiOS 7.4.9, FIPS-CC). The CA chain is now imported root-first before the
  leaf (FIPS-CC refused the leaf otherwise), and a leaf without Basic Constraints is refused before any change.
- FortiGate: the ACR test `ssl-ssh-profile` is created by cloning `deep-inspection` (a plain create fails FortiOS 7.4
  validation but still saves the object), a half-made profile is deleted, and a profile in re-sign mode is refused
  (FortiOS ignores `server-cert` there).
- FortiGate: every binding is verified by API read-back, then by TLS handshake when `verify_port` is set; the admin HTTPS
  restart during an `admin-gui` change no longer fails the deploy; rollback of an ACR-created profile deletes it so the
  import can be removed; already-imported CAs are recognised (FortiOS 7.4 lists them without PEM).

### Added (FortiGate)
- FortiGate: HA (FGCP) primary check and cluster checksum wait, `extra_ca_pem` trust anchors, FIPS-CC detection in
  preflight, inventory usage for admin-gui / sslvpn / ssl-ssh-profile. Least-privilege API profile in docs/REQUIREMENTS.md §4.11.
- AD CS: the default Microsoft policy module omits Basic Constraints on end-entity certificates (template flags and
  request-extension lists are not enough). Use the TameMyCerts policy module (Apache 2.0) to add CA:FALSE on the
  device template so FIPS-CC FortiGates can import those leaves. A generic policy file is in docs/ADCS.md. ACR still
  refuses a FIPS-CC deploy if the leaf lacks the extension.
- Docs: FortiGate is listed as live-verified (README, FIREWALL-REQUIREMENTS). FIPS-NIST notes official PAN-OS FIPS-CC
  certificate import rules (CA chain first, RSA 2048+ or ECDSA 256+, SHA-256+, PKCS#8); that path is not live-tested.

## [0.3.0-beta.1] - 2026-11-30

First public beta.

### Added
- Signed releases: DEB, RPM, MSI, source tarball and container image, with `SHA256SUMS` signed by a pinned Ed25519 key (plus GPG).
- `acr update`: check, download, verify, back up, upgrade, migrate, health-check, and roll back automatically on failure.
  Supports `--check-only`, `--version`, and offline `--from DIR`. It never runs by itself.
- Optional "update available" notice in the GUI (`ACR_UPDATE_CHECK=true`, off by default).
- `acr migrate`; `/healthz` now reports the version.
- Requirements, firewall, packaging and updating guides (docs/REQUIREMENTS.md, FIREWALL-REQUIREMENTS.md, PACKAGING.md, UPDATING.md).
- Device-side key generation on PAN-OS and BIG-IP; HA awareness for PAN-OS and BIG-IP.
- Network TLS discovery, CT monitoring, revocation and CRL/OCSP checks.
- Encrypted backups, active/passive HA mode, and Prometheus metrics with alert rules.
- JEA endpoints for IIS and AD CS (least privilege on Windows).
- Production release signing keys (Ed25519 `acr-release-2026-1` pinned in `acr update`, GPG for packages and
  `SHA256SUMS.asc`); fingerprints and manual verification in docs/UPDATING.md. Key rotation: `SHA256SUMS.sig` may carry
  old + new signatures, and `REVOKED_KEYS` blocks retired keys.

### Changed
- The package name is `auto-certificate-renewal` (Ubuntu ships an unrelated `acr`). The command is still `acr`.
- The license is Apache-2.0, as part of network-tools.

### Security
- The pre-publication lab signing key is revoked; no public release is signed with it.

## [0.2.0] - 2026-11-30

Internal pre-release: issuance (ACME DNS-01 with Route 53, AD CS), deploy and rollback adapters, RBAC and approvals, scheduling,
the export fallback, and the FIPS-aligned crypto policy. Not published.
