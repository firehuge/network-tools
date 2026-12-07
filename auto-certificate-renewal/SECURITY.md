# Security policy: Auto-Certificate-Renewal (ACR)

## Reporting a vulnerability

Open a regular issue on the public network-tools repository: <https://github.com/firehuge/network-tools/issues/new>

Prefix the title with `[ACR]`, for example `[ACR] update signature check can be skipped`.

In the issue, name the affected tool (ACR), the version (page footer, About page or `/api/version`), and the impact in general terms. Mention how ACR was installed (DEB, RPM, MSI, installer script, container) and the device or CA kind if it matters. Do **not** post exploit code, secrets, or step-by-step reproduction in the public issue. A maintainer will follow up privately for details.

**Do not attach real device configurations, certificates with private keys, ACR databases, vault keys, backups or logs.** Redact or make up the data first.

We aim to acknowledge a report within 5 business days and to agree on a fix and disclosure date with you.

The folder and title-prefix list for every public tool is in the [network-tools SECURITY.md](https://github.com/firehuge/network-tools/blob/main/SECURITY.md). If you can, also add the `security` and `auto-certificate-renewal` labels.

## Supported versions

| Version | Supported |
|---|---|
| Latest 1.x release (and the current release candidate) | yes |
| 0.x betas | no, upgrade with `sudo acr update` |

## What is in scope

- The ACR server, web GUI, API and CLI in this folder, and the release packages (DEB, RPM, MSI, source tarball).
- The update path (`acr update`, the GUI **Check for updates** button): signature, hash and Authenticode checks.
- How ACR stores secrets: the encrypted vault, the master key file, backups, device and CA credentials.
- Device adapters that change certificates on firewalls, load balancers, routers and servers.

Out of scope: weaknesses in the devices or CAs themselves, and setups that turn off ACR's safety features
(for example `verify_tls=false` on a device, or running the GUI over plain HTTP on an untrusted network).

## Release signing

Every release ships `SHA256SUMS` signed with Ed25519 (`.sig`) and GPG (`.asc`); Linux packages are GPG-signed and the MSI is
Authenticode-signed. The public keys and fingerprints are in [docs/UPDATING.md](docs/UPDATING.md). `acr update` refuses a
package that fails any of these checks. If you find a release that does not verify, report it as a vulnerability.

## Key export

Exporting a private key (one certificate, or **Export all keys** / `acr export-all`) is an admin action (or approver, if
you set `key_export_role=approver`). It is always audited (who, when, how many certificates, which protection mode) with
**no passwords, keys or PEM in the log**.

- `key_export=deny` blocks every private-key export. Certificate-only formats still work.
- In FIPS-strict mode (`ACR_KEY_STORAGE=fips` / `pkcs11` / `tpm`, or `fips_strict=on`) key export is blocked unless you
  set `key_export=allow-fips`. Legacy 3DES/SHA-1 PKCS#12 is never allowed in FIPS mode, and bulk export never uses it.
- Password mode: 12+ characters. Each PFX uses PBES2 SHA-256 / AES-256-CBC (100k rounds); the archive itself is
  scrypt + AES-256-GCM. Public-key mode encrypts the archive to an X25519 public key (`acr backup-keygen`) in the same
  envelope as backups; decrypt offline with `acr export-decrypt --key priv.pem`.
- Keys generated on a device (never stored in ACR) are skipped and listed. Key material is never written unencrypted
  to disk or to the log.

## Handling of your data

ACR runs on your own server. It keeps its database, vault key and logs in its data directory (for example `/var/lib/acr`
or `C:\ProgramData\ACR`) and sends nothing to the maintainers. The only outbound calls are the ones you configure (your CAs,
your devices, DNS providers) and the optional update check against GitHub releases. See the repository's
[LEGAL.md](https://github.com/firehuge/network-tools/blob/main/LEGAL.md).
