# Security policy: Auto-Certificate-Renewal (ACR)

## Reporting a vulnerability

Please **do not put vulnerability details in a public issue**.

1. Use GitHub private vulnerability reporting on the network-tools repository: **Security** tab → **Report a vulnerability**.
2. If that button is not shown, open a public issue titled "Security contact request" with **no details**. A maintainer
   will reply with a private way to send the report.

Include the ACR version (page footer, About page or `/api/version`), how ACR was installed (DEB, RPM, MSI,
installer script, container), the device or CA kind involved, and steps to reproduce. **Do not attach real device
configurations, certificates with private keys, ACR databases, vault keys, backups or logs.** Redact or make up the data first.

We aim to acknowledge a report within 5 business days and to agree on a fix and disclosure date with you.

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

## Handling of your data

ACR runs on your own server. It keeps its database, vault key and logs in its data directory (for example `/var/lib/acr`
or `C:\ProgramData\ACR`) and sends nothing to the maintainers. The only outbound calls are the ones you configure (your CAs,
your devices, DNS providers) and the optional update check against GitHub releases. See the repository's
[LEGAL.md](../LEGAL.md).
