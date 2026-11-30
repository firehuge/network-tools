# Changelog

All notable changes to Auto-Certificate-Renewal (ACR). The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Pre-releases (`-beta.N`) can change behaviour between betas.
Database migrations are additive only: an upgrade never drops or rewrites data, and the previous version still opens a migrated DB.

## [Unreleased]

### Fixed
- FortiGate: live-tested on a FortiGate 61E (FortiOS 7.4.9, FIPS-CC). The CA chain is now imported root-first before the
  leaf (FIPS-CC refused the leaf otherwise), and a leaf without Basic Constraints is refused before any change.
- FortiGate: the ACR test `ssl-ssh-profile` is created by cloning `deep-inspection` (a plain create fails FortiOS 7.4
  validation but still saves the object), a half-made profile is deleted, and a profile in re-sign mode is refused
  (FortiOS ignores `server-cert` there).
- FortiGate: every binding is verified by API read-back, then by TLS handshake when `verify_port` is set; the admin HTTPS
  restart during an `admin-gui` change no longer fails the deploy; rollback of an ACR-created profile deletes it so the
  import can be removed; already-imported CAs are recognised (FortiOS 7.4 lists them without PEM).

### Added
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
