# Pending release notes (next release, unreleased, beta)

Upgrade notes to include in the next release notes:

- **TLS verification is on by default** for Splunk HEC forwarding and for new config-backup / API monitoring devices (security batch 1). A self-signed lab target now needs the labeled verify opt-out, and turning verification off is audited.
- **Export a key escrow right after upgrading.** Open **Admin > Crypto & keys** (`/admin/crypto`) and export a key escrow. Backups no longer contain the master keys, so a restore on a new server cannot recover encrypted secrets without the escrow. Keep it offline, apart from the backups.
- **FIPS-strict mode (off by default)** limits SSH to FIPS-approved algorithms. SSH targets that only offer Ed25519 host keys or ChaCha20 encryption stop connecting while it is on.
- **HA pairs: upgrade the standby first**, then fail over and upgrade the former active node.
- **FIPS-mode MMIT cannot restore old MMITBK1 backups** (no scrypt in the FIPS provider; confirmed live, and the restore now says so instead of "wrong passphrase"). Make a fresh backup after the upgrade; keep the old backups only for a non-FIPS restore. On a FIPS host new backups are always MMITBK2, even with the legacy backup format selected.
- **Ed25519 under Rocky 9 FIPS:** Ed25519 signing works under Rocky 9 FIPS, but SSH under the FIPS policy refuses Ed25519 keys, so FIPS RHEL targets need ECDSA P-384 or RSA SSH keys. In FIPS-strict mode (or on a provider without Ed25519) new e-signatures, audit anchors and evidence packages use ECDSA P-384 / SHA-384, and old Ed25519 signatures show "unverifiable in FIPS mode" rather than failing. The FIPS app items (B-20) and the P-384 fallback were live-tested on Rocky 9 FIPS (Rocky 9.9, 2026-12-15); Rocky 10 FIPS is still untested. See docs/security/FIPS-AND-KEYS.md section 14.
- **Behavior change: admin MFA is on by default at first run** unless the installer ticks the acknowledgment box (B-06).
- **Legacy report schedules are paused after upgrading.** Saved-view email schedules migrate to Scheduled reports as paused, needs-review schedules and send nothing until their owner reviews and resumes them; ownerless or multi-org schedules need an administrator to finish them.
