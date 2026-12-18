# MMIT Upgrade, Backup, Rollback & Hardened Migration Guide

**Applies to:** Matt's Master IT Tool (MMIT) Public Beta (`0.42.0-beta.1` -> `0.48.0-beta.1`+)

## 1. Can You Skip Versions When Upgrading?

**Yes (from `0.42.0-beta.1` onward).** MMIT's startup schema migrations are additive and idempotent, legacy `secrets.key` files are automatically adopted into `keyring.json` (`0600`), Fernet secrets continue decrypting alongside FIPS-approved AES-256-GCM tokens, and the `v2` audit hash chain preserves a migration marker so older audit rows still verify.

Single-hop jumps from `0.42` and `0.44` straight to current releases are verified by `tests/e2e_upgrade_backup_restore.py` (including live runs on Ubuntu 24.04.5 LTS).

> **Note:** Upgrading from very old pre-`0.42` alpha/beta installs has not been automated for single-hop jumps; always take a full backup before upgrading.

## 2. Pre-Upgrade Checklist (Always Do First)

1. **Create a self-backup** in the UI (**Admin > Backup & Restore**) or via the CLI backup helper.
2. **Export your passphrase-encrypted key escrow** (**Admin > Crypto & keys**). Since `CR-02`, `keyring.json` is intentionally excluded from self-backups so database backups cannot be decrypted without the key escrow.
3. **Verify the release signature** before installing:
   - Check `SHA256SUMS` + `SHA256SUMS.sig` and `release.json` + `release.json.sig` with MMIT's Ed25519 public key (or use **About > Check for updates**, which verifies signatures automatically and blocks accidental downgrades).

## 3. Standard Upgrade Steps

- **In-app updater (recommended):** Open **About > Check for updates**, verify the newer version, and run **Download and verify** -> **Install**.
- **Server CLI (`upgrade.sh`):** Run `upgrade.sh` pointing to the verified release archive. Both the updater and `upgrade.sh` refuse downgrades or same-version reinstalls unless root explicitly sets `MMIT_ALLOW_DOWNGRADE=yes`.
- **Post-upgrade check:** Confirm **Admin > Health**, **Admin > Audit Log** (chain verification), and **Admin > Security** (encryption-at-rest & keyring status) all report healthy.

## 4. Rollback Procedure

In-place schema downgrades are not supported once newer migrations have run. To roll back cleanly:

1. Stop the MMIT service (`sudo systemctl stop mmit`).
2. Restore the pre-upgrade application directory and database (`itops.db`, inside the self-backup archive) from your pre-upgrade self-backup.
3. If restoring onto a fresh host or after key rotation, import your **key escrow** so `keyring.json` contains every key ID referenced in the backup manifest.
4. Start the service (`sudo systemctl start mmit`) and verify audit chain integrity.

## 5. Migrating from Stock `mmit.service` to Hardened `systemd` (`1.3 OK`)

Stock installs run with a permissive `systemd` unit (~`6.6 MEDIUM` on `systemd-analyze security`). To harden an existing Linux install to **`1.3 OK`** (`deploy/systemd/mmit.service`):

1. Ensure the dedicated non-root `mmit` service user owns `/var/lib/mmit` (mode `0700`, `keyring.json` mode `0600`) and `/var/log/mmit`.
2. Install `deploy/systemd/mmit.service` into `/etc/systemd/system/mmit.service` and run `sudo systemctl daemon-reload`.
3. Verify zero errors and the hardened score:
   ```bash
   sudo systemd-analyze verify /etc/systemd/system/mmit.service
   sudo systemd-analyze security mmit.service
   ```
4. Restart MMIT (`sudo systemctl restart mmit`) and place it behind `deploy/nginx/mmit-tls13.conf` or `deploy/caddy/Caddyfile` for TLS 1.3 termination.

> **Tradeoff note:** `NoNewPrivileges=yes` intentionally disables raw-socket `nmap` sweeps from the MMIT web process; standard SSH/WinRM/SNMP/API discovery and compliance checks continue working normally.
