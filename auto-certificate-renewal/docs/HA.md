# Backups and high availability

## Encrypted backups (live-verified on lab-acr, see TESTING-STATUS)
1. On a machine that is NOT the ACR server: `acr backup-keygen --private-out acr-backup-kek.pem` prints the
   public key (`acr-backup-x25519:...`). Keep the private key offline (password manager / HSM / safe).
2. On the ACR server: put the public key in a file and set `ACR_BACKUP_RECIPIENT=/etc/acr/backup.pub`,
   `ACR_BACKUP_DIR=/var/backups/acr` (optional `ACR_BACKUP_INTERVAL` seconds, default 86400; `ACR_BACKUP_KEEP`, default 14).
   The scheduler then writes backups itself; or run `acr backup` from a timer (`deploy/linux/acr-backup.timer`).
3. Each run writes two files: `acr-db-<ts>.acrbk` (SQLite online backup) and `acr-vaultkey-<ts>.acrbk`
   (software master key; in pkcs11/tpm modes only a description, because that key never leaves the device).
   Ship them to DIFFERENT places (e.g. DB to object storage, key file to a second vault).
   Format: X25519 ECIES -> HKDF-SHA256 -> AES-256-GCM, header authenticated; the server can write backups
   but cannot read them.
4. Restore: `acr restore --identity acr-backup-kek.pem --db acr-db-*.acrbk --key acr-vaultkey-*.acrbk --to /var/lib/acr`.
   It checks the GCM tag, the content hash, SQLite `integrity_check`, and that the vault key opens the DB's
   sealed secrets before writing anything (0600; refuses to overwrite without `--force`).
5. Test a restore monthly (`acr restore ... --to /tmp/acr-restore-test`) and alert on `ACRBackupStale`.

## Active/passive HA
ACR pushes to devices, so two active nodes would race (double imports, commit collisions on PAN-OS,
flapping bindings). HA is therefore active/passive with a fenced, deliberate promotion:

| Node | Env | Behaviour |
|---|---|---|
| primary | `ACR_HA_ROLE=primary`, `ACR_HA_PEER=https://standby:8443` | scheduler runs; writes backups; ships them to the standby (rsync/scp from the backup timer) |
| standby | `ACR_HA_ROLE=standby`, `ACR_HA_PEER=https://primary:8443` | GUI/API up, `/healthz` says `standby`; scheduler and `acr run-once` refuse to issue or deploy |

Promotion (primary lost): on the standby `acr ha-status` (peer must be down), `acr restore` the newest
shipped backup with `--force`, set `ACR_HA_ROLE=primary`, restart. Fence the old primary first (stop the
service or block it) so it cannot come back as a second primary. RPO = backup interval (default 24 h;
use 1 h for busy installs); RTO = a few minutes.

Stronger options (not built): Postgres with a leader lease (`SELECT ... FOR UPDATE` on a lease row) so
promotion can be automatic; or Litestream continuous replication of the SQLite file to object storage.
Neither was needed for the lab.
