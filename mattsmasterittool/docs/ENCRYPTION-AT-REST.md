# Encryption at Rest

This guide explains how MMIT protects stored data and how the cryptographic inventory reports that
posture to operators and auditors. MMIT uses three layers. Each layer is independent, and the
inventory page shows all three together.

| Layer | What it protects | Who provides it |
|---|---|---|
| 1. Application secret fields | Stored credentials, SSO/webhook/cloud secrets, PSKs, e-sign key | MMIT (`app/keyvault.py`) |
| 2. Host volume | The database file, evidence files, backups and logs on disk | Operating system (dm-crypt / LUKS) or cloud volume encryption |
| 3. Database file (optional) | Every SQLite page, including data that is not a secret field | SQLCipher (`MMIT_DB_ENGINE=sqlcipher`) |

## Layer 1: Application-level encrypted columns

- Secret fields are encrypted by `app.keyvault` before they are written to the database.
- New ciphertext uses either **AES-256-GCM** (`mmit2` format) or **Fernet** (AES-128-CBC + HMAC-SHA256).
  The choice follows the vault cipher setting: `auto` writes AES-256-GCM in FIPS-strict mode or on a FIPS host,
  otherwise Fernet. FIPS-strict mode always writes AES-256-GCM. Older tokens of either format stay readable.
- The master key ring lives outside the database. Protect the key file with host permissions and, ideally, host volume encryption.
- Self-backups are encrypted separately: **MMITBK2** (PBKDF2-HMAC-SHA256, 600,000 iterations, + AES-256-GCM) by default.
  Legacy MMITBK1 backups (scrypt + Fernet) still restore but are not written in FIPS mode.
- Key escrow files use PBKDF2-HMAC-SHA256 + AES-256-GCM.

Layer 1 is always active. It does not encrypt non-secret columns (hostnames, tickets, findings), which is why layers 2 and 3 matter.

## Layer 2: Host volume encryption (dm-crypt / LUKS)

Full-disk or data-volume encryption protects every file MMIT stores, including the SQLite database, WAL files,
evidence, and backups.

### Ubuntu 24.04

- During installation choose the encrypted LVM option, or encrypt the data volume with LUKS2 after install.
- Check: `lsblk -f` shows `crypto_LUKS` on the backing partition and a `crypt` mapping above it.

### Rocky Linux 9

- During installation select **Encrypt my data** (LUKS2 is the default format).
- Check: `lsblk -f` and `sudo cryptsetup status <mapping-name>`.

### Automatic unlock

- **TPM2:** enroll with `sudo systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7 <device>` and add `tpm2-device=auto`
  to the `/etc/crypttab` options.
- **Tang / Clevis (network-bound unlock):** `sudo clevis luks bind -d <device> tang '{"url":"https://tang.example.com"}'`
  and enable the Clevis units. Keep a recovery passphrase.
- Keep at least one offline recovery key stored according to your key-management policy.

### Verifying from the host

```
lsblk -f
cat /sys/block/dm-*/dm/uuid      # CRYPT-LUKS2-..., CRYPT-LUKS1-... or CRYPT-PLAIN-... for dm-crypt
cat /etc/crypttab                # configured encrypted mappings (optional)
```

MMIT performs the same check without running commands: it finds the mount that holds its data directory in
`/proc/self/mountinfo`, resolves the backing block device in `/sys/dev/block`, and reads the device-mapper UUID,
following device-mapper slaves (for example LVM on top of LUKS) and partitions. It reports:

| Status | Meaning |
|---|---|
| `luks2` | LUKS2 mapping found (`encrypted: true`) |
| `luks1` | LUKS1 mapping found (`encrypted: true`) |
| `dm-crypt` | Plain dm-crypt mapping found (`encrypted: true`) |
| `not_detected` | The mount is visible but no dm-crypt/LUKS mapping is underneath (plain ext4/xfs, overlayfs, or cloud volume encryption that is not visible inside the guest) |
| `unknown` | Non-Linux host, or procfs/sysfs not readable (restricted container) |

Only the mount point, filesystem type and device-mapper type are reported. Block-device names, serials and LUKS UUIDs are never returned.
Cloud providers (for example AWS EBS with KMS) encrypt volumes below the guest, so the guest reports `not_detected`.
Record that with the audited cloud-attestation control on **Settings → Security**.

## Layer 3: Optional SQLCipher database encryption

- Set `MMIT_DB_ENGINE=sqlcipher` and provide the passphrase in `MMIT_DB_KEY` or `MMIT_DB_KEY_FILE`.
  A SQLCipher driver (`sqlcipher3` or `pysqlcipher3`) must be installed. The default SQLite backend is unchanged when unset.
- SQLCipher encrypts database pages. Verify on an opened database with `PRAGMA cipher_version`; standard SQLite returns no value.
- MMIT runs `PRAGMA cipher_version` on its active connection and reports `sqlcipher_active`, `cipher_version` and
  `engine` (`sqlcipher` or `sqlite3`).
- **Key management:** prefer systemd credentials so the passphrase is not stored in the unit file or environment of other processes:

```
# /etc/systemd/system/mmit.service.d/sqlcipher.conf
[Service]
LoadCredential=mmit-db-key:/etc/mmit/db.key
Environment=MMIT_DB_ENGINE=sqlcipher
Environment=MMIT_DB_KEY_FILE=%d/mmit-db-key
```

  Restrict `/etc/mmit/db.key` to root (`chmod 600`). Rotate with the offline rekey procedure (stop MMIT first).
- On FIPS hosts, confirm the SQLCipher build uses a FIPS-validated crypto provider before relying on it for FIPS evidence.

## How posture is reported

**UI:** `/compliance/crypto-inventory` has an **Encryption at Rest** card with the three layers, and the
cryptographic primitives table lists the three at-rest layers as rows.

**Exports:** `/compliance/crypto-inventory.csv` and `/compliance/crypto-inventory.json` (also `?format=csv|json`)
include the at-rest rows and the `at_rest_posture` object. CSV cells are formula-safe.

**API:** `GET /api/v1/compliance/crypto-inventory` (`compliance:read`) returns the additive `at_rest_posture` object:

```json
{
  "at_rest_posture": {
    "field_secrets": {"encrypted": true, "vault_format": "aesgcm", "cipher": "AES-256-GCM (mmit2)", "backup_format": "MMITBK2 (PBKDF2-HMAC-SHA256 + AES-256-GCM)"},
    "database": {"sqlcipher_active": false, "cipher_version": null, "engine": "sqlite3"},
    "host_volume": {"status": "luks2", "encrypted": true, "mountpoint": "/", "fstype": "ext4", "dm_type": "luks2", "crypttab_present": true, "detail": "LUKS2 dm-crypt volume detected"},
    "layers_encrypted": 2,
    "layers_total": 3,
    "summary": "2 of 3 at-rest layers detected as encrypted (application secret fields, database, host volume)"
  }
}
```

Existing response fields are unchanged. Responses carry `X-API-Version: 1` and `X-Request-Id`.

The older read-only endpoint `GET /api/v1/security/encryption-at-rest` remains available and reports the database
file header, host storage mechanism and cloud attestation.

### Evidence mapping

| Control | Evidence from MMIT |
|---|---|
| NIST SP 800-53 SC-28 (Protection of Information at Rest) | Crypto inventory at-rest card/export showing field encryption, database encryption and host volume status |
| NIST SP 800-53 SC-28(1) (Cryptographic Protection) | Cipher names (AES-256-GCM, LUKS2) and SQLCipher cipher version |
| NIST SP 800-53 SC-13 (Cryptographic Protection) | FIPS runtime posture and algorithm inventory on the same page |
| FIPS 140-3 | FIPS mode status, known-answer self-test, and approved algorithms used by the vault and backups |
| FedRAMP | Attach the JSON/CSV export plus host evidence (`lsblk -f`, cloud volume encryption configuration) to the control implementation statement |

Report `not_detected` or `unknown` honestly: attach host or cloud-provider evidence rather than treating the absence of a
guest-visible LUKS mapping as proof that data is unencrypted.
