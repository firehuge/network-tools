# Upgrade notes for MMIT 0.40.0-beta.1 (Public Beta)

For users upgrading from the last public release, 0.39.0-beta.1. Follow `docs/UPGRADING.md` for the upgrade itself (`install/server/upgrade.sh` or the container `upgrade.sh`, both of which back up first and roll back on failure).

Database changes are additive (new tables and columns). Items marked **Action** need something from you.

## 1. Master keys and backups

- **Action: export a key escrow right after upgrading.** Open **Admin > Crypto & keys** (`/admin/crypto`) and export a key escrow. Self-backups no longer contain the master keys, so a restore on a new server cannot open encrypted secrets without the escrow. Keep it offline, apart from the backups, with a passphrase that differs from the backup passphrase. Disaster recovery: install MMIT, import the escrow, then restore the backup.
- On first start, the old `secrets.key` is adopted into `keyring.json`. Both files stay.
- Rollback to an older MMIT works only while no key rotation has run and the vault cipher is Fernet (the default on a non-FIPS host). After a rotation or a switch to AES-256-GCM, do not roll back past this release.
- **FIPS hosts:** an old MMITBK1 backup cannot be restored on a FIPS-mode MMIT (scrypt is not in the FIPS provider). The restore now says so instead of "wrong passphrase". Make a fresh MMITBK2 backup after upgrading. Keep old backups only for a non-FIPS restore. On a FIPS host, new backups are always MMITBK2.

## 2. High availability

- **Action for HA pairs: upgrade the standby first**, then fail over and upgrade the former active node. New backups and HA snapshots use MMITBK2, which an older node cannot read. To keep an older standby syncing during the change, set the backup cipher to legacy on the primary, then switch back.

## 3. Sessions

- Nobody is signed out at the upgrade on a normal host: cookies signed the old way are accepted for **8 hours** after the first start, then users sign in again.
- In FIPS-strict mode, on a FIPS host, or with `MMIT_SESSION_LEGACY=0`, old cookies are refused at once and everyone signs in again once.
- The session cookie can now last up to 72 hours; your configured absolute and idle session limits decide when sessions end.
- Session limits and the idle lock are off by default. Nothing changes unless an administrator sets them.

## 4. Sign-in and accounts

- **First-run installs only:** administrator MFA is required at first run unless the installer ticks the acknowledgment box. Existing installs are not affected by this default.
- Password rules keep their earlier defaults (12 characters, a letter and a digit). Tighter rules apply at each person's next sign-in.
- **Optional: review the password policy.** Open **Settings > Password policy** to set length, composition, history, maximum age, blocklist and required MFA, or to mark break-glass accounts. Accounts that fail a rule you set explicitly are asked to change their password at their next sign-in.
- The sign-in consent banner is off by default.

## 5. Scheduled reports

- **Action: review migrated report schedules.** Old saved-view email schedules are moved to **Reports > Scheduled reports** as **paused**, **needs review** schedules. **They send nothing** until reviewed.
  - Owners: open each one, check recipients, organisation and filter, save, then **Resume**.
  - **Platform administrators:** finish schedules with no owner, a deleted owner, or an owner in several organisations or none. Only a platform admin can assign an owner.
  - The migration runs once at first start and is safe to repeat. Old rows are kept, disabled.
- The old sender, its "Send now" action and the old email box are retired. "Schedule this view" on the report viewer opens the new form.

## 6. Devices and connections

- **TLS verification is on by default** for Splunk HEC forwarding and for new config-backup / API monitoring devices. A self-signed lab target needs the labelled verify opt-out, and turning verification off is audited. Existing devices keep their setting.
- **SSH host keys are pinned on first use.** A changed host key is refused and raises a High alert.
- **SSH to devices that offer only SHA-1 key exchange** (some FIPS-CC PAN-OS devices): the connection is refused with a message pointing to the API path. PAN-OS config collection prefers the API credential when one is saved. The per-device legacy SHA-1 opt-in exists but has no screen in this build, and it is never allowed in FIPS-strict mode.
- **FIPS-strict** (off by default) limits SSH to approved algorithms. SSH targets that only offer Ed25519 host keys, ChaCha20 or SHA-1 key exchange stop connecting while it is on.

## 7. Compliance results that may change

- **PAN-09 (FIPS-CC mode):** stored PAN-OS backups without the operational-mode block now show **REVIEW** instead of MISSING. Run a live pull to decide them. Live pulls now read the mode from `show system info`.
- **PAN-18 (new):** a PAN-OS management SSH profile that offers only SHA-1 key exchange is a MISMATCH.
- **New Medium finding:** a certificate chain that MMIT's trust store does not trust.
- **Network STIG thresholds:** Cisco IOS-04 exec timeout now requires 5 minutes or less; PAN-11 minimum password length now requires 15; Junos idle timeout now requires 10 minutes or less. Devices that passed the older values may now show findings.
- Network proof limits follow an assigned compliance profile; with no profile assigned, results do not change.

## 8. API clients

- Existing API clients keep working: `detail` stays in errors, `status` and `since` still work, and `assets`, `findings` and `systems` still return every row when no `limit` is sent.
- **Action for scripts that create records:** the new `POST /api/v1/tickets` and `POST /api/v1/assets` require an `Idempotency-Key` header.
- Scripts that send filters must use valid columns: an unknown filter column is now a 400.

## 9. Optional

- OCR for screenshot and PDF evidence uses local Tesseract if installed. Without it, uploads still work. Install `tesseract-ocr` and `poppler-utils` (Debian family) or `tesseract` and `poppler-utils` (RHEL family) to enable it.
- AI review is off by default and never required.
- After upgrading, sign in, open **Diagnostics**, and check **About** shows the new version.
