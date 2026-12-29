# Backups

Backups of MMIT itself are managed in **Admin > System > Backup and restore** (`/settings/backup`). A backup contains the database and the server files, such as the session secret and CA keys, but not the master key ring that decrypts stored secrets. Export the key escrow on the **Crypto & keys** page (**Admin > Sign-in security > Encryption**, `/admin/crypto`) and keep it apart from the backups. Without it, a restore on a new server cannot open the stored secrets.

**Backup jobs** under **Network & Servers > Backups & configs** is a different page. It tracks backup jobs of other systems. This chapter is about backing up MMIT itself.

## Take a backup

1. Open **Admin > System > Backup and restore**.
2. Click **Back up now**. The new backup appears in the backup list with its time and size.
3. To keep a copy off the server, open **Download full backup (encrypted)**, enter an **Encryption passphrase** of at least 12 characters, or tick **Use saved backup passphrase instead**, and click **Download full backup**. The file ends in `.mmitbk`.
4. Export the key escrow on the **Crypto & keys** page (**Admin > Sign-in security > Encryption**, `/admin/crypto`) if you have not already, and store it separately.

[Screenshot: the Backup and restore page with the backup list and download form]

Downloads are audited. Treat every backup as containing server secrets.

## Schedule backups

1. On **Backup and restore**, find **Schedule, encryption & Postgres**.
2. Set **Every N hours**. The default is 24. Set 0 to turn scheduled backups off.
3. Set **Keep newest** to the number of backups to keep.
4. Optionally set an **Encryption passphrase** for scheduled backups.
5. Optionally choose an **Off-box backup destination** and an **Off-box path prefix**. Destinations are managed under **Network & Servers > Backups & configs > Config exports**.
6. Click **Save**.

The page shows the folder where backups are stored.

## Restore a backup

A restore replaces the current data. MMIT takes a safety backup of the current state before it restores.

To restore a backup stored on the server:

1. In the backup list, open **Restore** on the backup.
2. Enter **Your password**.
3. Enter the **Passphrase** if the backup is encrypted and it differs from the saved one.
4. Type `RESTORE` and click **Restore this backup**.

To preview a backup file first:

1. Under **Restore from file — preview first**, choose the file.
2. Enter **Your password** and the **Archive passphrase**.
3. Click **Preview restore**. MMIT validates the archive and shows a summary. Nothing is restored until you confirm on the next screen.

To restore on a new server, import the key escrow first, then use **Restore from file (DR / new server)**.

## Test a restore

1. On **Backup and restore**, click **Restore verification tests** (`/backups/restore-tests`).
2. Under **Run Non-Destructive Restore Test**, choose a **Backup artifact**, enter the passphrase if needed, and click **Verify Backup Restore**.
3. Read the result: integrity, table and row parity, and audit chain. The live database is never modified.
4. Optionally set **Scheduled Restore Verification** to weekly or monthly. It is off by default.

[Screenshot: the Backup Restore Verification page with run history]
