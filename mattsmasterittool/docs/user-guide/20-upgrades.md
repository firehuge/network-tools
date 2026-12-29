# Upgrades

Upgrade a server from a verified release. Verify the download first; see *Signed-release verification*. MMIT accepts a release only if it is signed with the pinned MMIT release key, and it never installs an older version by accident.

## Before you upgrade

1. Read the release notes for the target version.
2. Check free disk space. The upgrade script wants about three times the database size plus about 500 MB.
3. Take a backup in **Admin > System > Backup and restore**, and export the key escrow from the **Crypto & keys** page.
4. Plan a short maintenance window. The server upgrade stops the MMIT service briefly.
5. If you run a warm standby, upgrade the standby first, or both servers together.

## Upgrade with Check for updates

1. Sign in as a platform admin.
2. Click **Check for updates** in the footer, or open **About**. MMIT checks only when you click.
3. Tick **Include pre-releases** if you want beta releases.
4. Click **Download and verify**. MMIT saves the source archive only if `SHA256SUMS` has a valid Ed25519 signature from the built-in release key and the archive matches its checksum. A mismatch is refused and deleted.
5. Run the upgrade commands the page shows, from the unpacked folder.

On an offline server the check cannot reach the release site. Copy the release files over and upgrade by hand.

## Upgrade by hand

These steps are for a Linux server install in `/opt/mmit` with the `mmit` service.

1. Verify the release, then unpack it and change into the unpacked folder.
2. Stop MMIT and copy the whole data directory, including the database and its WAL and SHM files:

```bash
sudo systemctl stop mmit
sudo tar -C /opt/mmit -czf /var/backups/mmit-data-before-upgrade.tar.gz data
sudo systemctl start mmit
```

3. Run the upgrade script from the unpacked release:

```bash
sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh
```

The script:

1. Checks that the app, data directory and database exist, runs `PRAGMA integrity_check`, checks free disk space, and asks for license acceptance.
2. Saves a consistent database snapshot and a copy of the app code, without `data` and `.venv`, under `data/backups/upgrade/`.
3. Stops the service and syncs `app/`, `agent/`, `ansible/`, `docs/` and `install/` from the release. The data directory and the virtual environment are not replaced.
4. Updates the Python packages in the virtual environment, unless `MMIT_UPGRADE_SKIP_PIP=1` is set. An offline server needs those packages available locally.
5. Starts the service, waits until `/login` returns 200, and checks the database again.
6. If any step fails after the backup, restores the saved code and database, restarts MMIT, and exits with an error.

The script refuses to install an older version unless a root admin sets `MMIT_ALLOW_DOWNGRADE=yes` for a deliberate rollback.

For a container install, run `sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh` in `install/container`. It backs up the database, keeps the previous image, rebuilds, checks the login page, and rolls back if the check fails.

## Verify the upgrade

1. Check that the login page answers:

```bash
curl -s -o /dev/null -w '%{http_code}\n' LOOPBACK:8080/login
```

Use plain HTTP, not HTTPS, for this local check. Replace `LOOPBACK` with the loopback address of the server, and use the port of your install if it is not 8080. The result should be `200`.

2. Check the database:

```bash
sudo sqlite3 /opt/mmit/data/itops.db "PRAGMA quick_check;"
```

The result should be `ok`.

3. Sign in, open **About**, and confirm the version.
4. Open **Admin > System > Diagnostics** and review the health checks.

## Roll back

If the upgrade script failed, it already rolled back. Check `data/backups/upgrade/` for the saved snapshot.

To go back by hand after a successful upgrade:

1. Stop MMIT: `sudo systemctl stop mmit`.
2. Restore the app code from the pre-upgrade copy in `data/backups/upgrade/<stamp>/app.tar.gz`, or reinstall the previous verified release without touching `data`.
3. Restore the database from the pre-upgrade snapshot, or from the data directory archive you made before the upgrade. If you restore the archive, restore the whole `data` directory so the WAL and SHM files match.
4. Start MMIT: `sudo systemctl start mmit`.
5. Check that `/login` returns 200 and `PRAGMA quick_check` returns `ok`.

Schema changes are additive, but an older version may not understand data written by a newer one. Always restore the database backup that matches the version you roll back to. After a key rotation, or after passwords were converted to PBKDF2 on a FIPS host, do not roll back past that release without reading the upgrade notes.
