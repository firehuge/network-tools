# Upgrading MMIT

Safe upgrade path for **server** (systemd) and **container** (Docker Compose) installs. Upgrades never delete `/opt/mmit/data` (or the Compose data volume). They do **not** email anyone, change device credentials, or publish GitHub releases.

## Before you start

1. Read the draft notes for the target version under `docs/releases/` (for example `v0.20.0-DRAFT.md`).
2. Confirm disk space: roughly 3× database size plus ~500 MB free on the data volume.
3. Prefer a maintenance window. The server upgrade stops `mmit.service` briefly.
4. Accept the legal notice once per notice version (`MMIT_ACCEPT_LICENSE=yes` or type ACCEPT).

## Server (Ubuntu 22.04 / 24.04)

From an unpacked release tree or git checkout that contains the new code:

```bash
cd /path/to/mattsmasterittool   # or unpacked zip
sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh
```

What it does:

1. **Preflight** — app/data/DB present, `sqlite3` integrity_check, free disk, license acceptance.
2. **Backup** — SQLite `.backup` of `itops.db` plus a tarball of app code (excluding `data/` and `.venv`) under `/opt/mmit/data/backups/upgrade/`.
3. **Apply** — rsync `app/`, `agent/`, `ansible/`, `docs/`; refresh venv requirements; stamp `VERSION`, `BUILD_DATE`, `DEPLOYED_COMMIT`.
4. **Start + health** — `systemctl start mmit`; wait until `http://127.0.0.1:8080/login` returns 200; re-check DB integrity.
5. **Rollback** — on any failure after backup, restores the pre-upgrade DB + app tarball and restarts; exits non-zero.

Environment knobs (optional):

| Variable | Default | Meaning |
|----------|---------|---------|
| `MMIT_APP` | `/opt/mmit` | Install root |
| `MMIT_UPGRADE_BACKUP_DIR` | `$MMIT_APP/data/backups/upgrade` | Backup root |
| `MMIT_HEALTH_URL` | `http://127.0.0.1:8080/login` | Health probe |
| `MMIT_HEALTH_TRIES` | `30` | Seconds to wait for 200 |

Fresh installs still use `install/server/install.sh`. Re-running `install.sh` remains supported; prefer `upgrade.sh` when you want automatic rollback.

## Container (Docker Compose)

From `install/container` with your `.env` in place:

```bash
cd install/container
sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh
```

What it does:

1. Copies `itops.db` out of the Compose data volume into `install/container/upgrade-backups/<stamp>/`.
2. Tags the current `mmit:latest` image as `mmit:preupgrade-<stamp>`.
3. `docker compose build` + `up -d --force-recreate`.
4. Health-checks the published login URL (`MMIT_HTTP_PORT`, default 80).
5. On failure: retags the previous image, restores the DB into the volume, brings the stack back up.

## About → Check for updates

On **About** (`/about`, also linked in the footer for global admins), **Check for updates** runs only when a global
administrator clicks it: no background or scheduled check, no telemetry, no install ID. It makes one read-only request to
the GitHub Releases API for `mmit-v*` tags (default repo `firehuge/network-tools`; `MMIT_UPDATE_REPO` overrides, and
`MMIT_UPDATE_TOKEN_FILE` points at a token file for a private mirror) and shows the newest release's notes. Pre-releases are
opt-in (**Include pre-releases**).

**Download and verify** saves `mmit-src-<v>.tar.gz` under `<data>/updates/<v>/` only if `SHA256SUMS` carries a valid
Ed25519 signature from the MMIT release key built into MMIT (`install/keys/mmit-release-ed25519.pub`) and the tarball
matches it; a mismatch is refused and deleted. Then run the safe upgrade above from the unpacked folder (the page shows the
exact commands). CLI: `python -m app.updates [--pre] [--download] [--from DIR]`.

Only a release **newer** than the installed version is ever offered, downloaded or installed. If the newest published
release is older than this install (for example a private or development build), About says so and offers nothing. The
same rule is checked again by the Install request, by the root install helper just before it runs (an install request
made on an older version is refused after an upgrade), by `python -m app.updates --from`, and by `upgrade.sh`, which
refuses an older version unless a root administrator sets `MMIT_ALLOW_DOWNGRADE=yes` for a deliberate rollback (restore
the matching database backup too). A build that is not a published release shows a **Private build** warning: installing a
published release replaces it, and features that exist only in that build may be removed.

Offline or air-gapped: the click shows a clear message and the **Get the latest version** link; copy the release files over
and run `python -m app.updates --from DIR` (same checks, no network). Proxy: `MMIT_UPDATE_PROXY` or `HTTPS_PROXY`.
`MMIT_UPDATE_DISABLED=true` turns the button off. Maintainers build a signed release with `scripts/release.sh`.
The update code is the shared `app/toolupdate.py` module, identical in PAAT and Auto-Certificate-Renewal.

## After upgrading

- Sign in and open **Diagnostics** for plain-English health checks.
- Confirm **About** shows the new version / commit.
- The builtin nightly vulnerability scan (all assets, 01:00) is now off by default. A one-time migration disables that policy on existing installs only if it still looks system-seeded and unedited; user-created schedules are not changed. Re-enable it under **Scans** if you want a nightly run.
- Run an isolated `tests/run_all.sh` on a TEST host if you maintain one (never against live `/opt/mmit/data`).

## Rollback without a failed upgrade

If you need to go back manually after a successful upgrade:

1. Stop MMIT (`systemctl stop mmit` or `docker compose down`).
2. Restore `itops.db` from `/opt/mmit/data/backups/upgrade/<stamp>/` (or the Compose backup dir).
3. Restore the app tarball (server) or retag `mmit:preupgrade-<stamp>` (container).
4. Start MMIT and hit `/login`.

## What this path does not do

- Publish GitHub Releases by itself (`scripts/release.sh` builds a signed release; a maintainer attaches it).
- Bypass Cloudflare, change tokens/passwords, remap tenants, or push config to devices.
- Email or schedule notifications.

## Master keys and key escrow (CR-02, after the key-ring release)

* On first start the server adopts `data/secrets.key` into `data/keyring.json`. Both files stay; neither goes into MMIT self-backups any more.
* Right after the upgrade, open **Admin > Crypto & keys** and **export a key escrow**. Keep it offline, apart from the backups, with a passphrase that differs
  from the backup passphrase. A restore on a new server needs it (import the escrow first, then restore).
* The upgrade script's own pre-upgrade backup is local and unaffected.
* Rolling back to an earlier MMIT: the old code reads only `secrets.key`. That works while no key rotation has run and the vault cipher is Fernet
  (the default on a non-FIPS host). After a rotation or a switch to AES-256-GCM, do not roll back past this release.
* Details: `docs/security/FIPS-AND-KEYS.md`.

## FIPS build items (B-20)

* **HA pair:** upgrade the standby first (or both together). New backups and HA snapshots use the MMITBK2 format, which an older node cannot read; to keep an older standby syncing during the change set Backup cipher = legacy on the primary (Crypto & keys), then switch back.
* **Passwords:** nothing changes on a non-FIPS host (bcrypt stays the default). On a FIPS host, or after choosing PBKDF2 / FIPS-strict, hashes convert as users sign in. Do not roll back past this release after that without resetting those users' passwords.
* **Sessions:** nobody is signed out at the upgrade; old cookies work for 8 hours (set `MMIT_SESSION_LEGACY=0` to force everyone to sign in again right away).
* **nginx:** re-running the installer keeps the TLS profile already in use. Choose `fips` / `cnsa` explicitly with `--tls-profile` and check the certificate first (`install/tls/check-cert.sh fips /etc/ssl/mmit/mmit.crt`).
