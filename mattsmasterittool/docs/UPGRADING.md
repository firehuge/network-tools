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
