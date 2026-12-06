# Updating ACR

ACR is released as signed versions (semantic versioning; `-beta.N` pre-releases while in beta). Each release is a
GitHub release tagged `acr-v<version>` in the public repository, with these files:

| File | For |
|---|---|
| `auto-certificate-renewal_<ver>-1_all.deb` | Ubuntu / Debian |
| `auto-certificate-renewal-<ver>-1.noarch.rpm` | RHEL / Rocky / Alma 8+ |
| `auto-certificate-renewal-<ver>-x64.msi` | Windows (Authenticode-signed) |
| `acr-src-<ver>.tar.gz` | Source installs (`deploy/linux/install.sh`) |
| container image `ghcr.io/<owner>/auto-certificate-renewal:<ver>` (+ `.oci.tar` archive) | Docker / Podman |
| `release.json`, `SHA256SUMS`, `SHA256SUMS.sig` (Ed25519), `SHA256SUMS.asc` (GPG) | Verification |

What changed in each version is in [CHANGELOG.md](../CHANGELOG.md). **Read it before you upgrade**, especially for betas.
Database migrations only add things (columns, tables): they never drop or rewrite data.

## 1. `acr update` (recommended for package and source installs)

```sh
sudo acr update --check-only            # exit 10 = update available, 0 = up to date
sudo acr update                         # newest release (betas only if you run a beta), asks before installing
sudo acr update --version 0.3.0         # an exact version
sudo acr update --from /media/acr-0.3.0 --rollback-from /media/acr-0.3.0-beta.1   # offline / air-gapped
```

What it does, in order. It stops at the first failure.

1. **Find** the release on the public GitHub releases API (`api.github.com`, through `HTTPS_PROXY` if set), or use the
   offline directory. It never installs on its own: you start it, and it asks for confirmation unless you pass `--yes`.
2. **Verify** `SHA256SUMS.sig` against the Ed25519 release keys pinned in the code (`app/update.py`). Keys are never taken
   from the release itself. Then it checks the SHA-256 of `release.json` and of the package against the signed list. A wrong
   key, a modified list or a modified package is refused.
3. **Prepare the rollback**: it downloads and verifies the release you are on now. If that copy is not available, it refuses
   unless you pass `--rollback-from DIR` or `--force` (with `--force` there is no code rollback).
4. **Back up** the database (SQLite online backup) and the vault key into `<data>/updates/<timestamp>/backup` (0700/0600).
   If `ACR_BACKUP_RECIPIENT` is set, it also makes encrypted backups.
5. **Upgrade** with the native tool: `apt-get install ./pkg.deb`, `dnf install ./pkg.rpm`, `msiexec /i ... /qn` plus `install.ps1`,
   or the source tarball's `install.sh`. These keep `/etc/acr` and `/var/lib/acr`.
6. **Migrate** (`acr migrate`, with a SQLite integrity check), then **restart** (`systemctl restart acr`, the Windows scheduled
   task, or `ACR_UPDATE_RESTART_CMD`).
7. **Health check**: `/healthz` on the local port must report the new version within 2 minutes.
8. **On any failure after step 5 it rolls back automatically**: it reinstalls the previous verified package, restores the database
   and vault key from step 4 (keeping file ownership), restarts, and checks that the old version answers. The result is
   `"status": "rolled back"`. If rollback is incomplete, the backup directory is printed.

Exit codes: 0 updated (or nothing to do), 1 failed (the JSON shows the rollback result), 2 refused (verification, permissions,
no rollback copy), 3 container install (use §3), 10 update available (`--check-only`).

Install-type detection reads `dpkg`/`rpm` for the package, then Windows, then the container. Otherwise it treats the install as
a source install. Override it with `--kind`. Source installs that were made with extra installer options must set
`ACR_INSTALL_ARGS`, for example `--port 9443`.

**Sites that build their own releases** can add their public keys, one base64 Ed25519 key per line, in the file named by
`ACR_UPDATE_PUBKEYS_FILE`, and point `ACR_UPDATE_REPO` at their own repository.

## 2. Package managers directly

**apt** (signed repo, see PACKAGING.md):
```sh
sudo apt-get update && sudo apt-get install --only-upgrade auto-certificate-renewal
# or a downloaded file:
sudo apt-get install ./auto-certificate-renewal_<ver>-1_all.deb
```
**dnf**: `sudo dnf upgrade auto-certificate-renewal` (repo), or `sudo dnf install ./auto-certificate-renewal-<ver>-1.noarch.rpm`.
Keep `gpgcheck=1` / `localpkg_gpgcheck=1`.

Verify a download by hand (keys and fingerprints: [Release signing keys](#release-signing-keys)):
```sh
sha256sum -c --ignore-missing SHA256SUMS                       # files match the list
gpg --import acr-signing.pub.asc                               # check the fingerprint below first
gpg --verify SHA256SUMS.asc SHA256SUMS                         # list signed by the release GPG key
python3 packaging/sign_release.py verify SHA256SUMS SHA256SUMS.sig   # the Ed25519 check acr update runs (source checkout)
rpm -K auto-certificate-renewal-<ver>-1.noarch.rpm             # RPM header signature (after rpm --import acr-signing.pub.asc)
```

Before a manual upgrade, run `acr backup`. After it, run `sudo systemctl restart acr` and check `curl -k https://127.0.0.1:8443/healthz`.
To roll back, install the previous package (`apt-get install --allow-downgrades ./old.deb`, or `dnf downgrade`) and restore the backup.

## 3. Docker / Podman

Pin a version tag. Never use `latest` in production.

```sh
podman exec acr acr backup                                      # 1. backup (or copy the /data volume)
sed -i 's/auto-certificate-renewal:0.3.0-beta.1/auto-certificate-renewal:0.3.0/' compose.yaml   # 2. new tag
podman compose pull && podman compose up -d                     # 3. recreate (Quadlet: edit Image=, then systemctl restart acr)
curl -k https://127.0.0.1:8443/healthz                          # 4. must show the new version
```
Rollback: put the old tag back and `up -d`. If the new version migrated the database, also restore the `/data` volume from
step 1. `acr update` inside a container only reports (exit 3): images are replaced, never patched in place.

## 4. Windows (MSI)

Run `acr backup` first. Then, elevated: `msiexec /i auto-certificate-renewal-<ver>-x64.msi /qn` (an upgrade replaces the older
version: same UpgradeCode), followed by `& "$env:ProgramFiles\Auto-Certificate-Renewal\deploy\windows\install.ps1"`.
Check it with `Get-AuthenticodeSignature`. `acr update --kind msi` runs the same steps. MSI ProductVersion is numeric only
(0.3.0 for every 0.3.0 beta); since 0.3.0-beta.8 a newer MSI replaces the older one of the same x.y.z instead of installing
next to it. If you have two "Auto-Certificate-Renewal" entries from older betas, remove the older one in Apps & features.

Uninstall: `msiexec /x auto-certificate-renewal-<ver>-x64.msi /qn` stops and removes the scheduled task, the web server,
the `ACR HTTPS` firewall rule and `C:\Program Files\ACR`, and keeps `C:\ProgramData\ACR`. Add `PURGE=1` to delete the data
too (back it up first). MSIs before 0.3.0-beta.8 did not do this: run `install.ps1 -Uninstall [-Purge]` first.

## 5. Staged rollout for MSPs and larger sites

1. **Pin** the version on every tenant (packages: an apt/dnf repo that you control, or a version lock; containers: tags). Leave the
   button off on tenant systems if you want (`ACR_UPDATE_DISABLED=true`).
2. **Canary**: update one internal or lab instance first with `acr update --version X`. Let it run at least one scheduler cycle
   (a renewal plus a deploy on a test binding), then check `/metrics` and the audit log (`acr audit-verify`).
3. **Ring 1** (about 10%): low-risk tenants, in their maintenance windows. Watch for 48 hours. **Ring 2**: everyone else.
4. **Air-gapped tenants**: copy the verified release directory (keep `SHA256SUMS*` with it) and run
   `acr update --from DIR --rollback-from DIR-of-current`.
5. **Stop the rollout** on any failed health check. `acr update` has already rolled that instance back. Report it with the
   JSON output and the `<data>/updates/<timestamp>` directory.
6. Keep the previous release directory until the next upgrade. It is your rollback copy.

## "Check for updates" button (only when clicked)

About > **Updates** (admins). ACR never checks on its own: no background or scheduled check, no telemetry.

1. **Check for updates** sends one GET to the GitHub Releases API (`network-tools` repository, `acr-v*` tags) and shows the
   newest release with its notes. Pre-releases are opt-in (tick **Include pre-releases**, `acr update --pre` or
   `ACR_UPDATE_PRERELEASE=true`); an install that is already a beta sees betas.
2. **Download and verify** fetches `SHA256SUMS`, `SHA256SUMS.sig` and the one package for this install type into
   `<data>/updates/gui-<version>/`. It is kept only if the signature verifies against a pinned key and the package's SHA-256
   matches (a mismatch is refused and deleted). On Windows the MSI's Authenticode signature must be intact and from the
   pinned ACR release certificate.
   It also keeps a verified copy of the version you run now in `gui-<version>/rollback/`, for code rollback.
3. Install: with the **Install** button (below, Linux, opt-in) or with `acr update --version <v>` (root or elevated). Both
   verify again and do the backup, migration, health check and rollback above.

Offline or air-gapped: the check says so and shows **Get the latest version**; use `acr update --from DIR`. Proxy:
`ACR_UPDATE_PROXY` (otherwise `HTTPS_PROXY` / `NO_PROXY`). `ACR_UPDATE_DISABLED=true` turns the button off. The footer
always shows the version, the build date and a **Get the latest version** link to the public folder. The update code is the
shared `app/toolupdate.py` module (identical in PAAT and the other app tools).

## GUI "Install" button (Linux, opt-in)

Off until an administrator turns it on **once** on the server. Until then the page shows the `sudo acr update` command and
how to enable the button.

```sh
sudo acr update --enable-gui-install        # package (DEB/RPM) or source install (/opt/acr)
sudo acr update --gui-install-status        # state, pending install, last result
sudo acr update --disable-gui-install       # off again (history is kept)
# a git/source checkout run by its own systemd unit (code owned by the service user), from the checkout:
cd /path/to/acr && sudo .venv/bin/python -m app.cli update --enable-gui-install [--service-unit NAME.service]
```

**Using it.** About & updates > **Check for updates** > **Download and verify**, then in **Install**:

![Install: acknowledgement, then Install now or at a time (synthetic data)](images/gui-about-install.png)

1. Tick the acknowledgement. Installing restarts ACR, so the web UI and API are down briefly (usually under a minute). Anything
   due runs when ACR is back. A backup of the database and vault key is taken first, migrations run, and a failed health
   check restores the previous version and the backup automatically.
2. Choose **Install now**, or **Install at** a date and time. The time is the server's local time, and the zone is named next
   to the field. Only one install can be pending. A scheduled install shows a **Cancel** button until it starts. It starts
   within a few seconds of the chosen minute.
![A scheduled install with its Cancel button (synthetic data)](images/gui-about-install-scheduled.png)

3. After the restart the page shows the **last result** (updated / rolled back / refused, with the error and the backup
   folder). Every step is in the audit log: `update.install.request`, `.schedule` and `.cancel` (the admin), then `.scheduled`,
   `.start`, `.success`, `.failure`, `.rollback`, `.rejected` and `.cancelled` from the `acr-update-helper` actor.

![Last result after the restart (synthetic data)](images/gui-about-install-result.png)
![Button off: the page shows the sudo command and how to enable it (synthetic data)](images/gui-about-install-off.png)

**How the privilege boundary works.** The web service never runs as root and gets no new rights. Treat it as if it could be
compromised. The most it can do is ask for a **genuinely signed, newer** release to be installed, now or later, or cancel
that request.

- The web app writes one file, `<data>/update-requests/install.json`, holding exactly `{"version": "<semver>", "at": <epoch>}`.
  No paths, commands or options. Anything else is rejected and logged.
- `--enable-gui-install` writes root-owned units `acr-update-helper-<instance>.path` / `.service` / `.timer`, settings in
  `/etc/acr-update-helper/<instance>.env`, state in `/var/lib/acr-update-helper/<instance>/`, and a root-owned copy of the
  helper code in `/usr/local/lib/acr-update-helper/<instance>/`. For a checkout the service user could edit, that copy comes
  from the **signed release** of the installed version (downloaded and verified, or `--from DIR`), not from the checkout.
  The `.path` unit starts the helper when the request folder changes. The `.timer` (once a minute) runs only while an install
  is scheduled. The `.service` also runs once at boot to pick up a schedule again.
- The helper opens the request and the download folder without following symlinks. It copies only `SHA256SUMS`,
  `SHA256SUMS.sig`, `release.json` and the one package into a root-only work folder, then re-verifies the copies there: the
  Ed25519 signature against the pinned keys (an `ACR_UPDATE_PUBKEYS_FILE` only if it is root-owned and not writable by
  others), the SHA-256 of `release.json` and the package, and the release name and version.
- It refuses anything that is not newer than both the installed code and the last version it recorded itself (so a
  rewritten `version.py` cannot turn a request into a downgrade). It also needs a verified copy of the installed version for
  code rollback. Then it runs the same `Updater` path as `acr update`: backup, install, migrate, restart, health check,
  automatic rollback.
- Its settings come only from its own root-owned file, never from the service's `.env`. In a checkout, everything that writes
  into the service user's files (unpacking the tree, `pip install`, `acr migrate`, restoring the backup) runs **as that
  user** through `runuser`. Root only reads.

**Windows (MSI): CLI only.** A SYSTEM scheduled task could run the same helper, but the MSI upgrade replaces the Python
runtime, the code and the scheduled task that the helper would itself run from, in the middle of the upgrade. That has not
been live-tested to the same standard. Keep using an elevated `acr update`, which already does backup, health check and
rollback. **Containers**: unchanged. Back up, pull or load the new image tag, and recreate the container (section 3).

## Release signing keys

Public releases (from `0.3.0-beta.1`) are signed with the production keys below. The public keys are in
`packaging/keys/` and attached to every release; check the fingerprints against this page before trusting them.

| Key | Used for | Fingerprint / value |
|---|---|---|
| Ed25519 `acr-release-2026-1` | `SHA256SUMS.sig`, checked by `acr update` (pinned in `app/update.py`) | `Uj27CC7nY8PXF0kLWoZ8dgoT+jPvUE6ljZG9wpWxMqc=` (raw public key, base64; `packaging/keys/acr-release-ed25519.pub`) |
| GPG ed25519, "Auto-Certificate-Renewal release signing" | `SHA256SUMS.asc`, DEB/RPM package signatures, apt `InRelease` | `9081 3151 7756 6617 0373 4935 F9D0 C142 1567 7DFA` (`acr-signing.pub.asc`, expires 2029-11) |
| Authenticode, self-signed "Auto-Certificate-Renewal release signing" | the MSI | SHA-256 `89:85:00:BC:7C:D2:0D:F5:0B:D6:00:96:4A:21:78:3F:64:A3:1C:64:46:1A:F4:08:B5:A8:77:AC:1D:CC:B3:DF` (`acr-codesign.crt`) |

The MSI certificate is self-signed, so Windows shows an unknown publisher: check the thumbprint, or verify the MSI's
SHA-256 against the signed `SHA256SUMS`, before installing.

**The lab key is retired.** `acr-release-2026-lab` signed only pre-publication lab builds. It is in `REVOKED_KEYS`, so
nothing signed with it verifies, even if an admin key file lists it. Lab builds use their own key through
`ACR_UPDATE_PUBKEYS_FILE`.

**Where the private keys live.** Today: one build host, in a mode-0700 directory (files 0600), with the Ed25519 key
passphrase-encrypted and an encrypted offline-able backup. **Recommended next step:** move the keys to offline or hardware
storage. Keep the GPG primary key offline (or on an OpenPGP card / YubiKey) with only a signing subkey on the build host;
keep the Ed25519 key in an HSM/KMS that can sign Ed25519 (or a hardware token); and give CI access only through a protected
release environment with required reviewers (`packaging/ci/release.yml.example`).

**Rotation (planned, or after a compromise):**
1. Generate the new Ed25519 key (`acr-release-<year>-<n>`) and, if needed, a new GPG key cross-signed by the old one.
2. Add the new public key to `PINNED_KEYS` and `packaging/keys/`, update this table and the CHANGELOG.
3. Build that release signed by **both** keys: `ACR_RELEASE_KEY=new.pem ACR_RELEASE_KEY_OLD=old.pem packaging/release.sh`.
   `SHA256SUMS.sig` then has two lines; installs that know only the old key accept it and learn the new key by upgrading.
4. One or more releases later, remove the old key from `PINNED_KEYS` (planned rotation), or move it to `REVOKED_KEYS`
   right away and say so in the release notes (compromise). Installs that skipped the overlap release need a manual
   package upgrade (section 2), checked with the GPG key.
5. `packaging/release.sh` refuses to finish if no signature verifies against the keys pinned in that build.

Sites that build their own releases keep using `ACR_UPDATE_PUBKEYS_FILE` and `ACR_UPDATE_REPO`.
The workflow template is `packaging/ci/release.yml.example`. Copy it to `.github/workflows/` yourself.

## Certificate errors on a fresh Windows server

If the check reports `CERTIFICATE_VERIFY_FAILED`, ACR first asks Windows' own TLS stack (PowerShell) to reach the same host once and
retries (Windows only adds a public root certificate to its store the first time it meets it). Nothing extra is trusted by that step.
Behind a TLS-inspecting proxy, set `ACR_UPDATE_CAFILE` to the PEM file of the proxy's root.
