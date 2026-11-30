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

Verify a download by hand: `sha256sum -c SHA256SUMS` and `gpg --verify SHA256SUMS.asc SHA256SUMS`, or
`python3 packaging/sign_release.py verify SHA256SUMS SHA256SUMS.sig` (the same check `acr update` runs).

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
Check it with `Get-AuthenticodeSignature`. `acr update --kind msi` runs the same steps. MSI ProductVersion is numeric only, so
betas of the same x.y.z reinstall rather than upgrade.

## 5. Staged rollout for MSPs and larger sites

1. **Pin** the version on every tenant (packages: an apt/dnf repo that you control, or a version lock; containers: tags). Leave the
   GUI notice off (`ACR_UPDATE_CHECK` unset) on tenant systems, or turn it on only where admins want it.
2. **Canary**: update one internal or lab instance first with `acr update --version X`. Let it run at least one scheduler cycle
   (a renewal plus a deploy on a test binding), then check `/metrics` and the audit log (`acr audit-verify`).
3. **Ring 1** (about 10%): low-risk tenants, in their maintenance windows. Watch for 48 hours. **Ring 2**: everyone else.
4. **Air-gapped tenants**: copy the verified release directory (keep `SHA256SUMS*` with it) and run
   `acr update --from DIR --rollback-from DIR-of-current`.
5. **Stop the rollout** on any failed health check. `acr update` has already rolled that instance back. Report it with the
   JSON output and the `<data>/updates/<timestamp>` directory.
6. Keep the previous release directory until the next upgrade. It is your rollback copy.

## Optional "update available" notice (off by default)

`ACR_UPDATE_CHECK=true` makes ACR ask the public releases API at most once a day (through the proxy if one is configured)
and shows a banner to signed-in users when a newer version exists. It only reads. Installing is always `acr update`.
Pre-releases are offered only to installs that are already on a pre-release (or with `ACR_UPDATE_PRERELEASE=true`).
The footer always shows the version, the build date and a **Get the latest version** link to the public folder.

## Release signing keys

The lab release key `acr-release-2026-lab` is a throwaway beta key. For production releases:

- Generate the Ed25519 key offline, or in a KMS/HSM that can sign Ed25519. Keep it only in the release job's protected secret
  or environment, with required reviewers.
- Ship the new public key in `PINNED_KEYS` in a release that is **still signed by the old key**. Installs then trust both keys,
  and the old key can be retired one release later. A compromised key is handled the same way, plus a release note.
- `packaging/release.sh` refuses to finish if the signing key is not one of the pinned keys.
- The workflow template is `packaging/ci/release.yml.example`. Copy it to `.github/workflows/` yourself.
