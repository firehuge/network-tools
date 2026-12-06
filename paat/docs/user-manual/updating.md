# Updating PAAT (Check for updates)

PAAT 0.4.0 and later have a **Check for updates** button (Administration > **Updates**, also linked next to the
version for admins) and a matching `paat update` command. Both run **only when you click or type them**. PAAT never
checks in the background, on a schedule or at start-up, and sends no telemetry.

## What a check does

1. One HTTPS GET to the GitHub Releases API for `firehuge/network-tools`, keeping only `paat-v*` tags.
2. It compares the newest release with the installed version and shows its release notes.
3. Pre-releases are hidden unless you tick **Include pre-releases** (`paat update --pre`). A PAAT that is itself a
   pre-release (for example `0.4.0-rc.1`) already sees pre-releases.

## Download and verify

**Download and verify** (or `paat update --download`) fetches the release's `SHA256SUMS`, its Ed25519 signature
`SHA256SUMS.sig` and the one package for your install type. It keeps the package only if:

- the signature verifies against the PAAT release key built into PAAT (`paat-release-2026-1`; public key in
  `packaging/keys/paat-release-ed25519.pub`). Keys are never taken from a release;
- the package's SHA-256 matches the signed list (a mismatch is refused and the file is deleted);
- on Windows, the MSI's Authenticode signature is intact and its signer is the pinned *PAAT release signing*
  certificate (SHA-256 `ED:E8:41:37:…:22:8A:6D`, `packaging/keys/paat-release-codesign.crt`).

A release without `SHA256SUMS.sig` (for example 0.3.2) is never downloaded by the button.

| Install type | Package | What the button gives you |
|---|---|---|
| Windows MSI | `paat-<v>-x64.msi` (or `-offline-py3.12.msi` with `PAAT_OFFLINE_WHEELS=1`) | Verified MSI in `C:\ProgramData\PAAT\data\_updates\<v>\` and the install command |
| Linux server (`install.sh`) | `paat-src-<v>.tar.gz` | Verified tarball and the install command |
| Docker / Podman | `paat-src-<v>.tar.gz` | Verified tarball and the `docker compose up -d --build` steps for the host |

## Install

The web service runs unprivileged, so installing is an administrator step:

- **Windows** (elevated prompt): `"C:\Program Files\PAAT\paat.cmd" update --install` (or `--install --from <folder>`
  for a folder the GUI already downloaded). It copies the files to a private temp folder, verifies them again, then a
  one-shot scheduled task **PAAT update** (runs as SYSTEM, deletes itself when done) does `msiexec /i … /qn` and
  `install.ps1` (upgrade in place; config, users and data are kept). The task keeps going if you close the prompt or a
  remote session. Log: `install.log` in that temp folder. The GUI is back in about a minute.
- **Linux**: `sudo paat update --install` verifies, unpacks and runs `install.sh` (upgrade in place).
- **Container**: on the host, unpack the verified tarball and run `docker compose up -d --build`.

## Offline and air-gapped servers

With no route to GitHub, the check says so and shows the **Get the latest version** link. Download the release files
on another machine, copy them over, and run `paat update --from <folder>` (verify only) or
`paat update --install --from <folder>`: the same signature, SHA-256 and Authenticode checks, no network.
`PAAT_UPDATE_DISABLED=true` makes the button refuse without trying.

## Settings (paat.env or the environment)

| Setting | Meaning |
|---|---|
| `PAAT_UPDATE_PROXY` | `http://proxy:3128` for the check and downloads (otherwise `HTTPS_PROXY` / `NO_PROXY` apply) |
| `PAAT_UPDATE_PRERELEASE=true` | include pre-releases by default |
| `PAAT_UPDATE_REPO` | another `owner/repo` (an internal mirror with the same release layout) |
| `PAAT_UPDATE_PUBKEYS_FILE` | extra Ed25519 public keys, if you sign your own builds |
| `PAAT_UPDATE_CODESIGN_SHA256` | extra Authenticode signer fingerprints, if you sign your own MSIs |
| `PAAT_UPDATE_DISABLED=true` | turn the button off |

## For maintainers: publishing a release the button accepts

`PAAT_RELEASE_KEY=… PAAT_RELEASE_KEY_PASSFILE=… PAAT_MSI_PFX=… PAAT_MSI_PFX_PASSFILE=… packaging/release.sh` builds
both MSIs, the source tarball, `release.json`, `SHA256SUMS` and `SHA256SUMS.sig`, and checks the signature against the
pinned key. Attach every file to a `paat-v<version>` release in `firehuge/network-tools`. The update code is the shared
`toolupdate.py` module, kept identical in every app tool (PAAT, Auto-Certificate-Renewal, ...).

## Certificate errors on a fresh Windows server

If the check reports `CERTIFICATE_VERIFY_FAILED`, PAAT first asks Windows' own TLS stack (PowerShell) to reach the same host once and
retries (Windows only adds a public root certificate to its store the first time it meets it). Nothing extra is trusted by that step.
Behind a TLS-inspecting proxy, set `PAAT_UPDATE_CAFILE` to the PEM file of the proxy's root.
