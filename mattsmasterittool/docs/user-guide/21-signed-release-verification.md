# Signed-release verification

Signed MMIT releases include the source archive, `SHA256SUMS.txt`, a signed `SHA256SUMS` file with `SHA256SUMS.sig`, and a signed CycloneDX SBOM. The signatures use Ed25519 and the MMIT release public key. Verify a download before you install it.

## Files in a signed release

| File | What it is |
|---|---|
| `mmit-src-<version>.tar.gz` | Source archive used by the updater |
| `mattsmasterittool-<version>.tar.gz` and `.zip` | Release archives with the installers |
| `SHA256SUMS` | SHA-256 checksums. This is the file the signature covers |
| `SHA256SUMS.sig` | Ed25519 signature of `SHA256SUMS` |
| `SHA256SUMS.txt` | Copy of the checksum list |
| `mmit-<version>.cdx.json` and `.sig` | CycloneDX SBOM and its signature |
| `mmit-release-ed25519.pub` | MMIT release public key |
| `release.json` | Version and build information |
| `mmit-openapi-v1-<version>.json` | OpenAPI spec |

The public key is also in the source tree at `install/keys/mmit-release-ed25519.pub`. Compare the key that comes with a release with a copy you already trust, such as the key from an earlier verified release or from the installed MMIT. A key downloaded from the same place as the files does not prove who signed them.

## Check the Ed25519 signature

Verify `SHA256SUMS.sig` against the published public key before you trust the checksums.

If you have `scripts/sign_sums.py`, for example from the installer archive or a source checkout:

```bash
python scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub SHA256SUMS SHA256SUMS.sig
```

The source archive does not include that script, but it does include `app/toolupdate.py`, which does the same check. From the unpacked source archive, with the release files in the current folder:

```bash
python - <<'PY'
import base64
from pathlib import Path
from app import toolupdate
pub = Path("install/keys/mmit-release-ed25519.pub").read_text().split()[0]
toolupdate.verify_sums(Path("SHA256SUMS").read_bytes(), Path("SHA256SUMS.sig").read_bytes(),
                       {"release": base64.b64decode(pub)})
print("SHA256SUMS signature OK")
PY
```

A good signature prints a success message. If the signature does not match, the command stops with an error. Do not install the files.

## Check the checksums

After the signature is verified, check the archive you install:

```bash
sha256sum -c SHA256SUMS
```

Every listed file should say `OK`. A file that says `FAILED` was changed or damaged. Download it again.

Starting with 40.5, the Ed25519-signed `SHA256SUMS` covers all release assets, including the `mattsmasterittool-*` installer archives, and `SHA256SUMS.txt` is an identical copy. Releases before 40.5 listed the installer hashes only in the unsigned `SHA256SUMS.txt`. For those older releases, the signed `SHA256SUMS` still covers the source archive, the SBOM and the other listed files.

## Verify the SBOM

```bash
python scripts/sign_sums.py verify --pubfile install/keys/mmit-release-ed25519.pub mmit-<version>.cdx.json mmit-<version>.cdx.json.sig
sha256sum -c SHA256SUMS
```

The SBOM lists the Python packages in the release. Keep it with your records for the version you installed.

## Install a single host from the signed release

1. Download the release files.
2. Verify `SHA256SUMS.sig` against the published public key, as described above.
3. Run `sha256sum -c SHA256SUMS` and confirm that the archive you install says `OK`.
4. Unpack the archive and change into the MMIT folder.
5. On Linux, run the full install, which adds nginx TLS and the update helpers:

```bash
sudo bash install/server/install.sh --accept-license
```

6. Open the address the installer prints and create the platform admin. See *First login and setup*.

The chapter *Install MMIT offline* in Part I covers the container and Windows installers and servers without internet access.

## Service account and systemd

- The Linux installer creates a system user `mmit` with no login shell, and the service runs as that user. The installer checks that the unit says `User=mmit`.
- The stock unit is `install/server/mmit.service`. It starts the app on the loopback address, port 8080, sets `ITOPS_DB`, restarts the app if it stops, and allows writes only to the data directory.
- An optional hardened unit is `deploy/systemd/mmit.service`. It keeps state in `/var/lib/mmit` and logs in `/var/log/mmit`, and it drops more privileges. Raw-socket nmap scans do not work under it. See `deploy/systemd/README.md`.
- On Windows, the installer creates a Scheduled Task that starts MMIT at boot as `NT AUTHORITY\LocalService`.

Useful commands:

```bash
systemctl status mmit
sudo systemctl restart mmit
journalctl -u mmit -n 100 --no-pager
```

## TLS reverse proxy with nginx

The full Linux install sets up nginx as the TLS reverse proxy. MMIT itself listens only on the loopback address, and nginx accepts HTTPS and forwards requests to it.

1. Put the certificate and key where the nginx site expects them: `/etc/ssl/mmit/mmit.crt` and `/etc/ssl/mmit/mmit.key` for the strict TLS configuration in `deploy/nginx/mmit-tls13.conf`.
2. Choose a TLS profile with `--tls-profile default`, `fips` or `cnsa` when you run the installer. An upgrade keeps the profile already in use.
3. Check the configuration and reload nginx:

```bash
sudo nginx -t
sudo systemctl reload nginx
```

4. Set `MMIT_COOKIE_HTTPS=1` in the service environment so the session cookie gets the `Secure` flag.

The proxy must send `X-Forwarded-Proto`, and only the proxy should be able to reach the app port. Do not publish the app port on a public address. `deploy/nginx/mmit-tls13.conf` allows TLS 1.3 and TLS 1.2, redirects HTTP to HTTPS, and limits repeated sign-in requests.

## Environment variables

Set service environment variables in the systemd unit or in a drop-in, then run `sudo systemctl daemon-reload` and restart MMIT.

| Variable | What it does |
|---|---|
| `ITOPS_DB` | Path of the database file. Its folder is the data directory |
| `MMIT_KEY_DIR` | Folder for the key ring, if not the data directory |
| `MMIT_DB_ENGINE` | Database engine: unset or `sqlite`, or `sqlcipher` |
| `MMIT_DB_KEY`, `MMIT_DB_KEY_FILE` | SQLCipher passphrase, or a file that holds it |
| `MMIT_COOKIE_HTTPS` | Set to 1 behind HTTPS so the session cookie is marked Secure |
| `MMIT_SESSION_IDLE_SECS` | Session idle timeout |
| `MMIT_MAX_UPLOAD_BYTES` | Maximum upload size |
| `MMIT_FIPS` | Set to 1 to turn on FIPS mode |
| `MMIT_SEED_DEMO` | Set to 1 at install to load sample data |
| `MMIT_UPDATE_DISABLED` | Set to true to turn off Check for updates |
| `MMIT_UPDATE_PROXY`, `HTTPS_PROXY` | Proxy for update checks |
| `MMIT_AUTH_LOG` | Sign-in log path, used by the hardened unit |
