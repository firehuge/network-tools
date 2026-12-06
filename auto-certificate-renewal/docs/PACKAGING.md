# Packages: DEB, RPM, MSI

| Package | Built by | Signed with | Verified by |
|---|---|---|---|
| `auto-certificate-renewal_<ver>-1_all.deb` + flat apt repo | `packaging/build-linux.sh` (nfpm) | release GPG key `908131517756661703734935F9D0C14215677DFA` (signed `InRelease`/`Release.gpg`, plus nfpm debsign) | apt with `signed-by=` |
| `auto-certificate-renewal-<ver>-1.noarch.rpm` | `packaging/build-linux.sh` (nfpm) | same GPG key (RPM header signature) | `rpm -K`, dnf `gpgcheck`/`localpkg_gpgcheck` |
| `auto-certificate-renewal-<ver>-x64.msi` | `packaging/build-msi.sh` (msitools `wixl` + `osslsigncode`, runs on Linux) | self-signed release Authenticode cert (`acr-codesign.crt`, attached to every release; thumbprint in UPDATING.md) | `osslsigncode verify`, Windows `Get-AuthenticodeSignature` |

The package name is `auto-certificate-renewal`, not `acr`: Ubuntu already ships an unrelated `acr` package
(an autoconf replacement). The command is still `acr`.

**What the packages do.** All three ship the same source tree (`app/`, `deploy/`, `requirements.txt`, `.env.example`,
`BUILD_INFO`). On Linux, `postinst` runs `deploy/linux/install.sh`, the same idempotent installer as a source install.
It creates the `acr` user, `/opt/acr` with a venv, `/var/lib/acr` (0700), `/etc/acr` and the systemd unit
(`--no-systemd` when systemd is not running). Python 3.11+ and openssl are package dependencies, so the installer never
calls apt/dnf while the package manager holds its lock. Removing the package stops and removes the code and keeps data
and settings. Upgrades keep everything. The MSI installs the tree to `C:\Program Files\Auto-Certificate-Renewal`.
Then run `deploy\windows\install.ps1` from there, elevated: that step needs Python, and a silent custom action that
creates a venv is left out on purpose. Uninstall does run one custom action: `install.ps1 -Uninstall` (task, web server
process, firewall rule, code/venv; data only with `PURGE=1`). It is skipped during a major upgrade.

**Runtime dependencies** are installed by pip from PyPI at install time (pinned in `requirements.txt`). For
air-gapped sites, vendor the wheels into the package (`pip download -r requirements.txt -d wheels/`, then
`pip install --no-index --find-links`). This is not done yet.

## Release build (what is run)
```bash
# keys live outside the repo (a mode-0700 secrets directory or CI secret store); only public parts are committed
export GNUPGHOME=.../gnupg ACR_SIGN_KEY=.../private.asc ACR_SIGN_KEYID=<fpr> NFPM_PASSPHRASE=<from file>
export GPG_PINENTRY="--pinentry-mode loopback --passphrase-file .../gpg.pass"
export ACR_RELEASE_KEY=.../release-ed25519.pem ACR_RELEASE_KEY_PASSFILE=.../ed25519.pass
export ACR_MSI_PFX=.../codesign-release.pfx ACR_MSI_PFX_PASSFILE=.../msi.pass   # needs msitools + osslsigncode
packaging/release.sh            # DEB, RPM, MSI, source, release.json, SHA256SUMS(.sig/.asc) into dist/release/<ver>
```
Client trust:
```bash
# acr-signing.pub.asc is attached to every release (also packaging/keys/acr-release-signing.pub.asc)
# check: gpg --show-keys acr-signing.pub.asc  ->  908131517756661703734935F9D0C14215677DFA
gpg --dearmor < acr-signing.pub.asc | sudo tee /usr/share/keyrings/acr.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/acr.gpg] https://<repo-host>/apt ./" | sudo tee /etc/apt/sources.list.d/acr.list
sudo rpm --import acr-signing.pub.asc        # RHEL/Rocky
```

## Production signing
Releases are signed with the production keys listed in [UPDATING.md](UPDATING.md#release-signing-keys) (fingerprints,
manual verification and the rotation procedure). The earlier lab keys are retired and never sign a public release.
Hardening still recommended (today the keys sit on one build host, encrypted backup kept separately):
- **GPG (DEB/RPM):** generate the release key offline, ideally on a hardware token (YubiKey/OpenPGP card) or in a
  KMS/HSM-backed signer. Use a signing-only subkey in CI with an expiry (1-2 years), and keep the primary key offline with a
  revocation certificate printed and stored. Publish the public key at a stable HTTPS URL and in the README with its full
  fingerprint. Rotate by cross-signing the new key with the old one. Sign the apt repo metadata (`InRelease`), which is
  what apt checks, and the RPM headers. For RPM repos, also sign `repomd.xml` (`repo_gpgcheck=1`).
- **Authenticode (MSI):** buy an OV or EV code-signing certificate from a public CA. Since 2023 the private key must be on
  an HSM or token (FIPS 140-2 L2+), for example Azure Trusted Signing, DigiCert KeyLocker, or a YubiKey with osslsigncode's
  PKCS#11 engine or `signtool /csp`. Always timestamp (`ACR_MSI_TSA=http://timestamp.digicert.com`, RFC 3161) so signatures
  stay valid after the cert expires. EV, or an established reputation, avoids SmartScreen warnings. Verify on Windows with
  `Get-AuthenticodeSignature` / `signtool verify /pa /v`.
- **CI:** build in a clean container from a tagged commit. Sign in a separate job that has the only access to the
  signer, publish SHA-256 sums next to the artifacts, and keep build provenance (SLSA/sigstore attestations) where possible.
