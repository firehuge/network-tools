# Installing Auto-Certificate-Renewal

Before you install, check [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) and open the flows in
[docs/FIREWALL-REQUIREMENTS.md](docs/FIREWALL-REQUIREMENTS.md).

| Method | Command | Details |
|---|---|---|
| Signed package (Ubuntu/Debian) | `sudo apt-get install ./auto-certificate-renewal_<ver>-1_all.deb` | [docs/PACKAGING.md](docs/PACKAGING.md) |
| Signed package (RHEL/Rocky/Alma 8+) | `sudo dnf install ./auto-certificate-renewal-<ver>-1.noarch.rpm` | [docs/PACKAGING.md](docs/PACKAGING.md) |
| Installer script (from this folder) | `sudo ./deploy/linux/install.sh` | [docs/INSTALL.md](docs/INSTALL.md) |
| Container (Docker/Podman) | `cp .env.example .env && chmod 600 .env && podman compose up -d --build` | [docs/INSTALL.md](docs/INSTALL.md) |
| Windows (tested on Windows Server 2025) | signed MSI, then `deploy\windows\install.ps1` (needs Python 3.11+) | [docs/INSTALL.md](docs/INSTALL.md) |

Packages and the source tarball are attached to the `acr-v<version>` releases of this repository, together with
`SHA256SUMS` and its signatures. Verify before you install (see [docs/UPDATING.md](docs/UPDATING.md)).

After install: open `https://<server>:8443`. The first admin password is in `<data>/initial_admin_password`.
ACR starts in **safe mode** (`ACR_DRY_RUN_ONLY=true`).

Updating later: `sudo acr update` ([docs/UPDATING.md](docs/UPDATING.md)).
