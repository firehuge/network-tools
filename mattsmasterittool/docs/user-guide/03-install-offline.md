# Install MMIT offline

You can install MMIT on Linux, on Windows, or as a container with Docker or Podman. All three run the same app. This chapter explains a normal install and what changes when the server has no internet access.

## Before you start

- Get the release archive (`.tar.gz` or `.zip`) and its checksum and signature files. Copy them to the server if the server is offline.
- Verify the download before you install. See the chapter *Signed-release verification* in Part VI.
- Linux needs Python 3.10 or newer. On RHEL, Rocky or Alma 9, which ship Python 3.9, the installer installs `python3.12` with `dnf`.
- Windows needs Python 3.10 or newer installed for all users, and an elevated PowerShell window.

## Container install (Docker or Podman)

1. Unpack the release archive and change into the MMIT folder.
2. Run the container installer:

```bash
bash install/container/install-container.sh --accept-license --port 8080
```

3. Open the address the installer prints. By default the container listens only on the local machine. Add a bind address of all interfaces to reach it from other machines.
4. To remove it later, run `bash install/container/install-container.sh --uninstall`. Add `--purge-data` only if you also want to delete the data.

The app runs as the non-root user `mmit` and keeps its data in the `mmit-data` volume.

The container trusts forwarded client addresses only from `127.0.0.1` unless you set `MMIT_FORWARDED_ALLOW_IPS`. The Compose file in `install/container` sets this to its bundled nginx automatically. If nginx or another proxy runs in its own container, connect both containers to a network where the proxy has a fixed address, and set `MMIT_FORWARDED_ALLOW_IPS` to that address. For TLS, use the Compose file or see `install/container/README.md`.

## Linux install

1. Unpack the release archive and change into the MMIT folder.
2. For a full install with nginx TLS, NTP and update helpers, run:

```bash
sudo bash install/server/install.sh --accept-license
```

3. For the app only, on a custom port and without nginx, run:

```bash
sudo bash install/server/install.sh --accept-license --standalone --port 18080 --prefix /opt/mmit-test --service mmit-test
```

4. Read the address the installer prints, then continue with the next chapter.

Useful options are `--port`, `--prefix`, `--service`, `--bind`, `--standalone` and `--skip-content`. Run `install.sh --help` for the full list. A standalone install listens on the local machine only unless you set `--bind`.

## Windows install

1. Extract the release archive.
2. Open PowerShell as an admin and change into the extracted folder.
3. Run:

```powershell
powershell -ExecutionPolicy Bypass -File install\server\install-windows.ps1 -AcceptLicense -Port 8080
```

4. Add `-OpenFirewall` and `-Bind` with all interfaces if other machines need to reach MMIT.

The installer creates a virtual environment and a Scheduled Task that starts MMIT at boot as `NT AUTHORITY\LocalService`, which is not an admin account.

## Servers without internet access

MMIT itself runs offline, but the installers fetch some things from the network:

- The Linux and Windows installers create a Python virtual environment and install the packages in `install/requirements.txt` with pip. The container build does the same. On a server with no internet access, those packages must already be available, for example in a local pip cache or an internal package mirror.
- The Linux installer installs system packages such as Python with `apt` or `dnf`, so the server needs its normal package sources or a local mirror.
- By default the Linux installer also tries to download compliance content (SCAP and STIG files). Use `--skip-content` to skip that. To load content offline, put the `scap-security-guide` zip, the DISA STIG library zip and the NIST OSCAL JSON files in a `content/` folder next to the installer. You can also upload content later under **Compliance > Library**.

This beta does not include a fully offline installer bundle. Plan the package sources before you start an offline install.

## Screenshot

Screenshot of the installer help.
