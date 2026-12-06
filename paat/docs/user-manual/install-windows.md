# Install PAAT on Windows (MSI)

PAAT ships a signed Windows installer, `paat-<version>-x64.msi`, for **Windows Server 2019/2022/2025** and Windows 10/11.
Like the Linux install it starts as a **blank system**: the first admin only, no customers or devices (see [INSTALL.md](../../INSTALL.md)).
It is built the same way as the Auto-Certificate-Renewal MSI: msitools `wixl` on Linux, Authenticode-signed with `osslsigncode`.

The MSI puts the package in `C:\Program Files\PAAT Setup`. A short PowerShell step then creates the runtime:

| What | Where |
|---|---|
| Code and Python venv | `C:\Program Files\PAAT\app`, `C:\Program Files\PAAT\venv` |
| CLI | `C:\Program Files\PAAT\paat.cmd` (loads the settings, then runs `paat ...`) |
| Settings, users, session key, customers | `C:\ProgramData\PAAT\etc` (`paat.env`, `users.yaml`, `session.key`, `customers\`) |
| Data, backups, logs, web certificate | `C:\ProgramData\PAAT\data`, `backups`, `logs`, `tls` |
| Web GUI | Scheduled task **PAAT**, runs at startup as `NT AUTHORITY\LOCAL SERVICE`, HTTPS on port 8443 |
| Firewall | Inbound rule **PAAT web GUI** (TCP 8443, Domain and Private profiles) |

`C:\ProgramData\PAAT` is limited to SYSTEM and Administrators (full) and LOCAL SERVICE (modify).

## Before you start

| Item | Detail |
|---|---|
| Python 3.10 or newer, **installed for all users** | python.org installer, "Install for all users". The service account must be able to run it. |
| Internet during the install, or the offline MSI | The normal MSI installs the Python libraries from PyPI. The offline MSI (`paat-<version>-x64-offline-py3.12.msi`) carries them for Python 3.12. |
| Node.js 18+ (optional) | Only for flow tracing. If `node.exe` is on the PATH, the installer sets `PAAT_NODE`. |
| An elevated PowerShell | Administrator rights are needed for the task, the firewall rule and the folder permissions. |

PAAT never checks the network for updates on its own. The GUI footer shows the version, the build date and a
**Get the latest version** link to <https://github.com/firehuge/network-tools/tree/main/paat>. From 0.4.0, admins can
click **Check for updates** to look for, download and verify a newer signed MSI ([Updating PAAT](updating.md)).

## Install

```powershell
# 1. check the signature (self-signed release certificate: compare the thumbprint below)
Get-AuthenticodeSignature .\paat-0.3.2-x64.msi | Format-List Status, SignerCertificate

# 2. lay down the package
msiexec /i .\paat-0.3.2-x64.msi /qn /l*v $env:TEMP\paat-msi.log

# 3. create the runtime, the first admin and the web service
& 'C:\Program Files\PAAT Setup\deploy\windows\install.ps1'
```

The first admin is `admin`. Its random password is in `C:\ProgramData\PAAT\etc\INITIAL_ADMIN_PASSWORD`
(Administrators only; the file has `user:` and `password:` lines). Sign in at `https://<server>:8443`, change the password, then delete that file. To choose the
password yourself, pass `-AdminPasswordFile <file>` (first line, at least 12 characters). It is never put on a
command line or printed.

Options: `-Port 8443`, `-Bind 0.0.0.0`, `-NoTls` (plain HTTP, lab only), `-Python <path>`, `-Admin <name>`,
`-Wheelhouse <folder>`, `-NoFirewall`. To use your own certificate, replace `C:\ProgramData\PAAT\tls\fullchain.pem` and
`key.pem`, then restart the task (`Restart-ScheduledTask` is not built in: `Stop-ScheduledTask PAAT; Start-ScheduledTask PAAT`).

## Upgrade

Install the newer MSI (it replaces the older package, also for a rebuild of the same version), then run `install.ps1` again. Settings, users, customers and data
are kept. The installer stops the task, copies the new code, updates the libraries and starts it again.

## Uninstall

```powershell
msiexec /x .\paat-0.3.2-x64.msi /qn             # or Settings > Apps > PAAT; keeps C:\ProgramData\PAAT
msiexec /x .\paat-0.3.2-x64.msi /qn PURGE=1     # also deletes config, users and data
```

Removing the MSI runs `install.ps1 -Uninstall` first (as SYSTEM): it stops only PAAT processes (those started from
`C:\Program Files\PAAT\`), removes the **PAAT** task and the **PAAT web GUI** firewall rule, and deletes
`C:\Program Files\PAAT`. It uses the folders recorded in `HKLM\SOFTWARE\PAAT` at install time and refuses to delete a
drive root or a system folder. You can also run that step by hand:
`& 'C:\Program Files\PAAT Setup\deploy\windows\install.ps1' -Uninstall [-Purge]`.

A newer MSI (or a rebuild of the same version) replaces the older package in place; an upgrade never runs the uninstall step.

## Use the CLI

```powershell
& 'C:\Program Files\PAAT\paat.cmd' --help
& 'C:\Program Files\PAAT\paat.cmd' users list
```

## Signing

The MSI is signed with the self-signed **PAAT release signing** certificate (`packaging/keys/paat-release-codesign.crt`):

| Certificate | SHA-256 fingerprint |
|---|---|
| CN=PAAT release signing (self-signed), O=network-tools (valid to 2029-12-05) | `ED:E8:41:37:3E:47:31:EA:28:A7:0E:AC:4D:9E:87:FF:39:D4:67:54:F1:79:46:38:A7:1A:F1:CA:1E:22:8A:6D` |

Because it is self-signed, Windows shows "Unknown publisher" (`Get-AuthenticodeSignature` reports `UnknownError`) until
you trust that certificate. Check the fingerprint, or import the certificate into *Trusted Publishers* and *Trusted Root*
on your management servers. For production, sign with an OV/EV code-signing certificate on an HSM and always timestamp
(`PAAT_MSI_TSA`).

## Build the MSI (maintainers)

```bash
sudo apt-get install wixl msitools osslsigncode      # Debian/Ubuntu (Fedora: msitools osslsigncode)
PAAT_MSI_PFX=/secure/codesign-release.pfx PAAT_MSI_PFX_PASSFILE=/secure/msi.pass packaging/build-msi.sh dist/pkg
# offline variant with Windows x64 wheels for Python 3.12 (downloaded at build time only)
PAAT_MSI_WHEELS=1 PAAT_MSI_PYVER=3.12 PAAT_MSI_PFX=... PAAT_MSI_PFX_PASSFILE=... packaging/build-msi.sh dist/pkg
osslsigncode verify -CAfile packaging/keys/paat-release-codesign.crt -in dist/pkg/paat-0.3.2-x64.msi
```

The package carries only generic content: the code, schema, templates, the FlowMapper engine, the customer profile
template (`customers/profile.example.yaml`) and the user manual. No customers, devices or users are included. The MSI ProductVersion is
numeric (`0.3.2`); the UpgradeCode never changes, so a newer MSI upgrades an older one in place.

## Tested

Live on a lab Windows Server 2025 (domain member, Python 3.12.10 for all users) on 2026-12-05, over WinRM:

| Step | Result |
|---|---|
| Build + sign (wixl 0.106, osslsigncode; online MSI 4.8 MB, offline MSI 34 MB with 46 wheels) | Pass. `osslsigncode verify` ok against the release certificate |
| `Get-AuthenticodeSignature` on Windows | Signed by *PAAT release signing*; status `UnknownError` (self-signed, not trusted on that host), as expected |
| `msiexec /i ... /qn` | Pass (exit 0, Apps entry "PAAT - Policy Automation and Analysis Tool" 0.3.2) |
| `install.ps1` (online, PyPI) | Pass, about 90 s: venv, packages, settings, admin, certificate, task as LOCAL SERVICE, firewall rule |
| Web GUI | Pass: `/healthz` ok locally and from another host; sign-in as the first admin; footer shows `v0.3.2 · built 2026-12-05` and **Get the latest version** |
| Basic function | Pass: `paat.cmd --version`, `users list`, `validate` and `plan` on a synthetic example request; task stop/start keeps serving |
| Uninstall keeping data, then the offline MSI over it | Pass: users and settings kept; offline install used only the bundled wheels |
| `install.ps1 -Uninstall -Purge` + `msiexec /x` | Pass: no `C:\Program Files\PAAT*`, no `C:\ProgramData\PAAT`, no task, firewall rule, listener, process or Apps entry left |
| Public network-tools build (online and offline MSI, blank system, `-Python` full path) | Pass: same steps, no customers created, sign-in and version footer ok, clean purge |
| Over WinRM (remoted, output redirected) | Pass after a fix: pip/setuptools warnings on stderr no longer stop the script |
| `msiexec /x` alone (uninstall custom action) | Pass: task, processes, firewall rule, code and `HKLM\SOFTWARE\PAAT` removed, data kept; with `PURGE=1` nothing left |
| Same-version upgrade (online MSI, then offline MSI) | Pass: replaced in place (one Apps entry), uninstall step not run, task kept running, `install.ps1` re-run ok |

Not tested: Windows 10/11 desktop, an upgrade from an older PAAT version (0.3.2 is the first MSI), Node.js flow tracing on Windows.
