# Hardened host install profile

The hardened host profile installs MMIT with a least-privilege service sandbox, a safe host baseline, a TLS-hardened
nginx site on a chosen HTTPS port, and an evidence bundle (JSON + self-contained HTML) that records exactly what was
applied. It targets Rocky Linux 9/10, RHEL 9 and Ubuntu 22.04/24.04; other Debian- and RHEL-family releases work with a warning.

## Usage

```bash
# Preview: renders every config, prints the planned actions and writes the evidence bundle. No root needed, host unchanged.
bash install/hardened-install.sh --dry-run --port 8443 --user mmit --tls-profile fips --evidence-out /tmp/mmit-evidence

# Install (base install + hardening + evidence)
sudo MMIT_ACCEPT_LICENSE=yes bash install/hardened-install.sh --port 8443 --tls-profile fips --evidence-out /root/mmit-evidence

# Same thing through the top-level installer
sudo MMIT_ACCEPT_LICENSE=yes bash install/install.sh --hardened --port 8443

# Harden an MMIT server that is already installed in /opt/mmit
sudo bash install/hardened-install.sh --skip-base-install --evidence-out /root/mmit-evidence
```

Always run a dry run first and review `<evidence-out>/rendered-configs/`.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--port N` | `8443` | HTTPS port nginx listens on. `443` or `1024`-`65535`; `8080` is reserved for the local app listener. |
| `--user NAME` | `mmit` | Dedicated non-root service account (system user, nologin shell). `root` and shared system accounts are refused. |
| `--tls-profile NAME` | `fips` | nginx TLS profile: `default`, `fips` or `cnsa` (`install/tls/*.conf`). |
| `--data-dir DIR` | `/opt/mmit/data` | Data folder, under `/opt`, `/srv` or `/var/lib`. Relative paths and `..` are refused. |
| `--evidence-out DIR` | none | Where the evidence bundle and rendered configs are written. |
| `--dry-run` | off | Render configs, print the plan, write evidence; never changes the host. |
| `--skip-base-install` | off | Only apply hardening to an existing install. |
| `--skip-openscap` | off | Do not run the OpenSCAP scan for the evidence bundle. |
| `--accept-license` | off | Passed through to the base installer. |

Invalid ports (non-numeric, out of range, privileged ports other than 443), invalid user names and path traversal are rejected before anything is read or written.

## What the profile applies

**Service account and permissions**
- Dedicated system user and group (`mmit` by default) with a nologin shell.
- `/opt/mmit`, the data folder and `/var/log/mmit`: mode `0750`. Database, env and secret files: `0640`. Private keys (`/etc/ssl/mmit/mmit.key`, key/PEM files in the data folder): `0600`.
- Profile record in `/etc/mmit/hardened-profile.env` (mode `0640`).

**systemd sandbox** — `install/server/mmit-hardened.conf`, installed as `/etc/systemd/system/mmit.service.d/10-mmit-hardened.conf`:
`User=`/`Group=` the service account, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=yes`,
`ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `RestrictNamespaces=yes`,
`LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`,
`ReadWritePaths=<data-dir> /var/log/mmit`, `UMask=0027`.

Trade-offs:
- `NoNewPrivileges=yes` and the empty capability set disable the capability-enabled private nmap copy, so SYN / OS-detection scans fall back to unprivileged TCP connect scans.
- `MemoryDenyWriteExecute=yes` is safe for CPython. If a native extension needs writable+executable memory, add `/etc/systemd/system/mmit.service.d/20-local.conf` with `MemoryDenyWriteExecute=no`.

**Host baseline (safe, non-breaking)**
- sysctl drop-in `install/server/99-mmit-stig.conf` -> `/etc/sysctl.d/99-mmit-stig.conf`: ASLR, ptrace scope, dmesg/kptr restriction, protected links, SYN cookies, reverse-path filtering, no ICMP redirects, no source routing. IP forwarding is not changed.
- auditd rules `install/server/99-mmit-audit.rules` -> `/etc/audit/rules.d/99-mmit-audit.rules`: watches on the data folder, `/etc/mmit`, `/etc/ssl/mmit`, the nginx MMIT site and TLS profile, `mmit.service` and its drop-in folder. If auditd is not installed the rules are kept in the evidence bundle only.
- nginx site from `install/server/nginx-mmit-hardened.conf.template`: chosen HTTPS port, selected TLS profile, `server_tokens off`, HSTS, `nosniff`, frame denial and referrer policy. The previous site is saved as `<site>.pre-hardened`, and the new one is only kept if `nginx -t` passes.

**Firewall** — a port is opened only for the configured MMIT HTTPS port, and only when `ufw` or `firewalld` is already active. SSH and management access are never touched, and no management-interface ACLs are added.

## Evidence and OpenSCAP

`scripts/hardened_host_evidence.py` writes `hardened-host-evidence.json` and `hardened-host-evidence.html` into `--evidence-out`:

- Manifest: OS, kernel, MMIT version, service user, HTTPS port, TLS profile, data folder, and SHA-256 of every rendered config.
- `systemd-analyze security mmit.service` exposure score and checks when systemd is running; otherwise `not_available`, or `dry_run` for a dry run.
- Permission audit of `/opt/mmit`, the data folder, `/etc/mmit`, `/var/log/mmit` and `/etc/ssl/mmit` (status `ok`, `too_open`, `absent`, ...).
- OpenSCAP: when `oscap` and SCAP Security Guide content are installed, it runs profile `xccdf_org.ssgproject.content_profile_stig` for the detected OS and saves `openscap-arf.xml`, `openscap-results.xml`, `openscap-report.html` and a parsed pass/fail summary. Otherwise it records `openscap_status` as `not_installed`, `content_missing`, `dry_run` or `skipped` together with the exact command to run later. Results are never estimated.
- Control crosswalk: each applied setting mapped to NIST SP 800-53 and STIG rule identifiers (identifiers only).

Re-run or review offline:

```bash
python3 scripts/hardened_host_evidence.py --evidence-out /root/mmit-evidence --mode applied
python3 scripts/hardened_host_evidence.py --evidence-out /root/mmit-review --oscap-results /root/mmit-evidence/openscap-results.xml
```

## Rollback

```bash
sudo rm -f /etc/systemd/system/mmit.service.d/10-mmit-hardened.conf
sudo rm -f /etc/sysctl.d/99-mmit-stig.conf && sudo sysctl --system
sudo rm -f /etc/audit/rules.d/99-mmit-audit.rules && sudo augenrules --load
# nginx: restore the saved site (sites-available/mmit on Debian/Ubuntu, conf.d/mmit.conf on RHEL-family)
sudo cp -a /etc/nginx/sites-available/mmit.pre-hardened /etc/nginx/sites-available/mmit && sudo nginx -t && sudo systemctl reload nginx
sudo rm -f /etc/mmit/hardened-profile.env
sudo systemctl daemon-reload && sudo systemctl restart mmit
```

If you changed `--user` or `--data-dir`, also restore `User=mmit` in `/etc/systemd/system/mmit.service`. Firewall ports opened for MMIT can be closed with `ufw delete allow <port>/tcp` or `firewall-cmd --permanent --remove-port=<port>/tcp`. A full uninstall is `sudo bash install/install.sh --uninstall`.

## Verification status

Verified by dry runs and the automated test suite (`tests/test_b32_hardened_installer.py`). A live run on Rocky Linux 9 / Ubuntu hosts is still pending.
