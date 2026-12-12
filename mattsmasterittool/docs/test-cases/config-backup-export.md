# Config backup export: FTP / FTPS, Git, SFTP (0.33.0)

Live drill on the lab TEST server (MMIT 0.33.0). Lab labels are generic. This file has no addresses, hostnames, secrets, keys or customer data.

## Setup
- 11 lab devices with stored config backups (Cisco, F5, FortiGate, Palo Alto, VyOS, MikroTik, pfSense and others).
- Two temporary destinations, created by a drill script running as the service user, removed afterwards:
  - **Git**: a temporary local bare repository (file:// URL, enabled only for this drill), branch main, base prefix lab-export, no auth.
  - **SFTP**: loopback SFTP on the test server with a throwaway restricted SSH key (stored encrypted by MMIT), pinned host key (SHA256 fingerprint), a temporary empty remote folder, base prefix lab-export.
- Before and after: every schedule OFF (config export schedules, Master CMDB Sync, certificate monitoring, topology, report schedules, scan schedules).

## Steps and results
| Step | Expected | Result |
|---|---|---|
| Signed out, GET /netcfg/exports | 303 to /login | PASS |
| Non-admin: page, create, test, sync, sync-all, schedule, delete, run JSON | 403 | PASS (unit test) |
| POST without CSRF token | refused, nothing saved | PASS (unit test) |
| Git Test connection | reachable, branch reported, nothing pushed | PASS: "branch 'main' does not exist yet" |
| SFTP Test connection | key auth + pinned host key verified, nothing uploaded | PASS |
| Git Sync now | dated snapshot + latest.cfg for every device, one commit | PASS: 11 exported, 0 errors, 1 commit, 22 files (11 latest + 11 dated), 0 path-pattern violations, about 0.6 s |
| Folder tree | lab-export/<site>/<vendor>/<device>/YYYY/MM/DD/<device>_<date-time>_v<version>.cfg and .../latest.cfg | PASS |
| Git second sync | 0 exported, 0 new commits | PASS: 11 unchanged, still 1 commit |
| SFTP Sync now | same tree uploaded, no leftover temp files | PASS: 11 exported, 22 files, 0 .mmit-tmp |
| SFTP second sync | 0 uploads | PASS: 11 unchanged |
| Remote URL / credentials in .git/config | none | PASS |
| Clean-up | destinations, hash state, runs, working repo, bare repo, SFTP folder and temp key removed | PASS |
| Service after deploy | runs as the non-root service user, 0 tracebacks, /login 200 | PASS |

## Unit tests (tests/test_backup_export.py)
RBAC / CSRF, path hierarchy and traversal sanitizing, URL and branch rules, secret encryption, token / URL / key redaction in HTML, JSON, run errors, audit and .git/config, temp credential folder removed, live Git export to a local bare repo (dated + latest, idempotent re-sync, no empty commit even when the hash state is lost, git log -p shows a changed device), live SFTP export to an in-process SFTP server (password and key auth, host-key mismatch refused), FTPS explicit TLS and plain FTP against a recording fake, Test connection, Sync now, Sync all, run history, schedule OFF by default / never at startup / missed window skipped, delete.

## Caveats
- FTP / FTPS was tested against a recording fake, not a live FTP server (there isn't one in the lab).
- Git over HTTPS with a token and over SSH with a deploy key were checked through the credential plumbing and redaction tests. No hosted Git service was used.
- Each sync exports the newest stored version of each device. Older stored versions are not back-filled.
