# Linux compliance scanning: prerequisites (OpenSCAP / SCAP Security Guide)

MMIT's Linux STIG/CIS scans (Scans -> compliance, with an SSH credential from the Credential Vault) use OpenSCAP and the SCAP Security Guide (SSG).
Packages are needed in two places. `install.sh` installs the MMIT-server side for you (each one optional: a package missing from a mirror is skipped, not fatal); the **target** hosts you scan need their own.

## On the MMIT server

| What | RHEL family (Rocky, Alma, RHEL, Oracle, CentOS Stream, Fedora) | Debian / Ubuntu | Used for |
|---|---|---|---|
| `oscap` | openscap-scanner | openscap-scanner | reading profiles, parsing results, building per-rule fixes |
| `oscap-ssh` | openscap-utils | openscap-utils | running the scan on the target over SSH |
| SSG content | scap-security-guide | ssg-base plus ssg-debderived / ssg-debian / ssg-nondebian | the benchmarks (STIG, CIS-aligned profiles) |
| SCE engine | openscap-engine-sce | built into libopenscap8 (no separate package) | rules that are script checks (see below) |
| Ansible | ansible-core | ansible-core | exporting and running the per-rule fixes |
| sshpass | sshpass | sshpass | password SSH credentials only |

Distribution content can lag the newest SSG release, and clone distributions (Rocky, Alma) need content built for them (`ssg-rl9`, `ssg-rl10`).
To use a newer release than the OS package, import it under **Linux scan profiles -> SCAP Security Guide content** (offline bundle, drop folder or the optional online refresh).
That folder is searched before the OS package, and the page shows each datastream's SSG version and generation date.

## On every Linux target

| What | RHEL family | Debian / Ubuntu | Why |
|---|---|---|---|
| OpenSCAP scanner | openscap-scanner | openscap-scanner | `oscap-ssh` runs `oscap` on the target; MMIT reports "OpenSCAP not installed on target" otherwise |
| SCE engine | **openscap-engine-sce** | libopenscap8 (check below) | Without it the SCE script checks (crypto policy, SSH key passphrases, some systemd and package-verification rules) silently come back **notchecked**. MMIT detects this and raises a Low finding "openscap-engine-sce is not installed". |
| SSG content | not needed | not needed | The content is copied from the MMIT server for each scan |

Check a target: `oscap --version` must print a line starting `SCE Version` (RHEL family: `dnf install openscap-scanner openscap-engine-sce`).

## Account and sudo on the target

The scan credential needs root to evaluate most rules. Two options:

1. **Full sudo (simplest):** the account may run commands as root without a password (`NOPASSWD: ALL`) and the vault credential has "sudo" ticked. This also lets MMIT's Linux evidence plans read root-only files for the rules OpenSCAP leaves notchecked.
2. **sudo limited to oscap:** put this in `/etc/sudoers.d/mmit-oscap` (mode 0440; check with `visudo -cf`), with your MMIT scan account in place of `mmitscan`:

   ```
   mmitscan ALL=(root) NOPASSWD: /usr/bin/oscap
   ```

   The OpenSCAP scan runs. Two limits: (a) MMIT's evidence plans need root for some reads and cannot get it, so those rules show **needs review** instead of an automated result; (b) `oscap` as root can run script checks supplied to it, so this rule narrows the account, it does not make it harmless. Protect the SSH key like a root credential, restrict the source address in `sshd` / the firewall, and prefer a key over a password.

MMIT never applies a fix to a target on its own: fixes are exported or run only through an administrator's explicit, audited confirmation.

## Quick pre-flight

```
# MMIT server
oscap --version | head -1; command -v oscap-ssh; ls /usr/share/xml/scap/ssg/content/ | head
# each target
oscap --version | grep 'SCE Version'; sudo -n -l | grep oscap
```

Offline installs: download the packages (or the `scap-security-guide-*.zip` release) on a connected machine and copy them over; MMIT itself never needs the internet for scans.
