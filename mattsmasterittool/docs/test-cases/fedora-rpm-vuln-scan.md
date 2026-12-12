# Fedora / RHEL-family (RPM/DNF) vulnerability scan

**Proves:** MMIT's credentialed vulnerability scanner reads installed RPM packages and the distribution's own security
advisories on Fedora/RHEL/Rocky/Alma-style hosts, shows them grouped by package with the fixed version, and marks
them Fixed after the host is patched and re-scanned. Scans run only when a person starts them (no schedules on).

**Lab:** `lab-fedora-01` (Fedora 45 Server, dnf5). Scan account `mmit-scan`: key-only (password locked), read-only
commands, no sudo. MMIT version 0.22.0. Run 2026-12-11.

## How it works

* Package inventory: `rpm -qa` (name, epoch:version-release, arch).
* Security advisories: `dnf advisory list --available --security` + `dnf advisory info` (dnf5), falling back to
  `dnf updateinfo` (dnf4 / RHEL 8–9). Each advisory → CVEs, affected package, installed and fixed NEVRA, severity.
* Severity mapping when the advisory has no CVSS: Critical 9.0, Important 7.5, Moderate 5.0, Low 3.0.
* RPM ecosystems are matched from the vendor advisories (not OSV); Debian/Ubuntu/Alpine still use OSV.
* Fix hint uses `dnf upgrade <pkg>`.

## Steps and results

| # | Action | Result |
|---|---|---|
| 1 | Create scan credential (SSH key generated in MMIT; only the public key leaves MMIT) and target for the host | Credential + target saved |
| 2 | On the host: create `mmit-scan`, lock its password, install the public key | Key login works |
| 3 | Set up a known-vulnerable state: downgrade `curl`/`libcurl` one release | 1 Low advisory with 2 CVEs available |
| 4 | **Manual** scan | Run OK in ~6 s, 701 packages, **4 findings** (2 CVEs × curl, libcurl), P4, installed → fixed shown |
| 5 | Vulnerabilities page, default view "Fix available, by package" | 2 rows: `curl` and `libcurl`, P4, 2 CVEs each, installed → fixed, "Open remediation ticket" button |
| 6 | Patch on the host: `dnf upgrade curl libcurl` | Back to the current release |
| 7 | Manual re-scan | 0 findings; all 4 earlier findings → **Fixed**; grouped view empty |

## Cleanup

Host restored to current packages. The key-only `mmit-scan` account and scan credential are kept for future drills.
Unit tests: `tests/test_vulnscan_rpm.py`.
