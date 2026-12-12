# Standalone certificate automation (MMIT 0.25.0)

**What it proves:** MMIT's built-in Certificate Automation runs with no separate ACR install. It reads the certificate a device
serves, reads the device's version and FIPS-CC mode (read-only), and gives a plain-English PASS / WARN / BLOCK answer for each
encryption level. It refuses a level the device cannot take *before* any key is created or anything is pushed. Every step is a
manual click and lands in the audit log.

Live run: 2026-12-11, about 6:20 PM CT, on the MMIT test server (0.25.0, running as the non-root `mmit` user).

## Setup

- The ACR 1.0.1 core and device adapters are vendored in `app/certauto/acr`. The source commit is recorded in
  `app/certauto/VENDORED_FROM.md`.
- A temporary drill user was created in the Network and ISSO groups, then removed.
- The lab devices were already in the CMDB, with saved read-only API connections from Config backups:
  - a PAN-OS 12.1.9 PA-VM in FIPS-CC mode
  - a PA-440 on PAN-OS 11.1.6
  - MMIT's own HTTPS listener
  - two Windows Server 2025 hosts

## Steps and results

| # | Step | Expected | Result |
|---|---|---|---|
| 1 | Open Certificates > Certificate Automation | Page loads with the policy check, matrix, adapters and CA profiles | PASS (200) |
| 2 | Inspect certificate: PA-VM 12.1 FIPS-CC, port 443 | Issuer, expiry, key, FIPS-CC/CNSA readiness | PASS: ECDSA P-384 / SHA-384 from the lab issuing CA, 194 days left (ok), FIPS-CC ready, CNSA 1.0 |
| 3 | Inspect certificate: PA-440, port 443 | Same | PASS: RSA-3072 / SHA-384, 353 days left (ok), FIPS-CC ready, CNSA 1.0 |
| 4 | Inspect certificate: MMIT's own HTTPS | Same | PASS: RSA-3072 / SHA-256 self-signed, 786 days left |
| 5 | Inspect certificate: Windows hosts (443 / 5986) | Clean error, nothing changed | PASS (clean "could not read" message): no TLS listener could be reached from the MMIT server (reset or timeout). The failed attempt is logged too |
| 6 | Read device facts (read-only), PA-VM | Version + crypto mode | PASS: PA-VM 12.1.9, crypto mode **fips-cc** (detected) |
| 7 | Read device facts (read-only), PA-440 | Version + crypto mode | PASS: PA-440 11.1.6-h40, crypto mode normal (detected) |
| 8 | Renew / Stage **ML-DSA-65** on the 12.1 FIPS-CC PA-VM | BLOCK before any change | PASS: "Blocked before any change … PAN-OS 12.1 FIPS-CC … cannot validate an ML-DSA signature". No key, certificate or change created |
| 9 | Renew / Stage **ML-DSA-44** on the PA-440 (11.x) | BLOCK before any change | PASS: "PAN-OS 11.1.6-h40 refuses ML-DSA certificates … Use ec384 or rsa4096" |
| 10 | Dry run **ECDSA P-384** on the PA-VM, and **RSA-3072** on the PA-440 | PASS with a 7-step plan; nothing generated | PASS on both: 7-step plan recorded, 0 certificates and 0 changes created |
| 11 | Policy check: ML-DSA-87 on PAN-OS 12.1.9 with FIPS-CC ticked | Plain-English BLOCK | PASS: "MMIT will not stage or push this …" |
| 12 | Audit log | One entry per action | PASS: inspect (OK and failed), facts, two BLOCKED stages, two dry runs, policy check |
| 13 | Cleanup | Drill user and its runs/facts removed | PASS: 0 drill users, runs or facts left; no device was changed |

## Safety checks on the same deploy

- The web app runs as `mmit`. All 3 built-in scan schedules are off with no next run. All 5 agents are checking in.
- 0 tracebacks since the deploy.
- The NTP root helper is root-owned at `/usr/local/sbin/mmit-ntp-apply`. `mmit-ntp.service` and the sudoers rule point
  there, and there is no copy left in `/opt/mmit/bin`.

## Automated tests

- `tests/test_certauto.py` covers:
  - no import of an external ACR package
  - the level gates: ML-DSA blocked on FIPS-CC 12.1 and on 11.x; ECDSA P-384 and RSA 3072+ pass; RSA-2048 warns; CNSA 1.0 policy
  - the adapters list is alphabetical
  - inspection of a local TLS listener, plus the expiry classes
  - staging keys and CSRs
- `tests/e2e_certauto.py` (20 checks) covers:
  - the page, policy check, live inspect, read-device-facts gate, BLOCK, dry run, and staging (CSR plus a Pending Approval change)
  - opening a renewal change from an inspection, and CA profiles
  - RBAC: Help Desk gets 403; Auditor is read-only and cannot stage
  - tenant isolation, audit entries, and the About list
- `tests/test_root_units.py` checks that no root-run systemd unit or sudoers rule executes anything under `/opt/mmit`.
