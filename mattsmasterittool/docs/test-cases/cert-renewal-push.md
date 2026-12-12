# Certificate sign, change-gated push, read-back and rollback (MMIT 0.26.0)

**What it proves:** MMIT can carry a staged certificate (key + CSR + Pending Approval change) all the way to a firewall:

- sign it with its built-in Internal Lab CA
- refuse the push while the change is not approved
- re-run the encryption-level gate against the device's live facts
- import it under a temporary `mmit-*` object
- read it back with a matching fingerprint
- roll it back, and prove with a second read-back that nothing is left

The management certificate is never touched: MMIT imports only and never binds.

Live run: 2026-12-11, about 6:35–6:47 PM CT, on the MMIT test server (0.26.0, running as the non-root `mmit` user).

## Setup

- Lab devices already in the CMDB with saved Config-backup connections:
  - a PAN-OS 12.1.9 PA-VM in FIPS-CC mode
  - a PA-440 on PAN-OS 11.1.6 (normal mode)
- The PA-440 also has a separate write credential (device credential `api_write`, the Hardening convention). MMIT prefers that credential for push and rollback.
- Temporary test object name: `mmit-w7-test-ec384` (ECDSA P-384 / SHA-384). It is not bound to any SSL/TLS service profile.
- For each device, a temporary "MMIT internal CA" profile was created. Its CA key is stored encrypted with the vault key under the data directory and deleted with the profile.
- Drill actor: a temporary platform-admin drill identity (`w7drill`). Its actions are audit entries #421–#444 and the second run's entries.
- The change approval was recorded directly for the drill. The e-signature approval path is covered by `e2e_itil_change`.

## Steps and results

| # | Step | Expected | 12.1.9 FIPS-CC PA-VM | PA-440 11.1.6 |
|---|---|---|---|---|
| 1 | Read the management TLS leaf (baseline) | Fingerprint recorded | recorded | recorded |
| 2 | Read device facts (read-only) | Version and crypto mode | 12.1.9, fips-cc | 11.1.6-h40, normal |
| 3 | Renew / Stage cert, ec384 | Key + CSR + Pending Approval change, nothing pushed | PASS | PASS |
| 4 | Sign the CSR with the Internal Lab CA profile | Leaf + chain stored, fingerprint recorded, audited | PASS | PASS |
| 5 | Push while the change is Pending Approval | **403**, plain-English refusal, logged, no device call | PASS (403) | PASS (403) |
| 6 | Approve the change, then Push & verify | Import + partial commit (MMIT's admin only) + read-back | PASS: imported, committed | **Refused by the device**: "Type [import] not authorized for user role." Nothing changed |
| 7 | Read-back: candidate and running config, SHA-256 | Present with a matching fingerprint | PASS (candidate and running both match) | n/a (nothing imported) |
| 8 | Second read-back with a separate adapter session | Present | PASS | absent (as expected) |
| 9 | Management TLS leaf after the push | Unchanged | PASS (same fingerprint) | PASS (same fingerprint) |
| 10 | Roll back from MMIT | Object and the CA object it added removed, committed, read-back proves they are gone | PASS: `mmit-w7-test-ec384` and its `acr-ca-*` CA removed; 0 left | n/a |
| 11 | Independent check: `mmit-*` objects in the running config | none | 0 | 0 |
| 12 | Management TLS leaf after rollback | Unchanged | PASS | PASS |

The PA-440 result is the safe-failure path: the device refused the import before anything changed, MMIT recorded the push as failed, and read-back confirmed nothing was there. To finish the PA-440 push, the write admin's role needs XML API **Import** permission (it already has config/commit for Hardening).

## Bugs found and fixed during the drill

- **API-key connections have no username,** so the PAN-OS partial commit had no admin to name. MMIT now learns the key's admin from its own pending change: the admin that shows up in "pending changes" right after MMIT's import. If other admins' pending changes make that unclear, MMIT refuses and removes its candidate import. Another admin's pending work is never committed.
- **Push now uses the device's separate write credential** (`api_write`) when one exists, so the read-only monitoring or backup key is not used to change a device.

## Automated coverage

- `tests/test_certauto.py`:
  - Internal Lab CA signing: SHA-384, SANs kept, chain verifies
  - AD CS / ACME hooks point to manual upload
  - ML-DSA blocked on FIPS-CC
  - mocked push + read-back + rollback, the `mmit-*` name guard, and the no-overwrite rule
- `tests/e2e_certauto.py` (36 asserts):
  - facts refresh re-checks the inspection verdict
  - sign, including the RBAC and tenant checks
  - push refused before signing, while Pending, when Rejected, and by the ML-DSA/FIPS-CC gate
  - approved push with a mocked device read-back
  - a second push refused (409)
  - rollback (Auditor and Help Desk get 403, other tenants are refused), verified gone, and repeat rollback refused
  - audit trail

## Cleanup

- Drill certificates, keys, changes, CA profiles, Internal Lab CA files, runs and pushes on the MMIT test server were deleted.
- Audit entries were kept.
- No test objects are left on either firewall. Management certificates and profiles were not modified.
