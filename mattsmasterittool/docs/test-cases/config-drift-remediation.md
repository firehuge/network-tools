# Config drift → diff → linked change → revert → verify (lab firewall)

**Proves:** a change made directly on a firewall, outside MMIT, is caught on the next config pull, shown as a readable
diff against the approved baseline, routed through an approved change, reverted on the device, and closed only after
MMIT re-pulls and sees the baseline again.

**Lab:** `lab-fw-121` (Palo Alto PA-VM, PAN-OS 12.1, standalone). Lab users: engineer, team lead, ISSO, admin (ECAB).
MMIT version 0.22.0. Run 2026-12-11.

## Steps and results

| # | Action | Result |
|---|---|---|
| 1 | Engineer pulls the running config and marks it the approved baseline (Network config → Baseline) | Version #49 = baseline |
| 2 | Out-of-band: address object `MMIT-DRIFT-TEST01` 198.51.100.20/32 created and committed **on the firewall** (not via MMIT) | Commit job OK on the device |
| 3 | Manual config pull in MMIT | New version #55 saved, **drift #43** (+4 / −0 lines vs baseline #49) |
| 4 | Open the drift diff | Only the new object (name, ip-netmask, description) shows as added lines |
| 5 | **Open change from drift** | Emergency change #9 "Review config drift…", asset linked, back-out = restore baseline, Pending Approval |
| 6 | Approval (ECAB e-signature, separation of duties enforced) | Approved → Scheduled → In Progress |
| 7 | Revert on the firewall: delete the object, commit | Commit job OK; object no longer present |
| 8 | Re-pull in MMIT | Version #56 matches baseline; drift #43 → **Reverted** automatically |
| 9 | Close the change | Change #9 Completed / Successful; drift record shows change #9 and Reverted |

## Bugs this drill found (fixed in 0.22.0)

* **Opening a change from drift failed (HTTP 500) for non-admin engineers.** Changes created from drift, findings,
  certificates and tickets were saved without an organization, so the engineer who opened one could not read it back.
  They now inherit the asset's (or ticket's) organization, else the default organization. Unit test in
  `tests/test_default_org.py`.
* **A change completed hours earlier still marked new drift as "expected".** Completed changes now cover drift for
  30 minutes after their end time (pull lag); In Progress changes cover it for their whole window.

## Follow-up: unexpected drift raises an alert (verified 2026-12-11)

With no change covering the firewall, the same out-of-band object was added again. The next pull saved a new version
and opened a drift record with **expected = no** and no linked change. It also fired a **High "config-drift" alert**:
"Unapproved config drift on <firewall>: +4/-0 lines vs approved baseline (…, no open change)". The object was then
deleted on the device, and the re-pull matched the baseline and marked the drift Reverted.

The follow-up found one more gap, fixed in 0.22.1. A Completed change used to cover drift until its *planned* end, so a
change finished early still hid new drift for hours. Now it covers drift for only 30 minutes after it *actually*
finished. Test: `tests/test_drift_expected_window.py`.

A non-admin engineer opened a change from all four entry points: drift, a vulnerability finding, a certificate renewal
and a ticket. None returned an error, and each change landed in the right organization. The certificate path was the
last one fixed: its deploy change now inherits the certificate's organization.

## Cleanup

Test object deleted and committed on the device; baseline unchanged; duplicate change from the failed request cancelled;
lab drill users removed.
