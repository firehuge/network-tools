# No automatic scanning or network sweeps

Added 2026-12-11 after a lab honeypot saw the TEST server probing it.

## What happened
MMIT ships three built-in scan schedules. Two were seeded **on**: *Weekly discovery – all known subnets* and
*Weekly compliance (STIG/CIS/FIPS) + certificates – all assets*. While the server was powered off their run times
passed, so the scheduler fired both the moment MMIT started (catch-up): a discovery sweep of every known subnet
(28 hosts answered) and a compliance + certificate scan of every asset. The same startup burst is in the job
history for an earlier power-on.

## Rule now
Scans and network sweeps run only when a person clicks **Run** or deliberately turns on a schedule.
- All built-in schedules are seeded **off**; upgrading turns off the system-seeded ones once (a schedule the
  operator turns back on later stays on).
- At startup, a schedule whose time passed while MMIT was off moves to its next future slot; nothing runs to catch
  up, and scheduler-queued jobs left from before the restart are cancelled (jobs a person queued still run).
- Topology collection (SNMP, device API, SSH, config backups) runs only when *topo_enabled* is turned on.
- Still running on their own, by design: the 60 s health poll of devices that have a stored API/SSH credential
  (only those exact devices; no sweep) and agent check-ins.

## Checked
- Unit test `tests/test_no_auto_scan.py`: fresh install queues nothing; upgrade turns seeded schedules off;
  startup skips missed runs and cancels stale scheduler jobs but keeps a person-started job; topology walk is off
  until enabled.
- Live: after deploying, all three built-in schedules show off with no next run, and a 70 s packet capture on the
  TEST server showed lab traffic only to the devices with stored credentials (one connection each per poll).
