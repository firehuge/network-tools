# Upgrade notes for MMIT 0.41.0-beta.1 (Public Beta)

For users upgrading from the last public release, 0.40.0-beta.1. Follow `docs/UPGRADING.md` for the upgrade itself. Database changes are additive (new tables and columns). Items marked **Action** need something from you.

## 1. Updates

- About > Check for updates now offers only a newer release. An install request for an older or the same version is refused by the web app and again by the root helper, and the request is removed.
- `install/server/upgrade.sh` refuses a downgrade. A deliberate downgrade needs `MMIT_ALLOW_DOWNGRADE=yes` as root (restore the pre-upgrade backup as well; see `docs/UPGRADING.md`).
- The upgrade itself (`upgrade.sh`, or the in-app updater, which runs it) installs the updated root helper and verifier under `/usr/local/sbin` and `/usr/local/lib/mmit-update`. The version check applies from the next update on.

## 2. Monitoring

- Interfaces that are administratively down no longer count as down. Devices that warned only because of shut ports return to OK after the next poll.
- An API or SSH reachability check no longer clears an SNMP warning. A device that warned and then flipped to up on every poll now stays in warning until the cause is fixed, and you get one alert instead of a new one each cycle.

## 3. SNMP traps (optional)

- The trap receiver is off by default. To turn it on, set `ITOPS_TRAPS=1`. On UDP 162 the service needs `CAP_NET_BIND_SERVICE` (it still runs as the `mmit` user); without it the receiver uses UDP 1162. Allow the port only from your management networks.
- Only SNMPv3 is accepted unless a global administrator opts a site in to v1/v2c, which raises its own finding.

## 4. Roles and Home

- Seven new business groups (BD, Contracts, Executive, FSO, Pricing, Proposal, TimeApprover) are added. Nobody is put in them automatically.
- Every Home shows a Start here card. People can hide it; it does not change permissions.

## 5. Optional SAM.gov feed

- Off by default. The API key is read from a key file or the environment and is never stored or shown.
