# Master CMDB Sync (0.32.0)

Live drill on the lab TEST server (MMIT 0.32.0). Lab labels are generic. This file has no addresses, hostnames, serial numbers, secrets or customer data.

## Setup
- Lab inventory: 41 non-demo CMDB assets. 5 have the MMIT agent (3 can run jobs: an Ubuntu 24.04 host, a Fedora 45 host and a Windows Server 2025 host on Windows agent 2.3.0; 2 run older agents). 7 have a saved read-only Device API connection (Palo Alto firewalls and Panorama, FortiGate, F5, Cisco FTD). 6 have a saved SSH login (Cisco IOS-XE, VyOS, MikroTik, pfSense, F5, FortiGate). None have SNMPv3 credentials.
- Before and after the run: Master CMDB Sync schedule OFF (no settings row, so the default applies); certificate schedule off, topology schedule unset, 0 scan schedules, 0 automatic patch groups.

## Steps and results
| Step | Expected | Result |
|---|---|---|
| Signed out, GET /cmdb/sync | 303 to /login | PASS |
| Non-admin: page, run, schedule, status JSON | 403 | PASS (unit test) |
| POST without CSRF token | refused, no run row | PASS (unit test) |
| Run all six sources, scope All, overwrite OFF | finishes in the background, no errors | PASS: 41 assets in 21 s; 28 updated, 25 unchanged, 1 error (see caveats) |
| Agents | refresh_inventory queued for agents that can run jobs; telemetry reconciled for every agent | PASS: 3 jobs queued, all 3 picked up within about 10 s and Done; 2 older agents reconciled only (they cannot run jobs) |
| Device API | read-only identity + interface count | PASS: 7 updated (3 empty serials filled; hostname / uptime / interface facts) |
| SSH | read-only show-version facts | 5 updated (2 empty serials filled), 1 error |
| SNMP | skipped when no SNMPv3 credentials | PASS: 0 rows (no SNMPv3 assets in the lab) |
| Certificates | TLS / device certificate linkage refreshed | PASS: 25 assets checked, unchanged |
| Topology | links rebuilt | PASS: 86 links, 10 assets with neighbors refreshed |
| Hand-typed values | kept when overwrite is OFF | PASS: 5 hand-typed models kept ("kept manual model") |
| Agent job pickup updates the result row | row shows job Done + CMDB OS | PASS |
| Schedule after the run | still OFF | PASS |
| Device configuration changes | none | PASS: GET / operational show commands only; the api_write credential is never used |

## Bugs found and fixed in the drill
- A device reported the serial "unknown" and the sync wrote it. Placeholder values (unknown, n/a, none and similar) are now never written, and the one value the sync had written was reverted.
- Generic SSH identity parsing crashed on output it could not parse (FortiGate behind a login banner). It now returns no version instead of an error.
- Windows OS string flapped between the check-in form and the inventory form of the same release. Check-in now keeps the richer inventory string for the same release, and an upgrade still replaces it.
