# 0.41.0-beta.1 release testing matrix

What was checked for this release and how. Everything ran in a private lab or an isolated temporary data folder with synthetic data; no customer data is used. Alphabetical by area. FIPS items: tested on Rocky 9 FIPS; Rocky 10 untested.

| Area | How it was tested | Result |
|---|---|---|
| Business groups, capture and SAM.gov feed, contracts, timekeeping, procure-to-pay (beta) | Unit and E2E tests (`tests/test_roles_e00.py`, `tests/test_capture.py`, `tests/test_capture_samgov.py`, `tests/test_kcontracts.py`, `tests/test_timekeep.py`, `tests/test_finance_procurement.py`, `tests/e2e_finance_procurement_browser.py`); the SAM.gov feed is tested with cached and imported responses only | Pass |
| Check for updates never goes backwards | Unit tests (`tests/test_update_no_downgrade.py`, `tests/test_update_status.py`, `tests/test_update_install.py`, `tests/test_updates.py`, `tests/test_toolupdate.py`): only older releases published, same version, newer release, private build warning, Download / Install refusals, the root helper refusing a signed older release before anything runs, `upgrade.sh` refusing a downgrade. The lab finding this fixes (an older public release offered and installed over a newer build) was reproduced before the fix | Pass |
| Config evidence, Linux (beta) | Unit tests with Rocky Linux 9 and 10 fixtures (`tests/test_linuxcfg.py`) | Pass |
| Config evidence, Windows (beta) | Unit tests (`tests/test_wincfg.py`, `tests/test_wincfg_page.py`); **live, read-only** against a lab Windows Server 2025 domain controller (mapped to the Server 2022 STIG): 90 pass, 114 fail, 57 needs review, 14 not applicable, 0 errors; six parser and collector bugs found and fixed with regression tests; nothing changed on the host | Pass |
| FIPS mode (unchanged since 0.40.0-beta.1) | Not re-run live for this release; the FIPS unit tests run in the full suite. Tested on Rocky 9 FIPS; Rocky 10 untested | Pass (unit) |
| Full automated suite (stripped public-release tree) | Every unit test and every E2E suite in `tests/run_all.sh` on the tree this package is built from, each unit test in its own data folder | Pass: 307 passed, 0 failed, 1 skipped (the discovery-scan suite, because nmap is not installed in the test environment); page crawl 86 pages, 0 failures |
| ISSO roll-up (B-72) | Unit tests (`tests/test_b72_rollup.py`) | Pass |
| Monitoring: no flapping device warnings | Unit tests (`tests/test_snmp_warn_flap.py`, `tests/test_poll_damping.py`, `tests/test_poll_trap_split.py`); **live** on the lab MMIT server polling a lab FortiGate, a PA-440 and a pfSense: 7 poll cycles with 0 repeat alerts; the remaining steady warnings are real admin-up / oper-down ports | Pass |
| Navigation and access (B-70) | `tests/test_nav_guard.py`, `tests/test_nav_registry.py`, `tests/test_b70_*.py`, `tests/e2e_nav.py`, `tests/e2e_authz_matrix.py` | Pass |
| SNMP traps (B-71, off by default) | Unit tests (`tests/test_snmp_traps.py`, `tests/test_trap_tunnel_link.py`); **live** on the lab MMIT server: the receiver runs as `mmit` with only the bind capability, a local SNMPv3 linkDown / linkUp raised and cleared an alert, and lab firewall tunnel traps (a lab PA-440 tunnel down and up, including a rekey) linked to the right tunnel and cleared | Pass |
| Start here on every Home (B-73) | Unit tests (`tests/test_b73_start_here.py`): one list per role, only pages the person can open, auto-ticks, hide / show, CSRF on the tick routes | Pass |
| Upgrade path | The lab MMIT server was upgraded from the 0.40-era build to the private build this release was cut from (a superset: it also holds features not in this public release) and checked before publishing. The in-app updater fix was tested with unit tests, not on the lab server | Pass |

Held from this release, not tested here: WebAuthn / passkeys, the Cisco IOS XE (Catalyst 8000V) connector and the pfSense IPsec real-status check.
