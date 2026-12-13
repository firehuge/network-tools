# 0.37.0-beta.1 release testing matrix

What was checked for this release and how. Everything ran in a private lab or an isolated temporary data folder with synthetic data; no customer data is used. Alphabetical by area.

| Area | How it was tested | Result |
|---|---|---|
| Alert repeat fix | `tests/test_alert_dedup.py`: four scheduler ticks make one alert and one email per condition (fails on the old code); non-urgent reminders are suppressed for a day, urgent kinds for an hour; cleanup keeps the earliest, skips acknowledged / assigned / noted alerts and device down / recovered, writes one audit line, and is idempotent. Live on the test instance: 34,355 duplicate open alerts collapsed on upgrade; the repeat emails to the lab mail catcher stopped. | Pass |
| Attribution | `tests/test_attribution.py`: NOTICE credit line and Apache 2.0 section 4(d) text, README "Name & logo use", /about "Original project" link, LICENSE and NOTICE in both release builders. | Pass |
| Business navigation | `tests/test_nav_business.py`, `tests/e2e_nav.py`, `tests/e2e_ui_redesign_browser.py`: sections, sub-headings, alphabetical order, Vendors & cases in Service Desk and the Finance hub tabs, workspace renamed Business. | Pass |
| CIS Benchmark import formats | `tests/test_cis_structured.py` with synthetic fixtures: XCCDF, cis-bench CSV / JSON / YAML, NIST 800-53 and ATT&CK references. **Note:** the cis-bench field names were built from its public documentation and have not been verified against a real cis-bench export. MMIT bundles and fetches no CIS content. | Pass (synthetic) |
| CSRF | Every browser-session mutation needs the token; machine endpoints are exempt by exact path. `tests/test_api_csrf.py` walks every route; `tests/e2e_csrf_smoke.py`. | Pass |
| Installers (standalone Linux, custom port 18137, fresh install, login page, health, first-admin, 102-page crawl, uninstall) | Rocky Linux 9.9 and 10.3 (SELinux enforcing), Ubuntu 24.04 | Pass on all three; service runs as `mmit`; nothing left behind |
| Installer (container, custom port 18138) | Docker 29 on Ubuntu 24.04; rootless Podman 5.8 on Rocky Linux 9.9; rootless Podman 6.1 on Rocky Linux 10.3 | Pass on all three; container user uid 999; container, image and volume removed |
| Installer (Windows) | `install-windows.ps1` on Windows Server 2025, port 18080, own folder and task name; runs as LocalService; clean uninstall | Pass |
| LDAP login hardening | `tests/test_ldap_no_takeover.py` (stubbed directory): a directory login never changes or signs in as a local or SSO account; new and existing LDAP accounts still work. | Pass |
| Load test | `tests/load_seed.py` + `tests/load_test.py` (isolated data folder). 95th percentile at 1x volume: Ctrl-K 0.12 s, NOC 0.07 s, QBR 0.10 s, ISO evidence 0.16 s, tickets 0.06 s, assets 0.33 s, alerts 0.18 s, audit verify 0.20 s (50k rows). At 3x: assets 0.68 s (4.4 MB page, so server-side paging is planned for the next beta), NOC 0.21 s, audit verify 0.51 s (150k rows). | All under 1 s |
| Upgrade paths | In-place upgrade of seeded data from 0.35.0-beta.1, 0.35.0-beta.3 and 0.36.0-beta.1: migrations run twice, HR encryption intact, backup / restore round trip, audit chain valid. Live test instance upgraded three times with the signed offline package, each time after a backup. | Pass |
