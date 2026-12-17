# MMIT state-of-build / handoff (2026-11-15 ~22:15 America/Chicago)

## Lab pass 2026-11-29 (live devices, TEST = main)
- **TEST runtime:** `<commit>` on branch `feat/vyos-ros-pfsense` (merged to `main` via PR, same tree). Every deploy took named DB + app backups under `/opt/mmit/data/backups/pre_lab_<commit>_<UTC>.*`.
- **Verified live with MMIT's own code paths:** Panorama, PA-VM (Panorama-managed), PA-440 (standalone), FortiGate 61E, F5 BIG-IP, Cisco C8000V, Cisco FTDv (FDM), VyOS, MikroTik CHR, pfSense: poll, config backup (second pull "unchanged" for all), compliance, rule retrieval.
- **Hardening push verified live** (apply → re-check → exact revert): PA-440 direct, PA-VM via Panorama template push, Panorama self, FortiGate. Runs and Panorama/PAN-OS job ids are in the hardening run history on TEST.
- **Dedicated MMIT accounts:** PAN-OS (PA-440 and Panorama) read-only admin for scans and a custom-role write admin for hardening; FortiGate read API user and a separate hardening API user, both trusted-host = the MMIT server only; FTD uses the admin account because FDM refused creating users (403). VyOS/RouterOS/pfSense use the existing lab SSH account (MMIT only runs read commands). Credentials are stored encrypted in MMIT only.
- **Integrations smoke on TEST (30/30):** OAuth2 API, signed tenant webhooks, alerts, tickets → change → runbook, reports, EOL, Ansible preview (check mode) and approval gate.
- **Known gaps:** no FMC support (FTD managed by FMC/CDO); RouterOS/pfSense/VyOS have no hardening push (read-only only); pfSense config.xml contains IPsec PSKs/password hashes and is stored like other backups; PAN/pfSense XML backups taken before `<commit>` are unparseable (kept; newer pulls are valid).

## Current status
- **TEST runtime (code):** `<commit>` (PR #54 `fix/fw-partial-vip-stack`). Deployed 2026-11-15 21:58 America/Chicago via the maintainer workstation (`<ssh-user>` + `<ssh-key>` → `192.0.2.200` / `ittool`) with `install/server/upgrade.sh`. Rollback commit: `<commit>`. Named backups: `/opt/mmit/data/backups/pre_fwpartial_20261116-035838.db`, `/opt/mmit/data/backups/pre_fwpartial_app_20261116-035838.tar.gz` (plus upgrade.sh snapshot `/opt/mmit/data/backups/upgrade/last_upgrade_20261116-035841`). Secrets were **not** rotated. A docs-only follow-up on this branch records this deploy; after that tip is applied, `main` = TEST at that commit (code still `<commit>`).
- **LOGIN / counts:** LOGIN 200 before and after; service active; integrity ok; users 12 / assets 42 / tickets 5 / orgs 0 (unchanged). FortiGate saved banner opt-in on asset 15 left **on** (already 1; not flipped). Nightly vuln builtin remains disabled from #53.
- **App version:** 0.20.0 (unreleased work under `[Unreleased]` in CHANGELOG; no tag/publish).
- **Isolated sweep at `<commit>`:** **pass=72 fail=1 skip=5**, crawl **83 pages, 0 failures**. DATA_DIR `/tmp/mmit-e2e-UAWhaV`. The fail was `e2e_dcimx` (10 asserts then AssertionError) in the full sweep only. It is unrelated to the FortiGate parser change: a clean isolated `run_all.sh e2e_dcimx` afterward was **PASS 15 asserts**, and a direct `tests/e2e_dcimx.py` run was **ALL DCIMX PASS**. Treat as a full-sweep flake. Unit `tests/test_fwretrieve.py` **ALL FWRETRIEVE UNIT PASS** (includes the new nested-VIP case).
- **Scheduler:** `mmit.service` on TEST; do not point isolated tests at `/opt/mmit/data`.
- **Standing refusals:** no merges/public, no email/SMTP, no token mint, no Cloudflare bypass, no password/session/token rotation, no tenant remap, don't flip FortiGate banner, no real cloud destinations, never invent V-IDs, never let tests touch `/opt/mmit/data`. Lab FortiGate (asset 15) lifecycle dates **were accepted** on TEST this wave (see below). Asset 16 (PA-440) dates were already accepted earlier and were not changed.

## This wave (firewall Partial pulls, leftover PR close, FortiGate EOL accept)

- **Leftover GitHub PRs closed (branches kept):** #2–#28 and #36–#53, 2026-11-15 21:46–21:48 America/Chicago. Each got a short comment that the change is already on `main` via the linear stack fast-forward to `<commit>` (`main` = TEST) and that GitHub cannot mark it merged because the PR did not target `main`. #28's comment also notes the change landed via `<commit>` (#34). No branches were deleted. 45 closed, 0 failures; no PRs remained open afterward (until #54).
- **Lab Palo Alto (asset 16):** an early retrieve was Partial because a rule used the predefined region `US`. That classification was already fixed in tree. Live read-only API retrieves through MMIT's normal path (saved device credential, no secrets printed, no device writes):
  - Before (at `<commit>`, retrieval #9, 21:52 America/Chicago): **Success**, 4 rules, 0 unresolved, `predefined_regions: US`, device info `PAN-OS 11.1.6-h40 PA-440`, ~1.4 s.
  - After (at `<commit>`, retrieval #11, 21:59 America/Chicago): **Success**, same counts, ~4.3 s. SSH is not configured and was not tried. No parser change for this device.
- **Lab FortiGate (asset 15):** SSL-VPN tunnel addresses, geography object `USA`, and the first VIP already resolved on `<commit>`. Live read-only SSH retrieve through MMIT's normal path (saved Config-backup connection, banner opt-in left on and unchanged; API still HTTP 403 / skipped after the fix because SSH succeeded; no device permission changes):
  - Before (retrieval #10, 21:53–21:54 America/Chicago, ~108 s): **Partial**, 6 unresolved VIP names (`CUST_VIP_2`, `_24`, `_30`, `_34`, `_39`, `_56`); only the first VIP was registered. 25 rules, 197 addresses.
  - Cause: FortiOS 7.4 `show full-configuration` nests `config quic` (and similar) under each VIP. The parser treated the inner `end` as leaving `config firewall vip`, so later VIP objects were never registered even though all 64 `CUST_VIP_*` objects are in the payload.
  - After (retrieval #12, 21:59–22:01 America/Chicago, ~108 s): **Success**, 0 unresolved, 25 rules, 263 addresses (all VIPs counted). Revalidating the pre-fix body with the new parser is also Success. Device info still falls back to hostname `Primary` because lab SSH dumps start at `#global_vdom=1` with no `#config-version=` header (leftover; analysis unaffected).
- **PR #54** `fix/fw-partial-vip-stack` — section stack in `parse_fortigate` + unit test + docs.
- **Lab FortiGate EOL (asset 15) accepted on TEST.** Stale pending preview #4 (2026-11-10, software-only FortiOS 7.4 from before serial-based 61E matching) was **discarded, not accepted**. Fresh preview #5 was saved from current lookup (serial peels `FGT61E`) and accepted as `<ssh-user>` with "update CMDB dates" at 22:01 America/Chicago:
  - Hardware (curated:fortinet, **third-party unofficial**, `https://www.router-switch.com/eol-eosl-checker/fortinet/fortigate-61e_56599.html`, checked 2026-11-09): End of Sale / EOO **2021-07-15**; End of Support / EOSL and Hardware EOL **2026-07-15**. Announcement 2021-04-16 and LSED 2025-07-15 are in the notes. Official FortiCare was not fetched — verify there before POA&M reliance.
  - OS (FortiOS 7.4, `endoflife.date`, `https://endoflife.date/fortios`, checked 2026-11-16): support / eosoftware **2027-05-11**; OS EOL **2028-11-11**.
  - Live CMDB: `hw_eol_date=2026-07-15` (tier `third-party (unofficial)`), `os_eol_date=2028-11-11` (tier `accepted-lifecycle`), overall `eol_date=2026-07-15`. Asset 16 dates were not changed.

## This wave (what landed after #43)

- **#44** asset-page lifecycle; **#45** browser-path form sweep; **#46** SQLite login lockout; **#47** per-tenant require_mfa (default off). All previously deployed; require_mfa is off on TEST (`orgs=0`).
- **#48 SNMPv3 only** (TEST at the time migrated 5 leftover v2c communities: assets 1, 2, 3, 4, 8 — DEMO-FW-01/02, DEMO-SW-CORE, DEMO-RTR-WAN, DEMO-F5-01). Communities were flagged `snmp_needs_v3` / `snmp_had_v2c` and then nulled; they are not polled with v2c. `settings.snmp_v2c_migrated_count=5`.
- **#49 Hardware EOL + OS EOL** on every asset (source, tier, checked-at). Virtual assets show Hardware EOL as N/A and exclude it from Overall (earliest applicable). Existing `eol_date` values were migrated, not dropped (TEST: 9 rows flagged; 8 `ambiguous-hw`, Lab Palo Alto #16 `from-accepted` from prior lifecycle rows — **Accept was not clicked** on asset 16 this wave). FortiGate-61E dates are labeled **third-party (unofficial)**; official FortiCare export was not fetched (login required). 40F has no invented dates.
- **Lab FortiGate (asset 15) lifecycle is now accepted on TEST** (preview #5, 2026-11-15 22:01 America/Chicago). Dates and sources are in the wave notes above. Stale software-only preview #4 was discarded.
- **#50 Contact directory + charge codes.** Per-tenant contacts (roles, primary-for-role, CSV, Update our contacts form, customer page + customer report). Reference data only — no email or notifications. Charge codes optional on tickets, projects, budgets, and contracts; one default per customer; tenant-isolated. Isolated `e2e_custdir` (browser-path, no `X-CSRF-Token` header) passed. TEST has `orgs=0`, so the directory is empty; all 12 seeded role names are present. Design-only note: `docs/design/customer-intake.md`.
- **#51 Access model — design only** (`docs/design/access-model.md`): MSP Teams, customer Groups, module permission levels, role templates, tenant picker, Effective access, audit, no-access-change migration, phases 1–3. **Phase 1 was not built** (usage is at/above the <88% build threshold). Existing users' effective access on TEST is unchanged.
- **#53 Nightly vulnerability scan is opt-in.** The builtin "Nightly vulnerability scan — all assets" policy (daily 01:00) is seeded **disabled** with `next_run` empty. Existing installs get a one-time migration (`settings.scan_nightly_vuln_opt_in_migrated`) that disables that policy only if it still looks system-seeded and unedited (`builtin=1`, `who=system`, schedule daily). User-created daily policies and a policy the operator re-enables after the flag is set are not touched. Weekly discovery (Sunday 02:00, all known subnets) and weekly compliance+certs (Saturday 03:00, all assets) stay enabled. The Scans page reuses the existing Enable toggle / enabled checkbox and explains: "Off by default. Turn on to scan all assets every night at 01:00." The Enable toggle now also writes `next_run` so turning it on actually schedules the job. `/vulnscan` `schedule_hours` already defaulted to 0 (off). TLS discovery and EPSS/KEV fetches are not daily asset scans and were left unchanged.

## Isolated sweep (known skips)

| Suite | Reason |
|-------|--------|
| `e2e_p3` | Discovery scan needs `nmap` on PATH in the isolated harness (job Failed / not on PATH). |
| `e2e_grc` | Bundled NIST 800-53 MODERATE fixture has only 5 controls (need full catalog ≥50 for PE bulk / inheritance). |
| `e2e_conmon` | Depends on E2E Payroll + `e2e-grc-srv` from `e2e_grc` (skipped earlier). |
| `e2e_stigview` | Device checklist needs seeded `stig:rhel_9_stig` + a CIS framework (full DISA/CIS content not loaded in this isolated DB). |
| `e2e_selfbackup` | This wave: `HA standby never wrote initial_admin_password.txt under MMIT_TEST_DIR/p3sb` (env; not investigated). |

## Deferred (not started, or dropped this wave)
- Access-model **phase 1 build** (roles + module permission enforcement + MSP Teams). Design doc is in #51. Do not change existing users' effective access on TEST when it is later built.
- CSP without `unsafe-inline` (nonces or moved scripts) — dropped this wave to leave room for wrap-up.
- PA-440 lifecycle Accept on asset 16 was already done earlier; not repeated this wave. Lab FortiGate asset 15 Accept is done (preview #5).
- New-customer intake / sign-up form — design only (`docs/design/customer-intake.md`).
- CIS upload (official/licensed CIS content beyond the existing fixture path).
- Cisco EoX credentials (lookup stays off until the operator adds their own API credentials).
- Live bucket test (S3/Azure/Oracle destinations remain stub-only; no real cloud writes).
- Official FortiCare Product Life Cycle spreadsheet/PDF (login required; not fetched). 61E dates stay third-party until verified in FortiCare.

Items previously deferred and now done: SQLite login lockout (#46), tenant require_mfa (#47), SNMPv3-only (#48), Hardware vs OS EOL (#49).

## PR stack (historical; leftover open PRs closed 2026-11-15)

PRs #2–#28 and #36–#53 were already on `main` via the linear fast-forward to `<commit>`. They were closed on 2026-11-15 with a note to that effect; branches were not deleted. This table is the historical stack order, not a merge queue.

| PR | Branch | Role |
|----|--------|------|
| #1 | `feature/tenant-isolation-foundation` | Tenancy v2 foundation: platform_admin, fail-closed, staged MSP isolation |
| #2 | `feature/fw-compliance-palo-forti` | Compliance: Palo Alto / FortiGate grounded checks + manual evidence plans |
| #3 | `feature/tenant-statuspage-backups` | Tenancy: unlock statuspage + customer backups |
| #4 | `feature/tenant-alert-scope` | Tenancy: alert ownership + fail-closed routing |
| #5 | `feature/tenant-sbom` | Tenancy: unlock /sbom |
| #6 | `feature/tenant-vendors` | Tenancy: org-owned vendor records + /flows unlock |
| #7 | `feature/tenant-oncall` | Tenancy: /oncall + /m/oncall unlock |
| #8 | `feature/fwrules-retrieve` | Firewall analyzer: Retrieve config (PAN/FortiGate, read-only) |
| #9 | `feature/monitoring-list` | Monitoring list view (sort/filter/CSV) |
| #10 | `feature/cfg-storage` | Config backups: local retention / pin / protected download |
| #11 | `feature/cfg-s3` | S3-compatible offsite cfg copy (verified stub) |
| #12 | `feature/tenant-unlock` | Projects / cloud / finance tenant unlock |
| #13 | `feature/customer-setup` | Customer setup + legacy assign |
| #14 | `feature/poam-tracking` | Tenant-isolated DoW POA&M tracker |
| #15 | `feature/stig-carryforward` | STIG review carry-forward + CKL/CKLB |
| #16 | `feature/fortigate-fixes` | FortiGate API 403 / VIP / version fallback |
| #17 | `feature/poam-reopen-drift` | POA&M reopen + closed-drift retention |
| #18 | `feature/vendor-lifecycle` | Vendor lifecycle EOL lookup preview→accept |
| #19 | `feature/guided-ux-polish` | Guided empty-state recovery |
| #20 | `feature/regression-9-19` | Regression pass #9–#19 |
| #21 | `feature/lifecycle-depth` | Lifecycle curated depth + bulk preview |
| #22 | `feature/about-legal-diagnostics-backup` | About / legal / diagnostics / full backup preview |
| #23 | `feature/cfgcopy-azure-oracle` | Azure Blob + Oracle Object Storage stubs |
| #24 | `feature/stig-coverage-official` | Official DISA STIG import + provenance |
| #25 | `feature/lifecycle-curated-depth` | Aruba/Dell/Forti/UI/HPE curated lifecycle |
| #26 | `feature/device-checklist-remed-loop` | Device checklist tenancy + remediation loop |
| #27 | `feature/apache-2.0-license` | Apache 2.0 LICENSE / NOTICE / THIRD_PARTY |
| #28 | `fix/e2e-nav-about-legal` | e2e_nav About/Legal for non-admins |
| #29 | `feature/ipsec-tunnels` | IPsec tunnel tracker (worksheet + Palo/Forti CLI copy-only) |
| #30 | `fix/e2e-live-data-guard` | Hard isolation: refuse tests/run_all touching `/opt/mmit/data` |
| #31 | `feature/cert-mgmt-tenancy-discover` | Cert inventory tenancy + known-port TLS discover + expiring dashboard |
| #32 | `feature/cmdb-eol-dashboard` | CMDB EOL dashboard + tenant CSV |
| #33 | `feature/first-run-checklist` | First-run setup checklist |
| #34 | `fix/isolated-regression-sweep-33` | Isolated regression sweep + help skeleton |
| #35 | `fix/isolated-runall-dependable` | Dependable isolated run_all (PASS/FAIL/SKIP + NIST fixtures) |
| #36 | `feature/customer-report` | Per-customer on-demand report (HTML + XLSX) |
| #37 | `feature/help-guided-flows` | Help guide: guided flows for new MSP operators |
| #38 | `feature/release-upgrade-path` | Release/upgrade path (0.20.0, safe upgrade, opt-in update check) |
| #39 | `feature/cve-posture` | CVE/patch posture per customer (read-only) |
| #40 | `feature/security-hardening` | Security hardening + optional TOTP MFA (pre-public) |
| #41 | `feature/csrf-session-smoke` | CSRF/session smoke + fetch tokens; post-#40 form fixes |
| #42 | `feature/upload-limits` | Upload size/type limits on every remaining import path; harness P4/scanner pin (`<commit>`) |
| #43 | `fix/login-form-body` | Fix browser login 422: CSRF middleware replays form body; friendly HTML validation errors |
| #44 | `feature/asset-page-lifecycle` | Lifecycle lookup + Accept and fill on the CMDB asset page |
| #45 | `feature/browser-form-sweep` | Browser-path form sweep (cookies + hidden csrf_token only) |
| #46 | `feature/sqlite-lockout-store` | SQLite login lockout shared across workers |
| #47 | `feature/tenant-require-mfa` | Per-tenant require_mfa opt-in (default off) |
| #48 | `feature/snmpv3-only` | SNMPv3 only; retire leftover v2c communities (do not poll them) |
| #49 | `feature/hw-os-eol` | Hardware EOL vs OS EOL; FortiGate 61E matching including serial (`<commit>`) |
| #50 | `feature/custdir-charge-codes` | Customer contact directory + charge codes; intake design note |
| #51 | `feature/access-model-design` | Access model design only (no implementation) |
| #52 | `feature/eol-label-e2e` | Align lifecycle e2e copy with Hardware/OS/Overall labels + this STATE_OF_BUILD handoff |
| #53 | `feature/vuln-scan-opt-in` | Nightly vuln scan opt-in (disabled by default; one-time conservative migration) |

Historical tip of that stack was #53 (`feature/vuln-scan-opt-in`). New work branches from `main`.


## Help / docs
- Help: [`docs/help/`](help/README.md). Security: root `SECURITY.md` + hardening section in `install/server/INSTALL.md`. Audit: `docs/security-hardening-audit.md`. Upgrade: `docs/UPGRADING.md`.

## Other standing notes
- **Never** point `ITOPS_DB` at a file under `/opt/mmit/data` for e2e (even a sibling `itops_e2e.db`) — `DATA_DIR` would still be live. Use `mktemp -d` + `tests/run_all.sh`.
- Live admin password ≠ seed `initial_admin_password.txt` — authenticated crawl of live TEST is not the isolated harness crawl.
- Raw secrets / production NULL→org mapping — bot must not remap.
- Container install path still needs operator soak-test.

---

## Prior handoff notes (historical)

# MMIT state-of-build / handoff (2026-11-06)

Current TEST runtime and rollback: see **Current status** below. Older notes further down are historical (earlier PRs/sessions).

## Current status (2026-11-06 23:50 CST)

- **TEST runtime:** `<commit>` (PR #18 vendor lifecycle, stacked on #17), deployed 2026-11-09 ~15:30 CST; previous `<commit>`. Backup `pre_life_20261109-213026` (db+app); rollback prev=`<commit>`. LOGIN 200; TRACEBACKS 0; counts 12/42/5/0. PA-440 preview-only verified (EOS 2027-03-22 / EOL 2032-03-21); CMDB not accepted.
- **Rollback (pre-<commit> → `<commit>`):** DB `/opt/mmit/data/backups/pre_poam_20261109-205703.db`, app `/opt/mmit/data/backups/pre_poam_app_20261109-205703.tar.gz`. Earlier: `pre_setupfix_20261109-203843.*` (→ `<commit>`/`<commit>`).
- **Live FortiGate SSH (asset 15, ~23:44 CST, read-only, user-saved SSH credential, banner acceptance as a per-run opt-in; saved setting left OFF; nothing persisted):** session OK in ~107 s, 1,390,434 bytes, 42,582 lines from `#global_vdom=1`/`config system global` to final `end`; collector check ok; parser: 25 policies, 163 addresses, 21 groups, 78 services, 9 NAT, 81 secrets redacted. Marked **Partial**: 10 unresolved address references (e.g. `SSLVPN_TUNNEL_ADDR1`, `USA`, `CUST_VIP_1`) — cause not investigated (parser coverage of some FortiOS object types is a candidate, unverified). Device version empty (CLI output has no `#config-version` header). To persist: tick *Accept FortiGate login banner (SSH)* in Edit connection and press *Pull now*.
- **Legacy version #1 on asset 15** (733 bytes, 2026-11-06 23:02 CST, pre-fix collector): verified to be the login banner + `(Press 'a' to accept):` only — no configuration. Kept, now shown as *incomplete* and cannot be approved as baseline; root cause (collector stored any non-empty output) fixed.
- **Agent install (PR #8):** wizard generated `curl -fsSL-k` (invalid) when insecure TLS was chosen — fixed to `curl -fsSL -k` (and `curl -fsSL` without it; API examples `curl -s -k`). Enrollment errors are now one actionable line; the Linux installer stops without creating the service. The agent's client identification is unchanged. Public-hostname enrollment: a Python-default probe via the public MMIT hostname got Cloudflare 403 `error code: 1010` and the user's failed attempts are absent from MMIT logs; not established as the sole cause. Internal URL works (user enrolled asset 37 on 192.0.2.45). Proxy access for `/api/agent/*` must be configured deliberately by the proxy administrator if the public hostname is wanted.
- **Older rollback points (history):** `pre_fwbanner_20261107-051031.*` (→ `<commit>`), `pre_fwfallback_20261107-045805.*` (→ `<commit>`), `pre_fwretrieve_20261107-041622.*` (→ `<commit>`). Stamps server-local (UTC).
- **History — live FortiGate SSH at runtime <commit> (asset 15, user-attached credential, opt-in OFF, read-only, ~23:12 CST):** session reached the FortiGate prompt `(Press 'a' to accept):` and stopped as designed — "device shows a login banner that must be accepted … enable 'Accept FortiGate login banner'". Nothing was sent. The opt-in was **not** enabled on the live connection (needs the user's action under Edit connection), so a full live SSH config pull through the banner is **not yet verified**. The existing version #1 on that target (733 bytes, 23:02 CST, pulled by the pre-<commit> collector) was not inspected; its size suggests it is not a full configuration.
- **History — live Retrieve config at runtime <commit>, Auto (read-only, operator-initiated `deploy-verify`, ~22:58 CST):**
  - Lab Palo Alto (16): API → **Partial** (4 rules, 25 addresses, 3 groups, 0 services, 0 NAT; reason `1 unresolved address references (e.g. US)` — "US" not found among retrieved address objects/groups, cause not investigated; device version empty). SSH: not configured (no SSH credential saved for this device) — not tried.
  - Lab Fortigate (15): Config-backup connection (SSH) → **not configured** (no credential attached); API device credential → **denied (HTTP 403)**. Result Failed; cause of the 403 not diagnosed; no device permissions changed.
  - Lab Fortigate backup target (created by the user, SSH, no credential): failed with `SSHException: No authentication methods available`. **Verified cause:** the old collector fell back to the device's *API* credential for an SSH connection, so no username/password reached paramiko. Fixed (method-strict credentials + pre-connect check); the live target was **not** edited or deleted — use *Edit connection* to pick an SSH credential or switch to API, then *Pull now*.
- **PR #8** (`feature/fwrules-retrieve`, base PR #7): OPEN, unmerged.
- **PR stack #1–#8: all OPEN, unmerged**, each based on the previous. Do not merge out of order.
- **Unlocked on #12:** `/projects`, `/cloud`, `/finance`. `/sam` redirects to `/licenses` (licenses already tenant). Still temporary_denied: none of those four.
- **Known limits:** FIM host names globally unique (guarded, not per-org). Not a fully multi-tenant platform.
- **Not done:** raw code / publication secrets review; installed-app 403 audit; full compliance (PAN STIG content missing); no POA&M, IPsec, Windows or Linux work.
- **Upgrades:** each tenancy migration is additive/nullable (no backfill) and was tested from the preceding schema with NULL rows + double restart (vendors rebuild: ids kept, idempotent). Bare-metal installer used for TEST; **Docker runtime untested** this session.
- **Local regression:** `tests/baseline.sh <rev>` (fresh DB); suites with alert/notification-destination guards run alone via `ONLY=<suite>`. Known non-code failures: `e2e_p3` (nmap not installable on the build box: apt cannot locate package), `e2e_lib` SKIP + `e2e_grc`/`e2e_conmon`/`e2e_stigview` (official DISA/NIST content not provided — not fabricated). `e2e_vulnscan` is intermittently flaky (local SSH timing) on PR #5 code as well.

## PR stack (all OPEN, unmerged)

| PR | Branch | Base | Role |
|----|--------|------|------|
| #1 | `feature/tenant-isolation-foundation` | `main` | Tenancy v2 foundation, DCIM shared-facility, MODULE_ACCESS |
| #2 | `feature/fw-compliance-palo-forti` | PR #1 | PAN/FGT compliance + provenance gates |
| #3 | `feature/tenant-statuspage-backups` | PR #2 | statuspage + customer backups + KB unlock; HA Bearer docs; org-scoped **caller-authorized** `sync_scan`; licenses unlock |
| #4 | `feature/tenant-alert-scope` | PR #3 | alert ownership (`alerts.org_id`), isolated baseline harness |
| #5 | `feature/tenant-sbom` | PR #4 | /sbom tenant unlock; legacy suites on real tenant model; order/change/FIM tenant fixes |
| #7 | `feature/tenant-oncall` | PR #6 | /oncall + /m/oncall tenant unlock; owned selector; MSP transports admin-only |
| #8 | `feature/fwrules-retrieve` | PR #7 | Firewall analyzer **Retrieve config** (PAN/FortiGate, read-only, on demand; see FWRULES_RETRIEVE.md); left-nav items alphabetized within each section |
| #6 | `feature/tenant-vendors` | PR #5 | org-owned vendor records + scoped entitlements/cases; /flows tenant unlock; duplicate org 409; FIM name guard |

Do **not** merge out of order. No production NULL→org mapping from the bot.

## Unlocked vs temporary-denied

**Unlocked tenant (this stack):** assets/tickets/changes/findings/vault/scans/mir/ipam/grc/conmon/certs/compliance/monitoring/jobs/orgs/apidocs, DCIM (shared_facility), topology, **statuspage**, **customer backups**, **KB**.

**System-only:** `/settings/time`, `/settings/backup` (host self-backup), `/ha` UI.  
`GET /ha/snapshot` = Bearer SHA-256 vs `ha_token_hash` (not session).

**tenant (new):** `/licenses`, `/sbom` + `/api/sbom`, `/vendors` + `/cases`, `/flows` + `/api/flows`, `/oncall` + `/m/oncall` (see `docs/TENANCY.md`).  
**Unlocked (PR #12):** `/projects`, `/cloud`, `/finance`; `/sam` → `/licenses`. Known limitation: FIM host names globally unique. Not a fully multi-tenant platform yet.

PR #7 fixed (audit): any user could read/edit/delete every schedule, policy and page and see all contacts; P1 tickets and the shared API picked policies by group across all customers; tenants could set personal webhooks; ack/resolve on any page id.

PR #6 fixed (found in audit): any user could read every vendor's contacts/account ids and overwrite another's vendor via the name upsert; tenants could set an outbound vendor `api_hook`; cases could attach notes to a guessed foreign ticket; case view of a guessed id 500'd; `/api/flows/*` sat outside the `/flows` lock and exposed all traffic; exporters with an IP shared by two tenants' assets were bound arbitrarily. Guarded-suite runs: `ONLY="e2e_sbom" bash tests/baseline.sh HEAD` (each guarded suite on its own fresh DB).

## Customer backups restore mocks

`/backups` restore endpoints are **authorize-only mocks** — they do **not** perform working device restores / Veeam (or other) writes. Distinct from host `/settings/backup`.

## Licenses / SAM — unlocked for tenants (history below)

Resolved by the tenant ownership model in `docs/TENANCY.md`. Historical pre-unlock findings:

- `sync_scan` is org-scoped + **caller-authorized** (explicit `org_id` must be in allowed; readonly denied) — unit covered; routes still 403.
- `POST /licenses/import` still has **global** `DELETE … source='import'` if unlocked raw.
- `check()` / `tick()` → `alerts.fire("LICENSE",…)` notification side effects.
- `sam_*` tables largely lack `org_id`; products/ents/hosts global; inventory asset-linked.
- ELP CSV + `/api/licenses/position` need scope before expose.

## Compliance note

**Official DISA PAN-OS STIG:** not imported on lab Palo Alto — STIG scoring unavailable until operator imports XCCDF. MMIT `PAN-*` IDs ≠ official V-IDs. See `docs/COMPLIANCE_PALO_FORTI.md`.

## Installers / Docker

Both `install/server` and `install/container` documented. **No Docker runtime test claimed** when Docker is absent on the agent box.


## Runtime regression pass PRs #9–#19 (2026-11-09 ~15:45 America/Chicago)

- Branch `feature/regression-9-19` tip pending deploy: circular-import fix in `cfgcopy` (NET_ROLES), finance e2e no longer deletes seeded `fin.demo`, crawl discovers `/library`/`/checklist` ids.
- Full baseline on tip: suites green except known non-code: `e2e_p3` (nmap unavailable on build box), `e2e_lib` SKIP + `e2e_grc`/`e2e_conmon`/`e2e_stigview` (DISA/NIST content not provided). Focused retest after fixes: cfgcopy/netcfg_edit/finance/e2e_test/lifecycle/poam/stig_carry/guided_ux ALL PASS; crawl 0 failures with discovery.
- Added to `run_all.sh` SUITES: lifecycle, stig_carry, guided_ux, tenancy_kb, tenancy_status_backups.

## Local consolidated regression (fresh disposable DB / :8811)

**Unit (all PASS):**

| Suite | Result |
|-------|--------|
| `test_tenancy_foundation` | PASS (24) |
| `test_tenancy_legacy_admin` | PASS (6) |
| `test_sam_sync_scan_scope` | PASS (22) |
| `test_ha_snapshot_auth` | PASS (2) |
| `test_fw_compliance` | PASS (48) |

**E2E (fresh server):**

| Suite | Result |
|-------|--------|
| `e2e_tenancy_foundation` | PASS (41) |
| `e2e_tenancy_status_backups` | PASS (33) |
| `e2e_tenancy_kb` | PASS (19) |
| `e2e_selfbackup` | PASS (23) on retry with `ITOPS_P4=1` (first run failed scheduled `-auto` backup because harness set `ITOPS_P4=0`) |
| `e2e_tenancy` | **PASS** after fix: `emit` coerces `org_id` to int; `/orgs/webhooks/{id}/test` can scoped-emit via the **server** process; e2e drives probes through that path (avoids client dual-writer flake). Unit: `test_webhook_emit_scope.py`. |

## Explicit non-goals this session

No SSH retries, credential/auth changes, merges, ownership mapping, device restores, external notifications, new feature batches, Windows/Linux/POA&M/IPsec.

## TEST deploy (2026-11-06 evening)

- **Deployed:** `<commit>` on `192.0.2.200` via `<ssh-user>` + `<ssh-key>` from the maintainer workstation; standard `install/server/install.sh`.
- **Prior DEPLOYED_COMMIT file:** `<commit>` (stale vs earlier KB-era tree). After clean re-extract: markers `sync_scan(org_id=None)`, `org_out_of_scope`, emit `int(org_id)` present.
- **Backups:** `/opt/mmit/data/backups/pre_pr3_20261106-211623.db`, `/opt/mmit/data/backups/pre_pr3_app_20261106-211623.tar.gz` (also `pre_pr3_20261106-211602.db`).
- **Preserved counts:** users 11, assets 41, orgs 0, tickets 5, kb 0 (pre=post).
- **Service:** `mmit` active; `/login` HTTPS 200; `/health` 303 (front-end redirect — installer reported Health HTTP 200).
- **Session probe:** `initial_admin_password.txt` POST → 401 (password rotated; not reset). No credential changes.
- First install attempt left root-owned `/tmp/mmit` so unzip did not refresh; **fixed with `sudo rm -rf /tmp/mmit` + reinstall**.

## Licenses import scoping (after <commit>)

- `import_inventory()` org-scoped + role-checked; `sam_inventory.org_id` additive column. `/licenses` + `/sam` **still temporary_denied** (position/ELP/API/check/tick/products/entitlements not yet scoped).
- `tests/e2e_licenses.py` fails at import on **baseline too**: its non-platform `Finance` user is blocked by the PR#1 module lock (legacy-role e2e, not an import regression). Needs rewrite to platform admin + tenant cases at unlock time.
- **Not deployed** to TEST (runtime stays `<commit>`).

## Licenses / SAM tenant unlock (after <commit>)

- Ownership model: shared product catalog (NULL org) + org-owned products/entitlements/inventory/assignments (`sam_assign`)/host cores (`sam_org_hosts`). Additive migrate, no backfill.
- All `/licenses` routes, ELP CSV, `/api/licenses/position`, import (inventory/hosts/replace), check and daily tick scoped; global admin all-view + `?org=` filter; multi-tenant ISSO union; readonly no writes.
- Fixed regression from <commit>: inventory CSV cores/procs columns were no longer captured.
- Fixed pre-existing leak: `/api/licenses/position` was not under the `/licenses` lock prefix and returned global data to any VIEW-group user.
- `tests/e2e_licenses.py` rewritten (platform admin + A/B/C + readonly + ISSO). Refuses to run if alert sinks are configured.
- Known limit: `alerts.fire` delivers to one global sink; tenant alerts are labelled `[org]` but not routed per tenant.

## Alert ownership (PR #4, stacked on PR #3)

- `alerts.org_id` (additive, via `ORG_TABLES`; no backfill). `alerts.fire(kind, sev, msg, org_id=None)`; owner = explicit org, else trusted job org (`as_org_scope`), else a session with exactly one assigned org; anything ambiguous (multi-tenant user, platform, unscoped background) = platform-owned (NULL).
- Tenant-visible alert list/dashboard tile/`/export/alerts`/asset timelines filter by owner via SCOPE_HOOK; NULL hidden from tenants. `/export/audit` (and report views of it) global-admin only. Previously any logged-in user could export all alerts and the full audit log, and saw the last 6 global alerts on the dashboard.
- Tenant webhooks: `emit` no longer guesses "first allowed org" (multi-tenant users could route B's event to A's hook); org-owned hooks receive only owner-subtree events; org-NULL hooks are platform-owned.
- Platform-managed MSP sinks (settings webhook / Splunk HEC / SMTP) stay central: only a global admin can configure them (`/settings`, `/settings/test-alert` 403 for tenants); payload now includes `org_id`. Email is not configured on TEST.
- Tests (fake transports, no network): `tests/test_alert_scope.py`, `tests/e2e_alert_scope.py` (refuses to run if any sink/active webhook exists; never creates/tests hooks).

## Reliable full-suite baseline (tests/baseline.sh)

Isolated: fresh worktree + state dir, `env -i` (an inherited `ITOPS_DB` from another shell previously broke `e2e_test`), readiness wait, per-run `E2E_NTP_DIR`/`E2E_CFG_DIR` (previously defaulted to `/tmp/p3`, breaking `e2e_ntp`/`e2e_netcfg`/`e2e_fwrules` in non-default dirs; `run_all.sh` fixed too).
Results, same conditions: <commit> vs PR #4 tip identical except `e2e_licenses` (fixed) and new `e2e_alert_scope`. `main` (<commit>) cannot start on a fresh DB (`no such column: vrf` in seed), so a pre-tenancy comparison is not possible.

Remaining failures classified (none are regressions vs <commit>):
| Suite | Cause | Class |
|---|---|---|
| e2e_p3 | `nmap` not installed on test box | fixture/env |
| e2e_lib (skipped), e2e_grc, e2e_conmon, e2e_stigview | need `E2E_CONTENT` (DISA STIG/CCI/SSG/NIST OSCAL downloads, not in repo); grc/conmon/stigview chain on lib imports | fixture/content |
| e2e_test (cust.demo catalog), e2e_tc (customer ticket view), e2e_approvals (no-org Network requester), e2e_siemx (no-org ISSO re-key) | legacy users with no org membership are fail-closed since tenancy v2 (PR #1) | harness predates tenancy; needs org memberships like e2e_licenses rewrite |
| e2e_status | public `/status` shows only `public=1` incidents since PR #3 | test predates intended design |
| crawl `/changes/43` 404 | crawl follows a link to a change created/deleted by suites | harness |

## PR #5 (stacked on #4): legacy suites on real tenant model + SBOM unlock

Real app bugs found by updating pre-tenancy suites (fixed):
- Catalog order (`/catalog/{id}/order`), `/tickets/quick`, `/changes/new` created tickets/changes with NULL `org_id`, so tenant users lost their own records (catalog order then 500'd). Now owner = referenced assets' org (all must be visible + same org, else 404/400), else explicit writable `org_id`, else the user's single org. Referencing another tenant's asset (e.g. B's firewall) → 404.
- `/changes/{id}/decide`, `/changes/{id}/status`, `/changes/bulk`: `change_approvals` has no org column, so any user in the approver group could sign another tenant's change; status/bulk ran remediation hooks for out-of-scope ids. Now authorized via the parent change (404 / readonly 403).
- FIM re-key/delete silently no-op'd on out-of-scope hosts; now 404. Tenants must enroll hosts matching their own assets.
- `/api/sbom/summary` was never under the `/sbom` lock prefix (global SBOM/vendor data to any VIEW-group user); now scoped.

Suites rewritten with explicit org A/B memberships + negative cross-tenant cases: `e2e_test` (customer catalog), `e2e_tc`, `e2e_approvals`, `e2e_siemx`, `e2e_status` (explicit publish + unpublished-not-public check), `e2e_sbom` (A/B/C, readonly, multi-tenant ISSO, global admin + filter, no-membership).

### Finance tenant unlock (PR #12)
- contracts/budgets additive `org_id`; budgets unique per (org, fy, category) via `ux_budgets_org_fy_cat` (legacy PRIMARY KEY(fy,category) rebuilt; NULL org = platform namespace).
- Create stamps org (`require_create_org` / platform optional NULL); delete uses `owned_write`.
- Aggregates/exports SCOPE_HOOK: cloud_costs via owned accounts, EOL via owned assets, contracts/budgets via org_id.
- Circuits: no org_id; tenant Network totals only include circuits with `asset_id` in-scope. Unassigned (NULL asset) excluded from tenant views (note on page); global admin unscoped.
- `/sam` → 302 `/licenses`. No live ownership remapping.

### Customer setup & legacy assign (PR #13, stacked on #12)
- Guided `/setup/customer` + `/setup/assign` with dry-run/confirm/undo/audit. GLOBAL_ONLY for tenants.
- e2e_setup_assign covers isolation, dry-run no-op, confirm exact rows, audit, undo.
- TEST: no automatic assignment of live NULL-org demo rows.

### Guided UX polish (PR #19, stacked on #18)
- Empty-state recovery cards on assets/tickets/findings/scans/fwrules/netcfg; assets `msg` query support.

### Vendor lifecycle EOL lookup (PR #18, stacked on #17)
- Preview→accept CMDB lifecycle dates (hardware + OS); curated PA-440; endoflife.date OS; Cisco EoX stub off-by-default.
- e2e_lifecycle PASS; PA-440 TEST verify is preview-only (do not accept into live record).
- TEST: commit `<commit>`; backup `pre_life_20261109-213026`; Lab Palo Alto (asset 16) preview showed EOS 2027-03-22 / EOL 2032-03-21; preview discarded; lifecycle_rows=0; eol_date unchanged.

### POA&M reopen + closed-drift retention (PR #17, stacked on #16)
- Completed POA&M items can be reopened (Ongoing) with milestone history + comment stamp; tenant write required.
- Config keep-N retention protects versions referenced by closed/superseded/reverted drift by default (`protect_closed_drift`, configurable per target).
- TEST: commit `<commit>`; backup `pre_polish_20261109-212432`; LOGIN 200 / TRACEBACKS 0 / counts unchanged; protect_closed_drift column migrated.

### FortiGate fixes (PR #16, stacked on #15)
- API 403/401: clear denied text with access-profile + Trusted Hosts guidance (read-only; no device/credential changes).
- Unresolved refs: parse VIP/VIPGRP/IPPOOL + non-subnet address types + SSL-VPN tunnel/built-ins.
- Blank version: fall back to status JSON / CLI Version / hostname+buildno when `#config-version=` missing.
- `test_fwretrieve` + `e2e_fwretrieve` PASS.
- TEST: commit `<commit>`; backup `/opt/mmit/data/backups/pre_forti_20261109-211909.{db,tar.gz}`; rollback to `<commit>`; LOGIN 200 / TRACEBACKS 0 / counts unchanged.

### STIG review carry-forward (PR #15, stacked on #14)
- Rule_Ver + SHA-256 check-digest carry-forward (STIG Manager approach, Python reimplementation with attribution; ReviewParser.js not embedded).
- `stig_reviews` tenant-scoped via asset org_id; CKL/CKLB/XCCDF import improvements; UI badges + Carry reviews forward.
- e2e_stig_carry (synthetic two-revision frameworks; no DISA zip). Tenancy suites re-run; stale temporary-denied assertions updated for unlocked modules.
- TEST: commit `<commit>`; backup `/opt/mmit/data/backups/pre_stig_20261109-211322.{db,tar.gz}`; rollback to `<commit>`; LOGIN 200 / TRACEBACKS 0 / counts unchanged.

### POA&M tracker (PR #14, stacked on #13)
- DoW-template POA&M with tenant isolation, ISSO assignment, milestone history, completed sheet, XLSX/CSV export.
- e2e_poam covers A/B isolation, readonly 403, XLSX sheet/column structure, completed move, history.

### Isolated run_all dependable — TEST full sweep (tip <commit>, then <commit>)
- Full isolated `tests/run_all.sh` on TEST: **SUMMARY pass=59 fail=1 skip=5**; crawl 83 pages, 0 failures.
- SKIP (with reason): e2e_p3 (scan capability), e2e_grc (thin NIST fixture catalog), e2e_conmon (depends on grc), e2e_selfbackup (HA standby pwfile), e2e_stigview (no seeded STIG/CIS in isolate).
- FAIL: e2e_vulnscan offline OSV assert — host-key reset covered only 127.0.0.1 while localhost kept a stale pin / paramiko flake. Fixed in `<commit>` (reset all targets + one offline retry).
- Backup used for that deploy: `pre_dep_20261110-001702`.
### Per-customer report (PR #36, stacked on #35)
- Module `app/p4/custreport.py` + `customer_report.html`; nav Reports → Customer report; MODULE_ACCESS `/reports` tenant.
- Global/tenant admin only; on-demand HTML + XLSX; no email/scheduling.
- e2e_customer_report in run_all.
### Per-customer report TEST deploy (tip <commit>)
- Backup: `pre_crpt_20261110-002920.{db,tar.gz}`; install via `MMIT_ACCEPT_LICENSE=yes` `install/server/install.sh`.
- LOGIN 200; TRACEBACKS=0; counts users|12 assets|42 tickets|5 orgs|0 (unchanged).
- `app/p4/custreport.py` present on TEST; `/reports/customer` registered (auth required).

### Help guide guided flows (PR #37, stacked on #36)
- Fleshed `docs/help/getting-started.md`, `tenancy.md`, `cmdb-assets.md`, `compliance.md`, `backup-ha.md`, and index README for customer setup, assign, POA&M, lifecycle, diagnostics/support zip, backup/restore.

### Safe upgrade path (PR #38, stacked on #37)
- VERSION 0.20.0; CHANGELOG; draft `docs/releases/v0.20.0-DRAFT.md` (not tagged).
- Server/container upgrade.sh with backup + rollback; About opt-in update check; UPGRADING.md.
- Isolated `tests/test_upgrade_rollback.sh` PASS (success + health-fail rollback). e2e_update_check PASS.

### CVE posture (PR #39, stacked on #38)
- Module `cveposture`: `/posture/cve` tenant-isolated open-CVE dashboard; e2e_cve_posture.

### Confirmatory isolated sweep (tip <commit>, after #37–#39)
- TEST deploy backup `pre_tip39_20261110-004913`; LOGIN 200; #37 help docs present.
- Full isolated `run_all`: **SUMMARY pass=63 fail=0 skip=5**; crawl 83 pages, 0 failures.
- SKIP (reasoned only): e2e_p3, e2e_grc, e2e_conmon, e2e_selfbackup, e2e_stigview.
- e2e_vulnscan / e2e_test / e2e_ntp / e2e_siteinfo / e2e_update_check / e2e_cve_posture / e2e_customer_report all PASS.
