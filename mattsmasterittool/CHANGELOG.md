# Changelog

All notable changes to Matt's Master IT Tool (MMIT) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## 0.39.0-beta.1 - 2026-12-14 (Public Beta)

- **Renewal & EOL reminders** (Operate > Renewal & EOL reminders, /reminders): one schedule engine for asset end of life, certificate expiry, contract renewals and license entitlement end dates. Default schedule: 365, 270 and 180 days; 120, 90, 60 and 30 days; weekly at 23, 16 and 9 days; daily for the last 7 days and on the day; then daily after the date has passed. Global administrators edit the days, the after-due mode (daily, weekly or off) and the digest hour per type, or reset to the defaults; every change is audit-logged with the before and after values.
  - **One digest, not a flood:** notices are non-urgent, so each customer gets one digest alert per day (at or after the digest hour) listing its new notices; urgent alerts (P1, device down, tunnel down) are unchanged and stay immediate.
  - **Never sent twice:** each milestone is recorded once (database-enforced), across scheduler ticks, restarts and multiple workers. A digest is claimed before it is raised and reconciled after a crash, so it is raised at most once. An item added late (for example 200 days out) gets the current milestone only, not every missed one. A renewed contract or re-dated asset starts a fresh series and its stale pending notice is dropped.
  - **Tenancy and access:** notices and digests belong to the item's customer; users see only their customers' items; the schedule editor and Check now are for global administrators; CSRF on every change.
  - While a type is on the schedule, its old once-a-day reminder alert (EOL, RENEWAL, LICENSE expiry) stays quiet. Certificates are off by default because the certificate monitor already raises tiered expiry alerts that close themselves on renewal; turn the type on to also list certificates in the digest.
  - Idempotent migration (ms_schedules, ms_notices, ms_digests); existing schedule edits are never overwritten.
- **Fixed: pfSense IPsec tunnel status.** The read-only check now runs `swanctl` through `/bin/sh` with its full path, so a pfSense account whose login shell is tcsh no longer hides a permission error. An empty or unreadable SA list is reported as **Unknown**, never as Down, so tunnel monitoring no longer raises a false tunnel-down alert; the message says when the pfSense sudo package is missing.
- **Testing:** see [docs/test-cases/release-0.39.0-beta.1.md](docs/test-cases/release-0.39.0-beta.1.md) (full unit + E2E run, installers on 7 platforms, live SNMPv3 polling and 95th percentile, live nginx sign-in throttle, live pfSense IPsec status, signed upgrade on the lab server).

## 0.38.0-beta.1 - 2026-12-13 (Public Beta)

- **Behaviour change: unmapped LDAP/SSO users are now denied by default.** A directory or SSO account whose groups map to no role template on Admin > Access & roles can no longer sign in (it used to land as a Customer-group user). To keep the old behaviour, map the groups or turn on the least-privilege portal default on Access & roles. Forgot-password requests now honour the sign-in lockouts and write fail2ban lines.
- **Sign-in security for internet-facing installs** (Settings > Sign-in security; details in docs/security/external-threat-review.md):
  - **Lockouts that scale:** failures are counted per address+account, per account (any address) and per address (any account), with exponential backoff up to a cap, admin unlock (audit-logged) and a Sign-in security page. Unknown names lock like real ones.
  - **No account enumeration:** one error message and equal timing for unknown names; a half-finished MFA sign-in opens nothing and expires after 5 minutes; TOTP guessing and code replay are blocked.
  - **Sessions:** new session id at every sign-in, server-side revocation at sign-out (and "sign out everywhere"), 12-hour absolute limit next to the 2-hour idle limit, both editable.
  - **Strict CSP with a per-request nonce:** no inline scripts, no inline event handlers (replaced with delegated data-* actions), still zero external hosts. New headers: COOP/CORP, `Cache-Control: no-store` on pages. API docs and openapi.json are administrator-only.
  - **Request limits:** sign-in and token bodies capped at 64 KiB; `Server` header removed; error pages no longer echo anything unescaped.
  - **Alerts without spam:** at most one brute-force alert per day plus one "successful sign-in right after a failure burst" alert per account per day.
  - **Optional:** administrator network allowlist (refuses a list that would lock you out) and "Require MFA for administrators".
  - **fail2ban:** one-line-per-event `auth.log` with a ready filter and jail in docs/security/fail2ban. nginx samples throttle `/login`.
  - **CSV exports** neutralise spreadsheet formulas (a name starting with = + - @ is stored as text).
  - **Fixed: unclosed database connections** (a long crawl of the app grew memory without limit); every connection is now closed after use.
  - **Docs:** docs/security/DEPLOYMENT-SECURITY.md (VPN, Cloudflare Access or TLS proxy; do not expose the login page directly).
- **Access model for MSPs and customers** (Admin > Access & roles): built-in role templates on the provider side (MSP) and the customer side, each with a scope (all customers, assigned customers, or own customer). Existing accounts are mapped once to the template that matches what they could already do. The server enforces the same rule the sidebar shows: a section that is hidden from your menu answers 403 with a friendly page.
- **Users & access** (Admin > Users & access): list, detail, disable / enable, reset MFA, clear a sign-in lockout, bulk assign a role, and one-time reset links sent by an administrator (no password in the email). Customer administrators manage only their own customer's customer-side accounts.
- **Password reset policy:** self-service "Forgot password?" is off by default and only ever applies to local accounts; it gives the same answer for every name and honours the sign-in lockouts. AD / SSO users get an administrator-set https link to their organization's own reset portal.
- **LDAP / Active Directory:** nested AD groups, group-to-role and group-to-customer mapping on Access & roles (DN or CN), TLS-validated LDAPS, and a directory login can never take over a local or SSO account. A denied directory or SSO sign-in also removes the access that directory had granted.
- **AD account management (write-back, optional):** OU-scoped LDAPS, per-customer permission, step-up confirmation and a full audit trail; see the admin guide.
- **SSO:** repeated SAML attributes are merged (group lists were cut to one value). Keycloak (including Keycloak federated to AD over LDAPS) is live-tested; Okta, Entra ID, Google, Ping and Duo are documented, not live-tested.
- **Fixed: access and customer-scope issues.** Several pages and actions now check the signed-in user's role and customer scope consistently on the server (data stays within the customers a user may see); forged return links in forms can no longer send a user to another site; tenant administrators can manage their own customer again, and a user who must set up MFA can always reach the MFA page.
- **Fixed:** the Edge / EOS lifecycle page returned an error on Windows installs (a Linux-only date format); a test now guards against it.
- **Testing:** see [docs/test-cases/release-0.38.0-beta.1.md](docs/test-cases/release-0.38.0-beta.1.md) (full unit + E2E run, installers on 7 platforms, AD and Keycloak live, OWASP ZAP rescan, strict-CSP browser crawl).

## 0.37.0-beta.1 - 2026-12-13 (Public Beta)

- **Fixed: repeat alert emails (RENEWAL, EOL and other scheduled checks).** On single-team installs, background alerts were saved with no owner and moved into the default organization a moment later, so the 1-hour duplicate check never matched and the same alert was recorded and emailed on every scheduler tick (about every 30 s). Alerts are now owned by the default organization when they are created, and the duplicate check treats an unowned alert as the same owner. A one-time, idempotent cleanup runs on upgrade: it collapses each run of identical open alerts into the earliest one, never removes alerts someone acknowledged, assigned, annotated or linked to a ticket/change, skips DEVICE_DOWN/RECOVERED, and writes one summary line to the audit log.
- **Less alert email:** non-urgent condition reminders (BUDGET_FORECAST, BUDGET_OVERRUN, CERT_WEAK, EOL, KEV, LICENSE, pam-rotation, RENEWAL) are now sent at most once per day per identical message; urgent kinds (P1, DEVICE_DOWN, IPSEC_TUNNEL_DOWN, ...) keep the 1-hour duplicate window. **Planned for the next beta:** an admin-editable milestone schedule for EOL and renewal alerts (quarterly from a year out, then 120/90/60/30 days, weekly, daily in the last week) with a daily past-EOL digest per recipient, and server-side paging for the asset list (the 3x-volume load test was 0.68 s at the 95th percentile, so it was left alone for this release).
- **Navigation: new Business section** (Capture & growth: Customer report, Proposals & pipeline; Finance: Capital budget, Cost showback (TBM), Finance, Procurement; Projects: Project templates, Projects). Reports is its own section, Hardware stockroom moved to Inventory > Assets, Projects left Service Desk, and the PM / Finance workspace is now called Business.
- **Security: hardened LDAP login fallback.** LDAP sign-in now only applies to accounts that are LDAP accounts; local and SSO accounts always keep their own sign-in method. Regression test: tests/test_ldap_no_takeover.py.
- **SECURITY.md:** supported line updated to 0.37.x (beta).
- **Sidebar sub-headings are easier to tell from items:** accent-colored label, a thin divider and more space between groups, with items indented on a faint guide line (WCAG AA contrast in light and dark).
- **Attribution:** NOTICE now carries "Copyright 2026 firehuge", the original-project credit and the Apache 2.0 section 4(d) requirement that forks keep it; README has a "Name & logo use" section (the license grants no trademark rights); /about links the original project.
- **Testing:** see [docs/test-cases/release-0.37.0-beta.1.md](docs/test-cases/release-0.37.0-beta.1.md) (CSRF, upgrade paths, load test, CIS import formats, installers per OS, Business navigation, alert fix).

- **CIS Benchmarks: bring your own, now with structured exports:**
  - **New guide on the Library upload card:** "How to get your CIS Benchmark files" (free CIS WorkBench account, download the PDF / Excel / XCCDF yourself, or run the open-source mitre/cis-bench tool yourself with your own login). Docs: docs/CIS-BENCHMARKS.md.
  - **Upload accepts cis-bench JSON and YAML** in addition to PDF, CSV / XLSX, XCCDF XML and ZIP. Recommendation number, title, Level 1 / 2, automated / manual, audit, remediation, rationale, impact, default value, CIS Controls, **NIST SP 800-53** and **MITRE ATT&CK** references map into the existing control fields (NIST column, discussion). cis-bench CSV columns are auto-mapped; XCCDF NIST / ATT&CK identifiers are kept. (`tests/test_cis_structured.py`, synthetic fixtures only)
  - **Supplier-terms rule:** MMIT never bundles or fetches licensed or login-gated content; the repo audit found none. PyYAML added for YAML import.
- **Test runner, CSRF and load test:** browser-session /api/* mutations now require the CSRF token (machine endpoints stay exempt by exact path); tests/test_all.sh runs pytest then the isolated E2E sweep strictly sequentially; tests/load_run.sh is the isolated load-test harness.
- **UI & navigation polish:**
  - **One POA&M home in the menu:** the old "POA&M tracker" menu entry is gone; **Compliance Hub** is the single Security & Compliance entry for POA&M. The legacy per-system tracker (/poam) still works and is now the **Legacy POA&M** tab of the Compliance Hub (alphabetical tab bar, 11 tabs), with a note on the page. No route, permission or link was removed.
  - **Fixed truncated breadcrumbs** on Compliance Hub item pages (they showed "Compliance Hub / m", "l / #1"). Every compliance, ISO, QBR and legacy POA&M page now shows the full trail, for example MMIT / Security & Compliance / Compliance Hub / POA&M & risks / POAM-2026-0001 (deliverable number and review name for CDRLs and access reviews). The hub tab bar now also stays on those item pages; breadcrumbs stay on one line and truncate the last segment instead of wrapping.
  - **About > Supported devices:** new **Agent-based (Servers & Endpoints)** table under the Agentless (Network Devices) table: AlmaLinux / RHEL / Rocky Linux, Debian / Ubuntu, Fedora, macOS and Windows Server / Desktop, each cell checked against the shipped agents (metrics and inventory, patching, hardening checklists, file integrity, certificate inventory). Nothing is claimed that the agents do not do.

- **Compliance Hub: Federal contractor & ISO/IEC 20000-1:2018 (+ Amd 1:2024) / ITIL (Version 5) Compliance Pack** (Security & Compliance → Compliance Hub; one menu entry, ten alphabetical hub tabs):
  - **POA&M & risk register (/compliance/poam):** POAM-YYYY-NNNN items with source, NIST 800-53 / ISO clause reference, severity / likelihood / impact, People Directory owner, milestones, status Open / In Progress / Delayed / Risk Accepted / Closed and customer scoping. **Auto-feed banner** lists live findings not yet tracked (failed hardening / benchmark checks, failed hardening runs, pending security patches, past-EOL assets, certificates expiring within 30 days, open PRB problems); import selected or all in one click (idempotent, never duplicates). **1-click federal export** to CSV and XLSX (ID, Weakness, Control, Severity, Source, Owner, Milestones, Scheduled Completion, Status, Comments). The per-system DoW template tracker stays at /poam.
  - **CDRL / contract deliverables (/compliance/cdrl):** CDRL number, customer / contract, frequency, due date, owner, linked live MMIT view; Draft → Internal Review → Submitted → Customer Accepted with a timestamped log. Acceptance is e-signed (staff recording it, or the customer in the portal at /portal/deliverables, which never shows internal notes). Recurring deliverables roll forward to the next due date on acceptance.
  - **ISO/IEC 20000-1 & ITIL evidence index (/reports/iso):** clauses 4–10 (incl. 8.2, 8.3, 8.5, 8.6, 8.7.2, 9, 10) and 16 ITIL (Version 5) practices with live evidence counts, links and Evidenced / Partial / Gap status; printable offline HTML export.
  - **Audit calendar (/compliance/calendar):** POA&M completions and milestones, CDRL due dates, access reviews, DR reviews, policy / training renewals, KB reviews, certificate and contract renewals, CAPAs and custom audit dates.
  - **DR & continuity (/compliance/dr, clause 8.7.2):** plans tied to the Service catalogue (RTO / RPO targets, recovery tier, KB runbook, failover steps, owner, review cadence) and a dated Tabletop / Simulated / Live Failover test log (auto Pass / Fail against targets; a failed test raises a linked CAPA).
  - **Access reviews (/compliance/access-reviews):** campaigns over every login (or one customer's) with flags for Offboarding / Offboarded people, transfers since the last review, passed end dates, stale (90+ days) or never-used logins and logins with no directory record; manager (reviewer) or ISSO row decisions (Approve / Retain, Revoke / Flag for IT, Adjust), 1-click access REQ, e-signed completion.
  - **QBR / monthly executive report (/reports/qbr):** pick a customer and range (last 30 days or quarter to date): SLA attainment, availability, ticket volume and MTTR, patching and hardening posture, changes, active projects, renewals in the next 90 days, open POA&M and CDRL summary; offline HTML download, print-to-PDF styling, snapshots (SHA-256) attachable to a CDRL.
  - **Verify Audit Integrity (NIST AU-9):** new /api/audit/verify (GET, or POST with the session CSRF token) and a 1-click button on /audit and /reports/iso that walks the existing SHA-256 audit hash chain and reports `VALID (N chained entries verified)` or the first broken / tampered row id.
  - **CAPA register (/compliance/capa, clause 10):** CAPA-YYYY-NNNN corrective, preventive and continual-improvement actions linked to incidents, problems, DR tests, internal audits or POA&M; Open → Implementing → Pending Verification → Verified & Closed with an effectiveness check by someone other than the owner.
  - **Policies & training (/compliance/policies, NIST AT-2 / PL-4):** policies and annual trainings (four editable starters) with version, effective date and renewal cadence; e-signed self-service acknowledgement, compliance % and overdue list; a new version requires everyone to re-acknowledge.
  - Ctrl-K finds POA&M items, CDRLs (CDRL roles only), CAPAs, DR plans and policies. Customers get 403 on every Compliance Hub page.
- **Fixed:** escaped script closing tags in the CMDB Sync, config export and IPsec pages (they could swallow the rest of the page, including the CSRF form injector). `/compliance/{asset}` routes now only match numeric asset ids.

- **People & Org Directory ("Workday-lite") and Confidential HR requests (ISO/IEC 20000-1:2018 clauses 5.3, 7.2, 8.6.2, 8.7.3; ITIL Version 5 workforce management):**
  - **People directory (/people):** searchable work-only phone book (name, title, department, teams, work phone / email, location / timezone, status Active / Offboarded / Offboarding / On Leave / Onboarding), A-Z jump, filters, CSV, optional link to an MMIT login, start / end dates, 1-click "add staff logins". No SSN, date of birth, home address, pay, banking or medical fields exist anywhere. Self-service edits own work phone / location / timezone; HR and global admins edit the rest. Manager changes refuse reporting loops.
  - **Offline org chart (/people/org-chart):** collapsible tree from manager links, department / location filters, highlight-by-name, expand / collapse all (works without JavaScript).
  - **Teams & customer memberships:** six function teams seeded to match today's ticket queues; members feed queue / on-call / project pickers (people_queue_members). Role and customer-access changes are queued as suggestions that a global admin applies one at a time; logins are never elevated automatically. Profiles show hardware assigned in the stockroom.
  - **Confidential HR requests (/hr):** new HR group; cases, notes and activity live only in hr_* tables with subject / details / reason / notes / activity encrypted at rest (Fernet app key). Visible only to the requester (own cases, requester-visible replies only) and HR members; everyone else, including global admins not in HR, gets 404. HR cases never appear in tickets, approvals, Ctrl-K, search, the notifications drawer (HR members see a count only), reports, API or the customer portal.
  - **1-click Send to IT:** Onboarding / Offboarding cases and person profiles create one Help Desk Service Request (REQ) with work details, teams, customer assignments and assigned hardware only; HR notes, case details and separation reasons are never included. Idempotent.
  - **Privacy guardrail (pii_guard):** SSN-shaped and Luhn-valid card numbers are hard-rejected (400, plain-English message) on People and HR forms and raise a non-blocking warning on new tickets; the audit log records only the rule, never the value.
  - People hub tabs (HR requests, Org chart, People directory), sidebar links, People / HR workspace, Ctrl-K person lookup (work fields only). Tests: tests/test_people_hr.py, tests/e2e_people_hr_browser.py.
- **Enterprise project management (/projects) and internal-only New Business & Proposals (/proposals) (ISO/IEC 20000-1:2018 clauses 8.2.3, 8.3.2, 8.5.1; ITIL Version 5 project, portfolio and relationship management):**
  - **Projects:** WBS hierarchy (phases, nested subtasks, milestones, stage gates) with full task edit / delete, status (Backlog / To Do / In Progress / Blocked / Done), assignee, dates, % complete, effort hours; finish-to-start dependencies with cycle prevention (the loop path is shown), critical path and float (CPM in working days), blocker warnings and "reschedule from dependencies". Project tabs: WBS / List (collapsible), Kanban (1-click and drag-and-drop), offline interactive SVG Gantt (zoom, dependency arrows, critical path, baseline overlay, today line), Gates & milestones (e-signed stage-gate decisions), RAID log (probability x impact scoring drives RAG health), schedule baselines with variance, RACI, Live links, Reports.
  - **Live MMIT links with readiness chips:** CMDB assets, Flows, Topology, Hardening, Patching, Changes, Incidents / Requests, Purchase requests / orders, Decommissioning, plus 1-click draft PR from any task.
  - **Templates (/projects/templates):** Contract Transition / Onboarding (90-day), Data Center Decommission, Firewall Refresh, OS / Network Patch Rollout, Server Migration. Preview the auto-scheduled plan, then Create Project from Template.
  - **Status reports for 4 audiences** (PM, Finance, Engineering, Customer) in HTML / CSV / XLSX / PDF; customer portal project view with an e-signed acceptance sign-off.
  - **Proposals (global administrators only):** stages Target / Watch -> Bid / No-Bid -> Active Proposal -> Submitted / BAFO -> Won / Lost / No-Bid with plain-English RFI / RFP / RFQ / SOW / BAFO tooltips, weighted Bid / No-Bid scorecard with an e-signed decision, compliance matrix (paste requirements), BOM and pricing with optional live CMDB cost lookup and margin, pipeline dashboard (weighted value, win rate, deadlines), append-only activity log.
  - **Won -> Launch Transition wizard:** preview, then one atomic, idempotent, audited transaction creates (or links) the customer organization, a revenue contract and initial budget, draft PRs from the hardware BOM, and a Contract Transition project from the template with RAID items seeded from the proposal's assumptions and risks.
  - **Navigation and search:** Projects hub tab bar (Project templates, Projects, Proposals & pipeline); Proposals added to the PM / Finance workspace; Ctrl-K finds projects (tenant-scoped) and proposals (global administrators only, never customers or tenants). Customers and tenant users get 403 on /proposals*.
  - Append-only pm_events / bd_activity audit trails, CSRF on every POST (including the Kanban JSON move), idempotent migrations (legacy dotted WBS backfilled to parents). Tests: tests/test_projects_proposals.py, tests/e2e_projects_proposals_browser.py.
- **Finance & Procurement, Capital budget, Hardware stockroom and Vendor management (ISO/IEC 20000-1:2018 clauses 8.2, 8.3.4, 8.4.1; ITIL Version 5 supplier + asset management):**
  - **Procurement (/finance/procurement):** purchase request (PR-####) with line items, 1-3 vendor quotes (select the winner), policy-driven approval steps by amount (configurable thresholds; Finance / PM / Admin, Security purchases add ISSO) signed in the e-signature ledger and listed in the /approvals inbox, separation of duties (requester cannot approve; PO issuer cannot be an approver by default), purchase order (PO-####), receiving and invoices with a three-way match (PO + receipt + invoice, 2% tolerance). Append-only audit trail per request.
  - **Suggested purchases:** live feed from CMDB end of life, contract and circuit renewals, expiring licenses and certificates and retired assets still under contract, each with a one-click **Create draft PR**. Nothing is bought automatically. A received renewal PO moves the contract renewal date forward and is audited.
  - **Capital budget (/finance/capital):** CapEx vs OpEx with a configurable capitalization threshold and fiscal-year start month, grouped by quarter, cost center, customer or project; fed from PRs / POs, end-of-life forecasts and renewals (no double counting). CSV, XLSX, PDF and printable view, all offline.
  - **Hardware stockroom (/stockroom):** a separate lifecycle state on CMDB assets (Ordered, Received, In Stock, Assigned, Retired, Wiped, Disposed) that never changes monitoring status; receiving a PO creates or updates CMDB assets with serial, asset tag and PO reference; append-only wipe and disposal log (method, certificate / reference, witness, date; witness must differ from the recorder).
  - **Vendors:** new vendor detail page with account rep, 24x7 support, portal, escalation, SLA summary, approved-supplier flag and risk tier, periodic performance reviews (next review date), and linked POs, renewals, end-of-life hardware and incidents. Incident tickets get a Vendor + Vendor case # card. Existing vendor records keep working unchanged.
  - **Navigation:** alphabetical Finance hub tab bar (Capital budget, Cost showback (TBM), Finance, Hardware stockroom, Procurement, Vendors & cases); PM / Finance workspace includes Approvals; Ctrl-K finds PR-####, PO-#### and vendors (RBAC and tenant scoped). Customers get 403 on finance, procurement, stockroom and vendor admin routes.

- **Enterprise UX & QoL pack (ISO/IEC 20000-1:2018 clauses 7.5, 8.5, 8.6; ITIL Version 5 digital experience + automation governance):**
  - **Role-based sidebar workspaces:** a Workspace selector at the top of the menu (All Tools, Helpdesk / ITSM, ISSO / Compliance, NOC / Network, PM / Finance). Global administrators default to All Tools; staff whose roles map to one workspace default to it and can switch any time (saved per user in SQLite `ui_prefs`). A workspace only hides menu links visually; every page you may open stays reachable (Ctrl-K, links) and permissions do not change.
  - **Pinned favorites:** star any page (top-bar star or the Ctrl-K star) to pin it at the top of the sidebar. Pins are saved per user on the server (CSRF-protected `POST /api/ui/pins`, audited) instead of per browser; only pages in your own menu can be pinned (max 12).
  - **Hub tab bars:** one-click tabs across the Monitoring pages (Alert routing, Alerts, Maintenance windows, Monitoring, Threshold rules) and the ITSM pages (CAB agenda, Changes, Knowledge base, Problems, Service catalogue, Tickets). Sidebar routes and bookmarks are unchanged.
  - **Ctrl-K live record lookup:** the command palette queries `GET /api/search/quick` (debounced, offline) and lists matching CMDB assets (name / IP), tickets (INC / REQ key or title), changes (CHG), problems (PRB), services and KB articles next to pages. Tenant SQL scope + module RBAC apply; customers only see their own tickets and Published Self-Service KB articles.
  - **Jobs & notifications drawer:** top-bar bell with a badge opens a slide-over with pending approvals for your groups, notifications (critical / high open alerts, tickets assigned to you) and recent background jobs (scans, hardening, automation, CMDB sync, credential checks, evidence packs). `GET /api/activity/drawer`, `POST /api/activity/seen`; offline completion toasts when a running job finishes.
  - **Credential vault "Test All":** `POST /vault/test-all` checks every vault credential (decrypts, required fields, port, rotation overdue, never used) and every device connector (decrypts + TCP reachability) with Pass / Warn / Fail badges. Secrets are never displayed, returned or logged.
  - **Config drift -> Change:** the config diff page shows the drift record with **Link to Change (CHG)** (approved / scheduled / in-progress / completed changes only; drift becomes Authorized, the asset is added to the change, an `itsm_events` timeline entry and an audit record are written) and **Flag as unauthorized**. Dark-mode diff colours improved.
  - **1-click evidence pack:** **Evidence pack** on change (CHG) and incident (INC) records downloads a ZIP with a self-contained `evidence.html`, `record.json` and a SHA-256 `manifest.json`: record metadata, SLA, CAB approvals, e-signatures, immutable timeline, war-room log, notes, linked assets / services / changes / problems / config drift, and the hash-chained audit entries. Each export is audited.
  - **View as role (global admins):** account menu -> View as role (Customer, Help Desk, ISSO, Network, PM). A banner "Previewing UI as <role> - Read-only preview [Exit Preview]" is shown, privileges are lowered to that role for display, the role's workspace is used and every mutating request is blocked until you exit. Data scope stays all-tenant (it previews the UI, not a specific tenant).
  - **Security:** `/api/*` is CSRF-exempt in the middleware (machine routes), so the new browser endpoints under `/api/ui` and `/api/activity` verify the session CSRF token themselves. New SQLite tables `ui_prefs` and `activity_jobs` (idempotent migration). Tests: `tests/test_enterprise_qol.py`, `tests/e2e_enterprise_qol_browser.py`.

- **ITSM Phase 2 (ISO/IEC 20000-1:2018 clauses 7.5, 8.6.2, 8.6.3; ITIL Version 5):**
  - **Fixed:** the ticket record (`/tickets/{id}`) rendered as a near-zero-width column with missing tabs. Root cause: a stray `</div>` in the Notes tab closed `<main>` and the content column early, so the other tabs became flex siblings of the sidebar. The record is full width again in light and dark mode (the browser test checks the bounding boxes).
  - **Problem management** at `/problems` (clause 8.6.3): `PRB-0001` keys (SQLite trigger), workflow New -> Investigating -> Known Error -> Fix Scheduled -> Resolved -> Closed (root cause required before Resolved), many incidents per problem, linked CMDB assets and changes, every transition in the append-only activity log. Staff roles only (Help Desk, ISSO, Network, PM, Server; global admins).
  - **1-click "Create Problem / RCA"** on P1 / major / resolved / repeat incidents, in the war room and on failed changes: links the origin, its service and CMDB assets (same customer).
  - **Root cause analysis** inside the record: root cause summary, 5-Whys rows, timeline / contributing factors, corrective actions (owner, due date, done).
  - **Known error -> KB** in one click (Internal article linked to every incident on the problem; re-publish updates it) and **permanent fix**: link a change or raise a Draft change pre-filled from the root cause.
  - **RCA report** (`/problems/{id}/report`): printable HTML (Print -> Save as PDF) with whys, actions, linked records and the audit trail.
  - **Knowledge management** (clause 7.5): articles are **Internal** (staff runbooks, never shown to customers) or **Self-Service** (portal how-tos); workflow Draft -> In Review -> Published -> Archived with an append-only review trail (`kb_reviews`), separation of duties (the author cannot approve their own article unless a global administrator approves), **Next review date** with a "past review date" filter and badge. Existing Articles migrate as Self-Service and Runbooks as Internal; Retired becomes Archived.
  - **Ticket KB integration:** suggestions match title, linked service names and tags; **Attach & share** links the article and (Self-Service only) posts a customer-visible note; **Create KB from resolved ticket** drafts an Internal article from the resolution notes, in the ticket's customer.
  - **Self-service portal** at `/portal` (clause 8.6.2, ITIL digital experience): a clean front door without the staff menu: search Self-Service articles, report an issue (INC) or ask for something (REQ) in plain English, follow your own requests (customer-visible updates only) and pending approvals, see active status-page notices. Existing customer pages are unchanged.
  - Security: customers get 403 on `/problems` and every KB authoring route, 404 on Internal / unpublished articles; problems and the KB review log are tenant-scoped; CSRF on every POST; idempotent migrations. Tests: `tests/test_itsm_phase2.py`, `tests/e2e_itsm_phase2_browser.py`.
- **ITSM Phase 1 (ISO/IEC 20000-1:2018 + Amd 1:2024, ITIL Version 5):**
  - **Service catalogue** at `/services` (clause 8.2.4): IT services with owner team / person, tier (criticality), SLA policy, customer scope, operational status and customer (tenant); detail page with linked CMDB assets, open incidents, active changes and SLA targets. Alphabetical; global services are managed by a global administrator. The request form page `/catalog` is now labelled **Request catalog** in the menu (URL unchanged).
  - **Unified tickets** (clauses 8.3.3, 8.6): Incident and Service Request types with human-readable keys (`INC-0001`, `REQ-0001`; catalog orders are Service Requests); existing tickets are backfilled in id order and every insert path (forms, `/tickets/quick` from `/alerts` and `/monitoring`, automation) gets a key. Impact x urgency matrix (P1-P4), SLA response + resolution targets from **SLA policies** (`/itsm/sla`, global admin; *Standard* and *Mission critical* seeded, Standard matches the previous 4/8/24/72 h resolution targets), live **On Track / At Risk / Breached / Paused / Met** badges on the record and list, SLA clock paused while a ticket is *Waiting* on the customer, first response stamped on first assignment / staff comment. Service, alert and type links in a collapsible **Classify** panel. Append-only activity timeline (`itsm_events`, UPDATE/DELETE refused) on the History tab. Search finds `INC-` / `REQ-` / `CHG-` keys. Customers still see only customer-visible comments.
  - **Change enablement** (clause 8.5.1): `CHG-0001` keys, **CAB agenda** (`/change/cab`: emergency first, then risk; freeze and readiness flags; decisions stay on the change record's e-signed approval), change freeze banner on the record, **1-click maintenance window** for a change (devices from affected CIs, else the customer, else global) or link / unlink an existing window, service and triggering-alert links. Existing change authority by type + risk (peer review -> ISSO -> CAB; ECAB + retrospective approval + mandatory PIR for emergencies) is unchanged.
  - **Major incident war room** at `/tickets/{id}/war-room` for P1 Incidents or declared major incidents: incident commander, append-only timeline (Event / Decision / Comms), impacted services and customers, linked emergency changes (+ raise one), and **Post update to status page** (creates the status page incident once, then appends updates; private unless marked public).
  - CSRF on every new POST, staff-only routes (customers get 403), tenant scoping (`services` in `ORG_TABLES`; `service_links`, `itsm_events`, `war_room_events` scoped through their parents), audit log on every transition, idempotent migrations.

- **Per-interface SNMP monitoring:** SNMPv3 polls now walk IF-MIB ifTable / ifXTable (name, alias, admin / oper status, ifHighSpeed, 64-bit HC octets when present, errors, discards). Utilization % comes from octet deltas (32/64-bit counter wrap handled); the asset page gets a sortable **Interfaces** table (status, speed, utilization, 95th percentile for 1h / 6h / 24h / 7d / 30d, errors, discards) and /monitoring rows link to it. `GET /api/assets/{id}/interfaces?range=`. Interface samples follow the metric retention (7 days raw, hourly to 90 days). Idempotent migration (iface_stats).
- **Threshold rules** at /monitoring/thresholds (+ `GET/POST /api/monitoring/thresholds`): CPU, memory, disk, interface utilization, interface errors and device-down rules with warning / critical levels and consecutive-poll counts; global defaults (global admin) with per-customer and per-device overrides (most specific wins). Warning alerts now say which rule tripped.
- **Direct DEVICE_DOWN paging:** a confirmed DEVICE_DOWN (after the device-down rule's consecutive failed polls) pages the owning team's on-call escalation policy immediately (deduplicated per device); recovery resolves the page. Device alerts are now owned by the device's customer.
- **Maintenance windows** at /monitoring/maintenance (+ JSON API): one-time, daily or weekly windows scoped to devices, a customer, or everything (global admin). Alerts inside an active window are not created or sent; each one is recorded under Silenced alerts and in the audit log.
- **Parent-child dependencies:** set a Parent device on the asset page; while the parent is down, the child's DEVICE_DOWN / warning / tunnel-down alerts are silenced and recorded instead of flooding Alerts. Loops are refused.
- **Opt-in IPsec tunnel-down alerting:** "Alert me when this tunnel goes down" on each tunnel, or a global poll-all setting with an interval (global admin). Read-only checks; Up -> Down raises IPSEC_TUNNEL_DOWN, recovery resolves it and raises IPSEC_TUNNEL_UP. Permission and connection errors never count as down.
- **Fix (pfSense IPsec status):** a read-only SSH account that cannot open strongSwan's control socket no longer shows "no SA". MMIT reports the permission problem clearly, tries a non-interactive `sudo -n swanctl --list-sas`, and keeps the tunnel state Unknown.
- **Saved views** on /monitoring, /alerts and /assets: save the current filters under a name (personal, or shared with users of the same customer), load, update or delete them. Stored in SQLite; tenant-isolated.
- **Alert routing** at /alerts/routing: route alerts by team (device Owner team), customer, alert kind and minimum severity to a webhook, email address or on-call group, alongside the global sinks. Customer routes only see their own customer's alerts; deliveries are logged.
- **Keyboard shortcuts** (offline /static/shortcuts.js): `g m` Monitoring, `g a` Alerts, `g h` Home, `j` / `k` row navigation on /monitoring and /alerts (Enter opens), `?` help. Ignored while typing in inputs, textareas and selects.
- **Fix (dark mode):** the zebra-row background no longer repaints status cells, so the Warning status text is readable in dark mode (yellow fill, >= 4.5:1 contrast).
- Tests: tests/test_monitoring_batch2.py (unit) and tests/e2e_monitoring_batch2_browser.py (headless Chrome, in tests/run_all.sh).

- **Alerts inbox** at /alerts (Operate → Monitoring, and **Alerts inbox →** on Home instead of Logs): Open / Acknowledged / Snoozed / Resolved / All tabs with counts; severity, alert kind, customer and text filters; Acknowledge, Assign, Add note, Snooze (15m / 1h / 4h / 24h), Resolve / Reopen and Create ticket (existing quick-ticket flow, linked to the alert); Bulk acknowledge / resolve / snooze. CSRF-protected, staff-only actions (auditors read-only, customers no access), tenant-scoped, audited. New alert columns (acked_by, acked_ts, assigned_to, snooze_until, notes) are added by an idempotent migration.
- **Snooze is respected by delivery:** while an unresolved alert is snoozed, the same alert kind for that device is not re-raised or re-sent to webhooks, email or Splunk.
- **Live /monitoring:** Up / Warning / Down / Stale KPI tiles (with total and not-monitored counts), inline CPU / Memory / Disk bars, Off / 30s / 60s auto-refresh remembered in the browser (pauses while devices are ticked or Search is being typed in) with an "Updated Xs ago" indicator, per-row Poll now / Open asset / Open ticket / Host logs, and bulk **Poll now** (max 50, background, rate-bounded) and **Set collection method** (activates an already-saved API / SNMP / SSH credential; never invents one). Fixed the sticky table header covering the first row on Monitoring.
- **NOC wallboard** at /noc: full-screen, dark-first (light toggle) kiosk view with KPIs, down / warning devices and open alerts, optional rotation to a Live topology view, 30-second refresh from /noc/data.json. Offline: /static/noc.js + noc.css, no CDNs.
- **Interactive device charts:** the asset Health card's static 60-sample chart is replaced by an offline SVG chart with 1h / 6h / 24h / 7d / 30d ranges, CPU / Memory / Disk toggles, gridlines and a hover crosshair + tooltip, fed by `GET /api/assets/{id}/metrics?range=` (raw samples up to 6h, averaged buckets beyond).
- **Metric retention:** raw samples are kept 7 days, then folded into hourly averages (count and peaks kept) up to 90 days, and older rows are deleted (`MMIT_METRICS_RAW_DAYS` / `MMIT_METRICS_KEEP_DAYS`); runs from the background scheduler at most hourly, idempotent, audited. New index on metrics(asset_id, ts).
- Tests: tests/test_monitoring_noc.py (unit) and tests/e2e_monitoring_noc_browser.py (headless Chrome, in tests/run_all.sh).

- **Add Agent is now a one-page stepped wizard** (Wazuh-style) on /monitoring/agents: (1) platform cards in alphabetical order (API, Linux DEB, Linux RPM, macOS, Windows), (2) Server address prefilled from Settings with an optional per-command override (validated http(s) URL), (3) Enrollment token with collapsed Token options (lifetime, machines, label, owner group, site, Any platform) and a **Use an existing token** tab, (4) TLS trust, (5) the command. The command preview updates as you click and **no token is minted until you click Generate install command**; then the real command replaces the preview in place, with **Generate another**. Offline, no external code: /static/agents.js, light and dark themes. The no-JS form post (POST /monitoring/agents/new) still works.
- **Copy** buttons confirm with "Copied" and fall back to a textarea + execCommand copy when the page is served over plain HTTP (no navigator.clipboard).
- **Live "agent connected" feedback**: under the generated command MMIT polls GET /monitoring/agents/enrollments/<id>/status every 5 seconds (authenticated, Server / Network / ISSO / admins, Cache-Control: no-store) and flips "Waiting for agent…" to "✅ <host> connected — agent <version>" with a link to the CMDB asset; multi-use tokens show "X of Y enrolled" and list every host. Polling stops when the token is used up, expired or revoked. The no-JS command page has the same panel.
- **Trust MMIT's certificate (pinned TLS)** for self-signed / private-CA installs, next to **Verify with the system CA store** and a clearly labelled lab-only **Skip TLS verification (-k)**. GET /agent/download/ca.pem serves the certificate agents pin (source order: certificate an admin pastes on the page, MMIT_AGENT_CA_FILE, /etc/ssl/mmit/mmit.crt, DATA_DIR/certs/mmit.crt, else the certificate the https Server URL presents); the wizard shows its SHA-256. The pinned command downloads the installer to a mktemp file and checks its SHA-256 before running it (never piped), and passes MMIT_CA_SHA256. install-linux.sh / install-macos.sh / install-windows.ps1 download ca.pem, refuse to continue if its SHA-256 does not match, store it, and every later connection verifies against it: mmit_agent.py --ca-file (chain and expiry verified; host name not, because the pin proves the server and agents often use an IP) and mmit-agent.ps1 -CaFile (compiled C# validation callback: pinned leaf, or a chain ending in the pinned CA). Pinned mode is preselected when the Server URL is private and the certificate is self-signed.
- The private-address hint now covers every RFC1918 range (10/8, 172.16/12, 192.168/16), loopback, link-local, IPv6 ULA, localhost and private-looking host names (single label, .local, .lan, .internal, .home.arpa, .corp, .localdomain). It no longer forces -k on its own.
- **Token platform is enforced** on POST /api/agent/enroll by OS family (Linux DEB / RPM share one installer; Windows, macOS and API are separate). A mismatch returns 403 with a plain-English reason; tokens created with **Any platform** accept every agent.
- **Enrollment rate limit + audit**: failed enrollments are counted per source IP in SQLite (shared across workers); after MMIT_ENROLL_FAIL_MAX (default 10) failures in MMIT_ENROLL_FAIL_WINDOW seconds (default 600) the endpoint answers 429 with Retry-After. Every refusal is written to the audit log (who = agent-enroll).
- **Revoke unused tokens**: a banner counts active tokens no agent has used, with a one-click, CSRF-protected Revoke unused tokens (Server / Network / ISSO / admins; audited).
- **Offline bundles** for air-gapped hosts: /monitoring/agents/bundle/linux and /macos (.tar.gz) and /windows (.zip) contain the installer, the agent, ca.pem, SHA256SUMS and a README; no token inside. The installers use the files next to them instead of downloading. Each generated command set includes the matching "Offline bundle" command.
- Agent scripts are served byte-for-byte with X-MMIT-SHA256. Settings > Server URL refuses URLs with spaces, quotes or shell metacharacters (they end up inside install commands).
- Windows installer: clear failure messages (bad / used token, platform mismatch, rate limit, TLS trust, unreachable server) with nothing scheduled on failure; it confirms the task exists and starts the first check-in immediately. The agent stays a SYSTEM scheduled task: a native Windows service needs a compiled binary or a third-party wrapper (NSSM / WinSW), and MMIT ships no binaries. The trade-off (no Services.msc entry, up to one minute between runs) is documented in the script and the User Guide.
- Getting Started checklist: "Connect devices" now opens Add Agent (which links to agentless Add Device).
- **Fixed after live lab testing (2026-12-13, Rocky 9.9 / 10.3 and Windows Server 2025):**
  - The Windows one-liner downloaded the installer with a scriptblock certificate callback, which fails with "The underlying connection was closed" whenever the command runs through WinRM, an RMM tool or a scheduled task (no PowerShell runspace). It now uses the same compiled certificate policy as the installer (also in the lab-only Skip TLS mode).
  - Windows installer: on Windows PowerShell 5.1 the agent's error output stopped the installer before its friendly diagnostics could run, and a failed enrollment left an **empty agent.key** behind, so the next run believed the host was enrolled. The agent now exits 1 with the server's reason and writes no key; the installer ignores and removes an empty key and shows the 401 / 403 / TLS messages.
  - Generate install command (and the no-JS form) fetched the server's own certificate on the event loop; on a single-process HTTPS MMIT that blocked for 3 seconds and answered "no certificate found" when the certificate was not cached yet. Minting now runs in a worker thread.
- Tests: new tests/test_agent_wizard.py (unit, including a real self-signed HTTPS server for the python agent and the installer's fingerprint check) and tests/e2e_agent_wizard_browser.py (headless Chrome: preview without minting, override validation, pinned option, Generate, Copy fallback, live connected panel, multi-use, existing token, revoke unused, bundle download).

## 0.36.0-beta.1 - 2026-12-13 (Public Beta)

- Polish: Network patching shows a KPI card strip like Home; CMDB rows stay on one line (DEMO and SNMPv3 badges inline); About shows a facts card (version, commit, build date, schema, install ID, uptime) with the live updater unchanged.
- Fix: the warm-standby /ha/snapshot machine endpoint now answers a clear 403 explaining it needs the standby bearer token; pytest works on a fresh clone with no data/ folder.

### Changed
- **Navigation:** Home + six task groups (Service Desk, Inventory, Operate, Security & Compliance, Reports & Finance, Admin) with sub-headings (Inventory: Assets / Network / Data center; Operate: Patching / Monitoring / Automation & backups / Lifecycle & certificates; Security & Compliance: Vulnerabilities / Compliance & Audit / Access). Alphabetical inside every block; all 83 menu URLs unchanged; Network + Server patching open the Operate group.
- **Design system:** the inline stylesheet moved to a cached, versioned `/static/mmit.css` (offline, no CDNs; system font stack), calm neutral surfaces, one accent blue, semantic status pills (dot + label, readable in light and dark), one button hierarchy (primary / secondary / ghost / danger outline), sticky table headers, Comfortable / Compact density toggle, a single account menu (theme, time zone, MFA, Sign out).
- **Home:** executive health strip (Out of compliance, Pending patches, Expiring certificates, Unhealthy devices; each opens its filtered list), a Needs attention queue, compact device metrics with the rest under Show all metrics, a slim demo-data strip and a dismissible 4-step Getting Started card for global administrators.
- **Pages:** Network patching has a one-line header, a How it works drawer, an inline filter bar and coloured status pills; CMDB has per-column filters, an Export menu (CSV, Excel, JSON, PDF) and single-line vendor / EOL cells; Reports has one Open action per row and a Download menu.

### Added
- **Ctrl-K / Cmd-K command palette** (also / and the top-bar shortcut): substring search over every page the user's role can open, pin pages to the sidebar, recent pages, and a hand-off to the global record search. Data comes from the role-aware menu.
- Tests: `tests/e2e_ui_redesign_browser.py` (headless Chrome); e2e_nav checks that all 83 URLs remain and the palette data matches the role menu.


### Added
- **Live progress bar and status tracker for the in-app updater** (About > Check for updates). `GET /about/update-status` (global administrators only; JSON, `Cache-Control: no-store`; 401 when signed out, 403 for other users) returns the running `version`, `stage`, `percent`, `message`, `target_version`, `scheduled_for`, `request`, `result` and `updated_at`. The root helper (`mmit-update-apply`) and `upgrade.sh` write `data/updates/install-progress.json` at each milestone (queued 10%, verifying 25%, backing_up 45%, installing 70%, restarting 90%, completed 100%, or failed with a plain-English message and a rolled-back flag), atomically and symlink-safe (O_EXCL temp file + rename); the web app only reads it and never runs as root. About shows an accessible bar (`role="progressbar"`, `aria-valuenow`, smooth CSS width transition, theme variables, no external assets, honours reduced motion) with the stage, percentage, message and a step checklist, and polls every 2 seconds while an install is active. If the poll hits a network error or a 502/503/504 during the restart, the bar moves to "Restarting MMIT service — waiting for server to come back online…" instead of an error; when the server answers on the new version (or the result is installed) it shows "100% — Updated to vX.Y.Z!", refreshes the version badge and offers Reload; a failed install turns the bar red (amber when it was rolled back) with the exact message; a scheduled install shows a countdown banner with the Cancel button and no animation; a signed-out poll tells the user to sign in again. **Check for updates**, **Download and verify** and **Install** now show an immediate indeterminate bar ("Checking GitHub Releases…", "Downloading & verifying SHA-256 + Ed25519 signature…") and cannot be double-submitted. An older helper that only writes `install-result.json` still shows an active install. Tests: `tests/test_update_status.py` (status logic, malformed or missing state, endpoint auth, real helper and `upgrade.sh` progress writers) and `tests/e2e_update_progress_browser.py` (headless Chrome with a simulated restart).

### Fixed
- The "Install requested" line on About had its Cancel form nested inside a paragraph (invalid HTML); it is now a block of its own.

## 0.35.0-beta.3 - 2026-12-12 (Public Beta)

### Changed
- Version 0.35.0-beta.3 (still a Public Beta). Adds Network patching for network devices; Linux / macOS / Windows agents and the server's agent version move to 2.4.2 (the dnf Current-column fix below), so existing 2.4.1 agents show **Update available**.

### Added
- **Network patching live-verification harness and documentation**: `scripts/netpatch_live_verify.py` is a standalone lab CLI that imports MMIT's real `app.p4.panos_upgrade` and `app.p4.fortigate_upgrade` modules and drives the same pre-flight, execute gates, background runner, recovery polling and version verification the web app uses, against a private throw-away database (removed on exit). `--mode preflight` (default) is strictly read-only and prints PASS / WARN / FAIL per check (an unlicensed FortiGate with an empty or refused FortiGuard list gets a clear warning that points to `--source upload`); `--mode roundtrip` needs `--confirm-live-lab` and `--target`, records the starting version, moves the device to the target, verifies it, then moves it back to the recorded starting version and verifies the restoration (exit code 3 if the device is left off its starting version). Vendors: `fortigate`, `panos-panorama` (everything through the Panorama; the firewall's own API is never contacted) and `panos-solo`. The API key / token is read from an environment variable (`MMIT_VERIFY_TOKEN`, `MMIT_VERIFY_PANO_KEY` or `--api-key-env`), is redacted from stdout, stderr and the optional `--json-out` report, and TLS verification stays on unless `--insecure` is given; `--scheme http` is accepted only for loopback test servers. New `docs/NETWORK-PATCHING.md` (linked from the README) covers the `/netpatch` overview, the alphabetical vendor execution table, Palo Alto solo vs Panorama-managed upgrades, the three FortiGate upgrade modes (FortiManager-managed, standalone licensed, offline upload) and the lab verification workflow. Tests: `tests/test_netpatch_live_verify.py` runs the whole CLI against local fake PAN-OS and FortiOS servers on 127.0.0.1.
- **Browser E2E for the new network-patching UI**: real headless Chrome with zero console errors, uncaught page errors and 4xx / 5xx responses now also checks the Overview vendor table (FortiGate live REST API and Palo Alto live XML API rows), the Upgrade plans tab links (FortiGate upgrade / PAN-OS execution), the FortiGate upgrade page (CSRF token, VDOM / TLS opt-in / image source form) against a local fake unlicensed FortiGate (upload guidance, no token or config secret in the DOM), the Customer Report Network firmware & patching section plus its XLSX export, and the Evidence Package page and its network CSVs.
- **FortiGate upgrade page explains the three real-world modes**: FortiManager-managed (upgrade FortiManager first, push from FortiManager), standalone licensed / online (FortiGuard, same mechanism as the built-in upgrade button, every required intermediate OS version) and offline / air-gapped / unlicensed (manual .out upload, reboot, recovery check). The FortiGate runbook sequence lists the same three modes, and its limitations line no longer says there is no automated upgrade.
- **FortiGate (FortiOS) live REST API pre-flight and gated upgrade / downgrade in Network patching**: FortiOS REST client that sends the API token only as `Authorization: Bearer` (never `access_token` in a query string; never logged, audited, stored or shown), optional VDOM (default `root`) and TLS verification on by default with an explicit lab self-signed opt-in. Upgrade-path helpers parse FortiOS versions (`v7.4.5`, `7.2.10`, `build` suffixes), refuse to skip feature trains (7.0 -> 7.4) unless FortiGuard offers an image in every intermediate train (then MMIT steps through that recommended path) or the operator explicitly acknowledges a direct jump, and support `DOWNGRADE` for lab rollback with a config-syntax-loss warning. Read-only pre-flight (`POST .../fortigate/preflight`): system status (hostname, serial, model, version / build), firmware inventory (an unlicensed FortiGate whose FortiGuard list is empty or refused with 403 gets a clear warning to use local firmware upload, `source: upload`, instead of failing FortiGuard downloads), HA mode (standalone / a-p / a-a) with peers and checksum sync (out-of-sync is a blocker; uninterruptible-upgrade noted), CPU / memory sanity and a `scope=global` config backup that is only hashed (SHA-256 + size). Gated execute (`POST .../fortigate/execute`): CSRF, Network / admin role, organization write scope (other orgs 404), FortiGate plans only, approved plan, pre-flight checklist ticked, passing pre-flight for the same target and typed `UPGRADE` / `DOWNGRADE`; then a live re-check (aborts if HA drops out of sync), backup SHA-256 + timestamp recorded as evidence (raw config never stored), image load via `POST /api/v2/monitor/system/firmware/upgrade` (`fortiguard` image id or `upload` with base64 file), status polling until the device recovers (configurable interval / limit), version verification, CMDB `os_version` update and a step-by-step audit trail (`.../fortigate/exec.json` for progress). The Vendor execution & limitations table (still alphabetical) shows FortiGate as live REST API pre-flight + gated upgrade / downgrade. Tests: `tests/test_fortigate_upgrade.py` (local fake FortiOS REST API on 127.0.0.1, no lab or internet calls).
- **Network-device patching compliance in the Customer report and the audit evidence package**: the Customer report (`/reports/customer`) gains a **Network firmware & patching** section for the selected customer: network devices, counts by status (Behind Baseline, Compliant, No Baseline, Unknown Version, Update Available), compliant percentage of devices with a baseline, upgrade plans (total, active, blocked, blocked by the Panorama guardrail), baselines defined, an alphabetical per-vendor breakdown, the device list (current version, target baseline, status, managing Panorama) and the upgrade plans (status, guardrail, linked change). The XLSX download adds matching sheets (Network firmware, Network firmware vendors, Network firmware devices, Network upgrade plans). The audit evidence package (`/evidence-package`) adds `network/network_patching_compliance.csv` (device, vendor, model, current version, target baseline, status, managing Panorama) and `network/network_upgrade_plans.csv` (plan ID, device, vendor, current / target version, status, guardrail status, linked change, created / completed), listed in `manifest.json` (hashed and signed like every other file), in the zip `README.txt` and on the package page. Both use the new org-exact `netpatch.org_snapshot()` (reusing the /netpatch detection, baseline, compliance and guardrail helpers), so a platform admin sees only the selected customer and no other customer's devices or plans; customers without baselines, devices or plans get empty, zero-filled results; no credentials are read or exported. Tests: `tests/test_netpatch_reports.py`.
- **Operator-ready runbooks for every network vendor in Network patching** (`/netpatch`): each plan runbook (page and `.txt`) for the 13 non-Palo Alto vendors now adds copy-paste **Pre-flight CLI / GUI** checks (running version, flash / disk space, HA / cluster / stack sync, config and image backup), a **vendor-specific upgrade sequence** (Arista EOS `install source` + MLAG one peer at a time, Aruba AOS-CX secondary bank + VSX, Check Point CPUSE / Blink with Security Management first, Cisco ASA boot-system + failover standby first, Cisco FTD with FMC first and readiness check, Cisco IOS-XE `install add file ... activate commit` / ISSU, F5 BIG-IP inactive boot volume `HD1.x` + standby first, FortiGate upgrade path + FortiManager first + HA uninterruptible upgrade, Junos `request system software add ... validate` + reboot / chassis cluster secondary first, MikroTik package update + `/system routerboard upgrade`, pfSense ZFS boot environment + `pfSense-upgrade`, VyOS `add system image`, Ubiquiti runbook only), **Post-flight verification CLI / GUI** (version, HA / cluster, BGP / OSPF, IPsec / VPN) and exact **Rollback commands** (previous boot bank / volume / image, snapshot revert, package downgrade). Every vendor, Palo Alto included, ends with a **Vendor limitations** line (trial / evaluation image limits, support-contract requirements; Ubiquiti marked simulated / runbook only). Tests: `tests/test_network_patching.py` checks all 15 vendors; `tests/e2e_netpatch_browser.py` checks the alphabetical Vendor execution & limitations table, the enriched FortiGate runbook and the Palo Alto execution panel in a real browser.
- **Palo Alto PAN-OS / Panorama upgrade and downgrade execution in Network patching** (`app/p4/panos_upgrade.py`, plan page `/netpatch/plans/{id}`): PAAT-grade hop planner (tuple version ordering; same feature release = download + install + reboot; another feature release downloads its `x.y.0` base image first; multi-release jumps step through every intermediate feature release with a stepping-stone install + reboot; downgrades inside or across feature releases with config-compatibility warnings) and automatic advisories (Dynamic Updates content first, base image rule, disk space, HA passive-first, Panorama first then Log Collectors then firewalls, Panorama 12.1.2+ 224 GB system disk). Management modes: standalone firewall = its own XML API; Panorama-managed firewall = only through its Panorama (reads with `target=<serial>`, Panorama software deployment for download / upload-install / reboot), direct execution refused with `direct_blocked`, Panorama must already run >= the target (checked live and in the CMDB); Panorama = its own API, never downgraded below a managed firewall (CMDB + live `show devices all`). Read-only dry-run pre-flight (`POST /netpatch/plans/{id}/preflight`: `show system info`, `show high-availability state`, `request system software check` / `info`, `show system disk-space`) persists checks + hop plan. Execute (`POST /netpatch/plans/{id}/execute`) is gated by approved / in-progress status, the Panorama guardrail, every pre-flight checklist item, a passing dry run for the same target and route, typed `UPGRADE` / `DOWNGRADE`, CSRF, Network / admin role and organization write scope; steps (preflight, download_base, download_target, install, reboot, verify_online, completed / failed) persist with job ids for live progress (`/netpatch/plans/{id}/exec.json`), `show jobs id` is polled to FIN / OK, recovery is verified by `sw-version`, and the CMDB `os_version` is updated on a verified finish. API keys come from the device's encrypted API credential and travel only in the `X-PAN-KEY` header (never logged, audited, stored in the plan or shown). Runbooks (page + `.txt`) gain the computed hop plan, solo vs Panorama-managed path, HA sequence and copy-paste pre / post-flight CLI. The Overview tab adds an alphabetical **Vendor execution & limitations** table (Palo Alto PAN-OS and Panorama: live XML API execution + runbook; other vendors: runbook + compliance with vendor / trial / licensing limits; Ubiquiti: simulated / runbook only). Tests: `tests/test_panos_upgrade.py` (fake PAN-OS XML API, no network).
- **Network patching** (Operations > Network patching, /netpatch): firmware / OS compliance for firewalls, switches, routers and load balancers from live CMDB versions (Compliant, Update Available, Behind Baseline, Unknown Version, No Baseline) for Arista, Aruba, Check Point, Cisco ASA, Cisco FTD, Cisco IOS-XE, F5 BIG-IP, FortiGate, Juniper Junos, MikroTik, Palo Alto PAN-OS, Palo Alto Panorama, pfSense, Ubiquiti and VyOS. Vendor / model baselines with minimum version and advisory notes; patch groups with maintenance window and rollout ring (Lab, Non-Prod, Prod-Secondary, Prod-Primary); approval-gated upgrade plans (planned, approved, in progress, completed, rolled back, blocked) with per-vendor pre-flight and post-flight checklists, step-by-step runbooks, change-request drafting and an audit trail; per-device / per-group / per-vendor CSV and JSON reports. Guardrail: a Panorama-managed Palo Alto firewall is never planned above its Panorama's PAN-OS version. MMIT never pushes firmware or reboots a network device. CSRF on every POST; Network (and global admins) change plans and groups, ISSO may also edit baselines, Auditor / PM / Server read.

### Fixed
- PAN-OS / Panorama SWInstall jobs can finish FIN/FAIL while the details say "Software installation of version X successfully completed. Please reboot"; MMIT now treats that as a finished install (reboot + verify_online still prove the result). tests/test_panos_install_quirk.py.
- a PAN-OS reboot refused with "User not authorized" (custom role with XML API op only) now explains that the role needs a CLI role (e.g. panorama-admin) or a superuser admin; web UI Operations alone is not enough. tests/test_panos_reboot_denied.py.
- **Network patching: real-device edge cases found by read-only lab pre-flight**:
  FortiOS HA configured (a-p / a-a) with only one member up is no longer reported as "config OUT OF SYNC" and no longer blocks the pre-flight; it passes with a
  non-blocking **HA peer present** warning (single-unit upgrade, traffic outage). PAN-OS XML errors returned with HTTP 4xx (for example 403 "User not authorized"
  for a superreader running `request system software check`) now show the device's message instead of a generic HTTP client error, and a failed
  `request system software info` adds a non-blocking **Software list** warning (path planned from known trains). `scripts/netpatch_live_verify.py`:
  `--vendor panos-solo` pointed at a Panorama (model Panorama / M-series, family pc / m) is now seeded as Panorama, so MMIT applies the Panorama rules
  (managed firewalls must stay at or below the target); placeholder serials such as `unknown` (unlicensed PA-VM) are no longer masked, which garbled every
  "unknown" in the output; the loopback test transport handles PAN-OS 4xx XML errors like the real client.
- Every page (and the mobile on-call page) now declares an inline icon, so browsers no longer request `/favicon.ico` and log a 404 console error on each page load (found by the live Network patching browser E2E).
- Test harness: `tests/run_all.sh` runs unit tests with a clean `PYTHONPATH` (the e2e CSRF auto-patch made "POST without CSRF is refused" unit tests fail under the harness); new `tests/e2e_netpatch_browser.py` (Chrome/Playwright, skipped when absent) covers Network patching end to end: sidebar, all five tabs with zero console/page errors, Panorama-before-firewall guardrail block and clear, change drafting, runbook and CSV/JSON downloads, role matrix and CSRF.
- Linux agent 2.4.2: on dnf hosts (Rocky / RHEL / Alma 9 and 10, Fedora) the pending-update **Current** column is now filled. The agent reads the installed EVR from `rpm -qa` (epoch kept the way dnf prints it, `.arch` suffix matched exactly first, then by name); packages that are not installed yet stay blank. All agents and the server's agent version move to 2.4.2 so 2.4.1 agents show **Update available**.

## 0.35.0-beta.2 - 2026-12-12 (Public Beta)

### Changed
- Version 0.35.0-beta.2 (still a Public Beta). Linux / macOS / Windows agents and the server's agent version move to 2.4.1 (the os-release fix below), so existing 2.4.0 agents show **Update available** and can take the one-click update.
- README: new **Tested platforms** table (alphabetical) listing what was live-tested on each OS: Fedora 45, Rocky Linux 9.9, Rocky Linux 10.3, Ubuntu 24.04 and Windows Server 2025. Short summary in `install/server/INSTALL.md` and a pointer from the User Guide.

### Fixed
- Linux installer on RHEL / Rocky / Alma 9: the venv was built on the system Python 3.9, so the service crash-looped (`TypeError: unsupported operand type(s) for |`) while the installer still printed success with HTTP 000. It now picks Python 3.10+ (python3.13/3.12/3.11/3.10, or `MMIT_PYTHON`), installs `python3.12` (or `python3.11`) with dnf when needed, rebuilds a venv built on a too-old Python, and exits non-zero with the last service log lines when the health check is not HTTP 200.
- Linux agent: OS name/version/ID were blank on Python 3.9 hosts (Rocky / RHEL 9) because `platform.freedesktop_os_release()` is 3.10+; it now falls back to parsing `/etc/os-release`. New `tests/test_agent_os_release.py`.

### Tested
- Rocky Linux 9.9 and 10.3 (SELinux enforcing, firewalld on): native standalone install, rootless Podman container (uid 999), agent inventory / `dnf check-update` / security-advisory collection. 0 AVC denials.

## 0.35.0-beta.1 - 2026-12-11 (Public Beta)

### Security
- Removed the blanket `/agents/` CSRF exemption: `/agents/{id}/rotate` and `/agents/{id}/revoke` now require a CSRF token (machine routes under `/api/agent/*` are unchanged). Revoking an enrollment token now needs Server / Network / ISSO / Admin. New `tests/test_agents_csrf.py`.

### Added
- Linux installer: Fedora / RHEL (dnf) as well as Debian / Ubuntu (apt); `--port`, `--prefix`, `--service`, `--bind`, `--standalone`, `--skip-content`, `--accept-license`, `--uninstall [--purge-data]`. Web app always runs as `mmit`.
- Windows installer `install/server/install-windows.ps1` (venv, Scheduled Task as LocalService, `-Port`, `-InstallDir`, `-TaskName`, `-OpenFirewall`, `-Uninstall`).
- Single-container installer `install/container/install-container.sh` (Docker or Podman, `--port`, `--uninstall`); image honours `MMIT_PORT`.
- `scripts/build_beta_release.sh`: release bundle + `SHA256SUMS.txt`, optional Ed25519 signing.
- New README and a full `docs/USER_GUIDE.md` covering every sidebar section.
- `tests/test_public_scrub.py`: public scrub audit (forbidden words stored only as hashes, no private lab IPs).

### Fixed
- Container installer `install/container/install-container.sh` and Linux installer `install/server/install.sh`: the `/login` health check now follows redirects (`curl -L`), so a fresh install (which redirects `/login` to `/setup/first-admin`, 303 -> 200) reports healthy in seconds instead of waiting about 90 seconds and, for the container installer, exiting 1. The Windows installer already follows redirects.
- README, User Guide and release notes: verify commands now run from the download folder (`python3 mattsmasterittool-<version>/scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig`, with `--pubfile` before `verify`) and use `sha256sum -c --ignore-missing`, so skipping the `.zip` or `.tar.gz` no longer shows a missing-file error. What `SHA256SUMS.txt` and the signed `SHA256SUMS` cover is explained.

### Changed
- Version 0.35.0-beta.1 (Public Beta). "Get the latest version" now points to the public network-tools folder.
- Docs and examples use RFC 5737 / example.com placeholders; demo site names are generic; stale screenshots removed.

## 0.34.0 - 2026-12-11

### Added
- **Click-only agent self-update** on /monitoring/agents. Every active agent older than the server's agent version shows **Update available (→ 2.4.0)** with either "remote update ready" (the agent advertises the agent_update capability) or "Re-run installer once to enable 1-click remote updates" (agents older than 2.4.0 have no self-update handler, so no button is offered). Admins get a per-agent **Update agent** button and **Update all outdated**. Both are CSRF-protected and audit-logged, and they only queue an agent_update job in the existing outbound-443 pull queue. MMIT never updates an agent on its own: there is no schedule, startup or check-in trigger.
- **Agent script endpoint** /api/agent/script/<py|windows> (plus /manifest), authenticated with the agent's own key (X-Agent-Token or Authorization: Bearer; revoked keys refused). It returns the exact script bytes with X-MMIT-SHA256 and X-MMIT-Agent-Version. The agent_update job carries target_version, sha256, size and the download path.
- **Linux / macOS agent 2.4.0** (mmit_agent.py): on agent_update it downloads with its key and refuses on any SHA-256 mismatch (job or header), wrong version, foreign path or Python syntax error (compile()), leaving the running script untouched. It then keeps <script>.bak-<old version>, swaps the file with os.replace, reports Done and exits so systemd (Restart=always) or launchd (KeepAlive) starts the new version.
- **Windows agent 2.4.0** (mmit-agent.ps1): same flow with Invoke-WebRequest + Get-FileHash, the PowerShell parser (Parser::ParseInput) and [IO.File]::Replace with a .bak-<old version> copy. The next scheduled run (within a minute) starts the new version.

### Changed
- **One agent version for every platform: 2.4.0** (Linux, macOS, Windows; server AGENT_VERSION), so /monitoring/agents compares against a single number.
- **Branding:** the sidebar subtitle now reads **Matt's Master IT Tool** (login, README and About already did). NOTICE, the legal notice and the container label credit "Matt (firehuge)".
- **install-linux.sh:** the non-root mmit-agent user owns /opt/mmit-agent, and the unit adds ReadWritePaths=/etc/mmit-agent /opt/mmit-agent (still User=mmit-agent, ProtectSystem=strict, NoNewPrivileges).

### Security
- The optional root patch helper (MMIT_ENABLE_PATCHING=1) now runs its own root-owned copy, /usr/local/lib/mmit-agent/mmit_agent_patch.py, and never the agent-writable /opt/mmit-agent script. Re-running the installer refreshes that copy and migrates existing helpers. Agent self-updates do not touch it.
- agent_update can't be queued from /patching/queue. Only admins can queue it, from /monitoring/agents.

## 0.33.0 - 2026-12-11

### Added
- **Config backup export** (/netcfg/exports, global admins only; "Config backup export" under Assets & Network, plus links from Config backups and Offsite copy destinations). Copies the latest stored config of every device off the MMIT server to new destination types, alphabetical: **FTP / FTPS** (FTPS explicit TLS by default with certificate verification, Plain FTP with a clear warning, passive mode), **Git** (HTTPS with an encrypted token / PAT, or SSH with an encrypted deploy key; branch, base folder, commit author) and **SFTP** (password or SSH private key, optional pinned host key as a SHA256 fingerprint or known_hosts line). The existing S3 / Azure / Oracle offsite copy queue is unchanged.
- Top-down folder tree: <base prefix>/<site>/<vendor>/<device>/YYYY/MM/DD/<device>_<date-time>_v<version>.<ext> plus <base prefix>/<site>/<vendor>/<device>/latest.<ext>. On Git, git log -p latest.cfg shows every config change. Every path segment is sanitized ('..', leading '/', unsafe characters); devices with the same name in one site and vendor get the asset id appended.
- Unchanged devices are skipped with per-destination SHA-256 tracking (and a content check on Git), so a repeat sync uploads nothing and creates no empty commit. Banner-only / incomplete versions are skipped. Uploads go to a temporary name and are then renamed.
- Per destination: **Test connection** (checks reachability and login and reports the host key, uploads nothing), **Sync now**, **Sync all enabled destinations**, Edit (secrets show "Saved — leave blank to keep"), Enable / Disable, Delete (remote files are left alone). Background run with a per-destination lock. Run history records exported / unchanged / skipped / errors, duration, Git commit and a redacted error summary, with a JSON view per run. Everything is audit-logged.
- **Opt-in schedule** per destination: OFF by default, every 4 / 6 / 12 / 24 hours or daily at a local time. It never runs at startup, does nothing when disabled and skips a missed window.

### Security
- Passwords, tokens and SSH keys are encrypted at rest (same helper as the cloud / offsite secrets) and never shown again in HTML or JSON. Git credentials reach git only through a temporary GIT_ASKPASS helper or GIT_SSH_COMMAND key file in a private temp folder (0600 files, removed right after). Git runs with no global config, no credential helper and no hooks. The remote URL is never written to .git/config, URLs with embedded credentials are refused, and every error is redacted (tokens, URL userinfo, private keys) before it reaches the UI, the run history or the audit log. Per-destination working repos live in DATA_DIR/git-exports/<id>, owned by the service user.

## 0.32.0 - 2026-12-11

### Added
- **Admin Master CMDB Sync** (/cmdb/sync, admins only; "CMDB Sync" under Assets & Network). A **Sync All to CMDB** button on /cmdb (CMDB list) and /monitoring pulls fresh data from every source in one pass, with per-source checkboxes (alphabetical): Agents (queue immediate inventory refresh), Certificates (TLS & Device API), Device API (firewalls & appliances), SNMP (sysDescr / OS / serial / interfaces), SSH (read-only facts), Topology (links & neighbors). Device reads are read-only; agents get a refresh_inventory job over their outbound 443 check-in.
- Optional scope (All, or Customer / Asset type / Site) and **Refresh OS / model / serial even if manually edited** (OFF by default, so hand-typed values are kept).
- **Sync Now** on each asset page (/assets/<id>; /cmdb/<id> redirects there) refreshes one asset from every source.
- Background worker with bounded concurrency, a single-run lock, run history (cmdb_sync_runs) and per-asset results (cmdb_sync_results), live status JSON (/cmdb/sync/runs/<id>/status), auto-refreshing progress, and a CSV export for each run. When an agent finishes a sync's refresh job, the result row updates with the new kernel / OS.
- **Synced facts** card on the asset page (hostname, kernel, arch, sysLocation, interfaces, agent version and so on).
- **Opt-in schedule** (OFF by default): every 4 / 6 / 12 / 24 hours, or daily / on a weekday at a local time, with its own sources. Never runs at startup, does nothing when disabled, and skips a missed window instead of running late. Schedule changes and manual runs are audit-logged.

### Fixed
- An OS upgrade reported by the agent now always replaces the auto-populated CMDB OS, including the kernel-suffixed string that the inventory wrote (before, it could stay on the old release). MMIT tracks which values automation wrote (cmdb_field_src), so values typed by hand stay as they are.

## 0.31.0 - 2026-12-11

### Changed
- **Sidebar**: the nested "More (N)" expander is gone. Expanding a section (Service Desk, Assets & Network, Monitoring, Security & Compliance, Operations, Reports, Admin) lists every page you can open in one alphabetical list. app/nav.py items are (href, label, groups); `menu_for` returns one `links` list per section.

### Added
- **Linux agent 2.2.0**: OS details (pretty name, version, kernel, arch), installed packages (dpkg-query / rpm -qa, with publisher and arch), pending updates (apt-get -s upgrade / dnf check-update + dnf security advisories; read-only), reboot required (/var/run/reboot-required or needs-restarting -r). Sent on startup, about hourly and when MMIT asks, so the 60-second heartbeat stays small. The systemd unit gains StateDirectory / CacheDirectory so dnf works under ProtectSystem=strict.
- **Windows agent 2.3.0**: OS caption / version / build / arch, installed programs from the 64-bit and WOW6432Node Uninstall keys, pending Windows Updates through the Microsoft.Update.Session searcher (background job, 240-second timeout, read-only), RebootPending / RebootRequired flags.
- **Agent job queue (outbound 443 pull model)**: MMIT queues refresh_inventory, patch_dry_run and patch_apply jobs; the agent picks them up on its next check-in and posts results to /api/agent/job-result (an agent can only report its own server's jobs). patch_apply needs a host opt-in at install (MMIT_ENABLE_PATCHING=1): on Linux a root-owned mmit-agent-patch.path/.service helper runs fixed apt-get / dnf upgrade commands; the agent itself never runs as root. Full stdout/stderr is stored in patch history.
- **CMDB population**: agent inventories fill asset_packages (source=agent, publisher, arch; the same table credentialed scans use) and the asset's OS field (hand-typed values are kept). The asset page gets **Patch status** and **Installed software** cards.
- **Software inventory** (/software, Assets & Network): filter by software name, server, patch group, OS family and publisher; By Software (title + version + install count, click for servers) and By Server views; Export CSV matches the filters.
- **Server patching** (/patching, Operations): Windows and Linux servers only (network devices are a later phase). Patch groups (name, description, OS scope, maintenance day/time, reboot policy Never / Prompt-manual / Reboot if required; automatic schedule **off by default**, a missed window is never caught up), compliance tiles and per-group/per-server compliance (compliant = 0 pending security updates), Patch Compliance CSV, Refresh / Dry-run / Queue patch run (typed PATCH confirmation) per server or group, Create Change Request (Draft Normal change with the pending update list, servers linked, Server approval), job detail pages with captured output.
- tests/test_patching_software.py; docs/test-cases/patching-and-software.md.

## 0.30.0 - 2026-12-11

### Added
- **IPsec tunnel management** (/ipsec) with two tunnel types:
  - **Managed <-> Managed**: pick Side A and Side B from CMDB network devices; peer IPs auto-fill from the CMDB (editable); MMIT renders **matching Side A and Side B configs**.
  - **Managed <-> External partner**: Side A is a CMDB device; the partner's organization, contact (name, email, phone), vendor/device, peer IP, subnets, ticket reference and notes live on the tunnel. MMIT renders Side A's config and a **Partner Handoff Sheet** (Markdown download + printable HTML) with the agreed IKE / Phase 1 / Phase 2 parameters, peers, subnets / traffic selectors, DPD, tunnel interface IPs and contacts. **The PSK is left out by default** with an out-of-band reminder; a platform admin can include it only by ticking an explicit check box.
- Tunnel form: route-based or policy-based, IKEv1 / IKEv2 (default IKEv2), Phase 1 encryption / integrity-PRF / DH / lifetime, Phase 2 encryption / integrity / PFS / lifetime, DPD on/off + interval, outside interface, tunnel interface and tunnel IP per side, local / remote subnets, statuses Active / Decommissioned / Down / Planning / Waiting on Partner (alphabetical).
- **Config generators** (copy and download buttons; copy-only, never pushed), alphabetical: Cisco FTD (FDM steps), Cisco IOS-XE (VTI or crypto map; IKEv2 or ISAKMP), FortiGate, **Generic / Other (vendor-neutral)** (a complete configuration sheet with crypto, peers, selectors, DPD / NAT-T and a routing / firewall checklist for untested platforms such as Check Point, SonicWall, Meraki, Ubiquiti or cloud VPN gateways, instead of guessed syntax), MikroTik RouterOS 7, Palo Alto PAN-OS, pfSense (GUI steps), VyOS. Syntax follows the lab-proven patterns of the standalone IPSEC-Tunnel-Maker, which stays its own tool. New pure module app/p4/ipsecgen.py.
- **PSK handling**: "Generate 32-char PSK" button (browser crypto RNG), Fernet-encrypted at rest, masked by default with an audited admin-only Reveal; configs and Change Requests always show <PSK>; downloads include the key only when a platform admin asks (include_psk=1).
- **Create Change Request** button: a Draft Normal change with the Side A / Side B summary and both generated configs (PSK placeholder), both devices linked as change items, Network approval step, back-out text.
- **Check tunnel status** button (click-only, read-only, never in the background): PAN-OS "show vpn flow", FortiGate /api/v2/monitor/vpn/ipsec, VyOS "show vpn ipsec sa", MikroTik active peers, pfSense "swanctl --list-sas", IOS-XE "show crypto ikev2 sa" / "isakmp sa" through each device's saved read connection; Cisco FTD reports Unknown (FDM has no read-only VPN status call). Stores Up / Down / Unknown with per-side detail and time.
- tests/test_ipsec_manager.py; docs/test-cases/ipsec-tunnels.md.

### Changed
- Topology map: a Managed <-> Managed tunnel links the two chosen devices directly (not only by peer-IP ownership); Decommissioned tunnels are not drawn (Draft / Disabled still are not). Saving or deleting a tunnel re-links the map offline (no device contacted).
- Existing tunnels migrate in place (new columns; old rows become Managed <-> External partner; statuses Draft / Ready -> Planning, Pending customer -> Waiting on Partner, Disabled -> Decommissioned).
- The PSK is no longer shown in clear text on the tunnel page for admins (Reveal button instead); tests/e2e_ipsec.py updated.

## 0.29.1 - 2026-12-11

### Added
- **Topology view filters** (saved in this browser): the legend is now a row of clickable link-type pills with counts (ARP / MAC, CDP, DCIM cable, IPsec tunnel, LLDP, MikroTik MNDP, On LAN subnet, Route next hop, Shared /30 or /31). Node filters: preset All / Network core only (firewalls, routers, switches, load balancers) plus Show servers / hosts, Show subnet hubs and Hide isolated nodes, so hiding the LAN-subnet layer no longer leaves loose host dots.
- **Layout** selector: Tiered (Clean) (firewalls and IPsec partners, then routers / switches / load balancers, then subnet hubs, then servers / hosts; rows ordered by their neighbours, sized by label width and wrapped so labels never overlap) and Force (Spread) (stronger repulsion, longer links and a label-sized collision box). New Fit to view and Reset layout buttons next to Re-layout; dragged nodes stay pinned per layout.
- **Collection sources** panel next to Collect now: switch SNMPv3, Device API, SSH, Config backups, IPAM subnets, DCIM cables and IPsec tunnels on or off (saved; Save only stores the choice and redraws without collecting). A source that is off is neither collected nor drawn, and the banner says "off". Collect automatically stays off by default.
- **Exports** that match what is visible (Export menu, alphabetical): JPEG and PNG (2x, theme background filled so JPEG is never black, optional title and legend), SVG (standalone, colours resolved, no CSS variables), JSON, Lucidchart CSV (GET /topology/export/lucid.csv, standard Process / Network diagram import columns) and Visio (GET /topology/export.vsdx, a real .vsdx package written with the Python standard library: a shape per device with role-based shapes and colours, glued connectors per link; opens in Microsoft Visio and imports into Lucidchart).
- New module app/p4/topoexport.py (filter rules, tiered layout, .vsdx and CSV writers).

### Changed
- The link-type legend, the page and the exports read one list of link types.
- Tests: tests/test_topo_multisource.py (per-source toggles, view filters, tiered layout, .vsdx parts and connectors, Lucidchart CSV, page controls) and tests/e2e_topo.py (exports and the sources panel while logged in).

## 0.29.0 - 2026-12-11

### Added
- **Multi-source topology map** (/topology): "Collect now" reads every source MMIT already has instead of needing SNMPv3 on every device. All reads are read-only and use short timeouts; nothing on a device is changed. The result banner and the page header list what ran, for example "SNMPv3: 0 (no asset has SNMPv3 credentials) · Device API: 4 ok · SSH: 4 ok · Config backups: 11 parsed · IPAM subnets: 2 · Links: 30".
- Device API collection through the asset's saved read-only connection (never the write credential; tenant and CMDB-host guards; Panorama skipped): PAN-OS firewalls, FortiGate, F5 BIG-IP, Cisco FTD; an endpoint a model lacks degrades to "not available" instead of failing the run.
- Read-only SSH collection: Cisco IOS-XE, VyOS, MikroTik, pfSense.
- Offline parser for stored configuration backups (latest per asset; Panorama templates skipped) that infers shared /30 and /31 point-to-point links and static-route next-hop links.
- IPAM and inferred shared subnets as LAN hub nodes (demo assets and demo subnets never drawn).
- IPsec tunnels in the map: managed-to-managed is one link; a tunnel to a partner MMIT does not manage is an external-partner node (no keys). Draft and Disabled tunnels are not drawn.
- Link types are coloured and styled separately (LLDP, CDP, MNDP, ARP/MAC, ARP, /30 point-to-point, route, LAN subnet, DCIM cable, IPsec) with a legend and hover tooltips showing the source and interface/IP details.
- "Collect automatically" check box on the topology page (off by default; never at startup).
- Neighbor API (/api/topology/neighbors) also accepts mndp, ifaces and routes.
- New module app/p4/topoparse.py (pure parsers) and tests/test_topo_multisource.py; docs/test-cases/topology-map.md.

### Changed
- The topology canvas, nodes, labels and tooltips use the theme variables, so they follow Dark mode (the canvas was a bright white box).
- Collected data is stored per asset and per source (new table topo_src; the old topo_raw rows are migrated once and the table is emptied). topo_links gains src, info and b_kind. The migration is idempotent.
- The Settings label for scheduled topology collection now names all sources. Scheduled polling is still OFF by default.

## 0.28.0 - 2026-12-11

### Added
- **Device-API certificate inventory in "Check all certificates now"** (/certmon) and the scheduled check (still OFF by default): every asset with a saved read-only device connection has its certificate store read through the vendored adapters (PAN-OS firewalls and Panorama, FortiGate, F5 BIG-IP, Cisco FTD, Cisco IOS-XE, MikroTik, pfSense, VyOS). Each certificate is stored with source device-api, its location, what uses it (SSL/TLS service profile and the service behind it, client-ssl, SSL VPN, admin GUI, httpd), subject, issuer, SHA-256 and expiry, and goes through the same tiered CERT_EXPIRING / CERT_EXPIRED / CERT_RENEWED / CERT_REMOVED alerts.
- Noise rules for device stores: CA certificates only when used and never when expired (badge "· CA"); vendor system trust-store entries skipped; unused vendor defaults and unused certificates expired over 30 days ago shown as "not alerting"; the same certificate under several names is one row ("also stored as ..."); a certificate that is also the TLS Probe row alerts once.
- F5 / FTD metadata-only inventory rows (no PEM) are recorded.
- tests/test_certmon_device.py.

### Fixed
- Panorama assets read Panorama's own certificate store (were read as a firewall and returned nothing).
- Certificate role also comes from BasicConstraints (Fortinet CA certificates were treated as leaf certificates).
- CERT_WEAK is state-based: one open alert per certificate instead of a re-fire every hour.
- Leftover open CERT_EXPIRY alerts (replaced by tiered alerts in 0.27.0) are closed once on upgrade.
- The device-API read uses the same saved-connection checks as Cert Automation (tenant and CMDB-host guard; never the write credential).

## 0.27.0 - 2026-12-11

### Added
- **Monitored SSL Certificates** (/certmon and an "SSL certificates" card on every asset): one view of every watched certificate with plain-English status (Healthy / Expiring Soon / Critical / Expired), source badge, SHA-256 fingerprint, key, days left and a one-click "Renew in Cert Automation" link. Right source per device type:
  - **TLS Probe** for firewalls, load balancers and appliances: read-only handshake on the asset's watched TLS ports ("Check certificates now" per asset, "Check all certificates now", or an opt-in schedule that is OFF by default and never runs at startup).
  - **Device API**: the device's own certificate store read through its saved Config-backup connection (vendored ACR adapter inventory; manual click, read-only).
  - **Windows agent 2.2.0**: reports LocalMachine\My leaf certificates on check-in (public certificate bytes only; IIS/WinRM HTTP.sys bindings tagged; CA and long-expired certs skipped).
  - **Linux agent 2.1.0**: reports public X.509 certificate files from watched paths set on the asset page plus common nginx/apache/letsencrypt locations; never opens key files and sends only the first CERTIFICATE block.
- **Tiered certificate alerts**: CERT_EXPIRING warning (30 d), high (14 d), critical (7 d) and CERT_EXPIRED (0 d); thresholds configurable. One alert per certificate (asset, source, target/thumbprint): repeated probes/check-ins do not spam, crossing a tier escalates, and a renewed, replaced (newer Windows cert) or removed cert auto-resolves with CERT_RENEWED / CERT_REMOVED. Alerts carry the cert's tenant and asset.

### Changed
- The old CERT_EXPIRY alert (60/30 days, re-fired every hour) is replaced by the tiered, state-based engine for the whole certificate inventory.
- TLS discovery rows are labelled tls-probe (was tls-discover).
- Dashboard shows high-severity alerts in red.

## [Unreleased]

## [0.26.0] - 2026-12-11
### Added
- **Certificate Automation: sign, change-gated push, read-back and rollback** (`/certauto`, new section "2b"):
  - **Sign staged CSR** from a CA profile. The built-in **Internal Lab CA** (one ECDSA P-384 / SHA-384 root per "MMIT internal CA" profile) signs the CSR. Its key is stored encrypted with the vault key under `DATA_DIR/certauto_ca`, never in git, and it is deleted with the profile. AD CS and ACME profiles have signer hooks that point to the new **Upload signed certificate** form, which is also the manual-CA path. The leaf must match the staged key. The signed leaf, chain and SHA-256 are stored, and each signing is audited.
  - **Push & verify:** refused (403) unless the linked change request is Approved, Scheduled or In Progress. Pending, Draft, Rejected or missing changes are refused with a plain-English message. The encryption-level gate runs again against the saved device facts, then again against the device's live identity (and the PAN-OS FIPS-CC check) before any change. For example, ML-DSA on 12.1 FIPS-CC or 11.x is a 400. Blocked attempts are logged and audited.
  - The push imports the certificate under a new `mmit-*` object name through the vendored ACR adapter and the asset's saved Config-backup connection. It never overwrites or binds anything, so management, GlobalProtect and service profiles are untouched. MMIT makes a partial commit of its own admin's changes only, then reads the object back from the candidate and running config and compares the SHA-256. The previous state (object absent, CA objects already present) is recorded in `certauto_pushes`. A read-back mismatch rolls back automatically.
  - **Roll back** (audited, RBAC + tenant enforced) removes the pushed `mmit-*` object and only the CA objects that push created, commits, and reads back to prove they are gone.
  - Live push is enabled for Palo Alto PAN-OS (lab-verified on 12.1.9 FIPS-CC and 11.1.6). Other adapters stay at stage/sign.
  - RBAC: Network, Server, ISSO and Admin can sign, push and roll back within their organization. Auditor is read-only. Help Desk gets 403.
- **Auto re-check on "Read device facts":** the compatibility verdict on the asset's latest inspection (per port) is re-evaluated right away, and the message lists old -> new verdicts.
### Fixed
- Plain `.venv/bin/pytest` now runs every unit test with no `PYTHONPATH=.`. `pyproject.toml` sets `pythonpath = ["."]` and `testpaths`. `tests/conftest.py` runs each script-style `tests/test_*.py` in its own interpreter, because sharing one process mixed their temp DBs. Server-backed `e2e_*` and `*_test.py` files are left to `tests/run_all.sh`.

## [0.25.0] - 2026-12-11
### Added
- **Certificate Automation** (`/certauto`, linked from Certificates; Assets & Network > More): ACR 1.0.1's certificate core and device adapters are vendored into `app/certauto/acr` (source commit recorded in `app/certauto/VENDORED_FROM.md`), so MMIT needs no separate ACR install. Encryption-level compatibility and policy check with plain-English PASS / WARN / BLOCK / UNTESTED answers (RSA 2048-4096, ECDSA P-256/384/521, ML-DSA-44/65/87; FIPS-CC, CNSA 1.0/2.0 flags) and a device matrix; manual read-only certificate inspection of a CMDB asset (issuer, expiry class, key type/size, FIPS-CC and CNSA readiness, policy findings); read-only device facts (version, FIPS-CC mode) through the asset's saved Config-backup connection; dry run, "Renew / Stage cert" (key + CSR in MMIT + Pending Approval change, never a push) and "Open renewal change request"; CA profiles (ACME / AD CS / internal CA / manual CSR) that reference the encrypted credential vault. Blocked levels (for example ML-DSA on PAN-OS 12.1 FIPS-CC or 11.x) are refused before any key is generated. RBAC: Network/Server/ISSO edit, Auditor read-only; tenant-scoped; every action is audited. Nothing runs on boot or on a schedule.
- About > Supported devices: "Cert automation" column and the alphabetical list of certificate adapters.
### Security
- The NTP root helper moved from mmit-owned `/opt/mmit/bin` to root-owned `/usr/local/sbin/mmit-ntp-apply` (unit, sudoers, installer and upgrade updated; the old copy is removed), so the non-root web user cannot change code that runs as root. New test: no root-run systemd unit or sudoers rule executes anything under `/opt/mmit`.

## [0.24.0] - 2026-12-11
### Added
- **Verified admin Install** (About > Check for updates): after a verified download (Ed25519-signed SHA256SUMS + SHA-256 match), a global admin can Install now or Schedule later, only after ticking the disclaimer. The web app (user `mmit`) only writes a request file; the root `mmit-update.path` / `.timer` helper re-verifies signature and hash, then runs the safe upgrade script (backup, health check, rollback). Scheduled installs can be cancelled; the last result is shown. Still never automatic.
- Releases are looked up in the public firehuge/network-tools repo by default (`MMIT_UPDATE_REPO` overrides; `MMIT_UPDATE_TOKEN_FILE` for a private-repo token kept outside git).
- **Windows watched services** (agent 2.1.0): the agent reports CertSvc, cloudflared, DNS, NTDS, W3SVC and WinRM when installed, plus names added on the asset page. The asset page lists them alphabetically with plain-English badges. A watched automatic service that stops fires `SERVICE_STOPPED` with Windows recovery steps; it auto-resolves (`SERVICE_RECOVERED`) when the service runs again.
### Fixed
- Backup & HA: the read-only standby middleware no longer reads SQLite on the event loop (a sync restore could freeze every request); manual and background standby syncs can no longer overlap; `/ha/health` answers from the cached role during a sync. `e2e_selfbackup` health checks use a real timeout.

## [0.23.0] - 2026-12-11
Merges the eight finished Nov 30 feature branches (BOD 26-02, CIS extras, rule references/OSCAL 1.2.3, time zones, evidence package, read-API scopes, TBM showback, property register) on top of the 0.22.x lab-hardening work.

### Added
- **CISA BOD 26-02 end-of-support edge devices** (`/assets/lifecycle/edge`): finds edge devices (network types reachable from the
  internet, or marked by hand on the device page), takes the end-of-support date from the EOL data MMIT already has, shows the
  directive deadlines (Feb 5, 2027 for devices on CISA's EOS Edge Device List, Aug 5, 2027 for all), flags supported hardware on
  end-of-support software (update now), keeps a replacement plan per device, imports CISA's list (CSV), and exports the inventory
  and removed-device CSVs for CISA reporting. (`tests/e2e_bod2602.py`, `tests/test_bod2602.py`)
- **CIS checklist extras**: an **Add to POA&M** button on failed checks and on manual checks not done yet (one item per device and
  control, made under the device's customer); a **SHA-256 and size** saved with every piece of evidence, re-checked on download (a
  changed or missing file is refused) and on the new evidence page (`/devices/{id}/checklist/evidence`, JSON with `?fmt=json`);
  and a **manual-check view** per device (`/devices/{id}/checklist/manual`) and across Palo Alto and FortiGate devices
  (`/checklists/manual`) showing what to check, what evidence to attach, and where each item stands. (`tests/e2e_cisextras.py`)
- **Read API scopes**: New OAuth2 scopes: changes:read, tickets:read, finance:read, software:read, licenses:read, audit:read, vulns:read, edge:read. New endpoints under /api/v1 (changes, tickets, finance, software, licenses, audit, vulns, edge-eos). Same customer limits as the other API calls. Paging with limit and after_id. Every API read is written to the audit log as api:<client id>. No credentials in any response.
- **IT cost showback with TBM 5.0.1 tags**: New page Finance > Cost showback (TBM) at /finance/tbm, with a CSV download. Costs are grouped by customer, TBM cost pool (9), tower (12) and solution. Showback only, nothing is billed. Sources: contracts renewing in the fiscal year, circuits without a contract (monthly x 12), device cost over 5 years, cloud costs. Default tags come from contract kind, device type and cloud service. A saved tag always wins. Tag changes are audited.
- **Property register: asset property and funding fields**: New page Devices > Property register at /assets/lifecycle/property, with a CSV download. Each device can hold a property tag (must be unique), acquired date and cost, funding source and fund code, PO, contract, custodian, location, capitalized flag, useful life and disposition. Physical inventory: "Seen today" records who, when and where. "Not found" marks the device missing. The page shows gaps (no tag, no custodian, no funding source, no inventory in 365 days, missing), totals by funding source, and straight-line book value. Changes are audited. Read-only roles and other customers can't edit.
- **Signed audit evidence package** (`/evidence-package`, ISSO and Auditor): one zip per customer, optional RMF system and period with
  OSCAL 1.2.3 + eMASS files, CKLB checklists and attestations, device inventory (no credentials) and EOS edge report, changes with
  their e-signatures and ledger check, drift and config hashes (no config text), vulnerability due dates, and the audit log.
  `manifest.json` lists every file's SHA-256 and is signed (Ed25519, `/approvals/pubkey.pem`); build and download are audited;
  upload a package to check it. (`tests/e2e_evidencepkg.py`)
- **Time zone per user** (`/me/timezone`, link in the footer): screens show times in the user's zone, else the site default set
  by a global admin, else America/Chicago. The server clock and stored times are not changed. Planned start/end times typed on
  change, freeze and on-call forms are saved in server time. Log message text, `<pre>`/`<code>`, attributes, plain dates, CSV and
  API output stay as stored. (`tests/e2e_timezone.py`)

### Changed
- **OSCAL 1.2.3**: SSP, POA&M and assessment-results exports are stamped OSCAL 1.2.3 (was 1.1.2) and checked against NIST's
  official 1.2.3 JSON schemas (bundled in `app/p4/data/oscal-1.2.3`) on every export. The response carries `X-OSCAL-Version` and
  `X-OSCAL-Valid`; `/grc/{id}/oscal-check` lists any schema errors. The SSP names the loaded catalog release.
- **NIST SP 800-53 Release 5.2.0**: labels name the catalog release; the library page warns when an older release is loaded.
- **Rule names**: docs and screens name the current rules (BOD 26-04, BOD 26-02, M-26-14, M-26-05); the revoked or rescinded ones
  (BOD 22-01, BOD 19-02, M-21-31, M-22-18, M-23-16) are only mentioned as replaced. The demo SI-2 control text no longer says
  "30 days". FEATURES.md log retention default corrected (183 days searchable, 365 days archive).

## [0.22.1] - 2026-12-11
Windows agent hardening from live installs on two Windows Server 2025 lab hosts.
### Fixed
- Windows agent 2.0.2 / installer / FIM script: "trust self-signed certificate" now uses a compiled certificate policy, so installs and check-ins work when run through WinRM, RMM tools or other non-interactive hosts (the old PowerShell callback failed with "no Runspace").
- Windows agent and installer allow TLS 1.3 when the OS supports it (TLS 1.2 fallback).
- Test-suite isolation: the update-check and enrollment-token unit tests no longer depend on the e2e environment.
- A newly enrolled agent host joins the default organization immediately (non-admins could not see it for up to 30 s).
- "Agent stopped" alerts name the right thing to check: the MMIT Agent scheduled task on Windows, launchd on macOS, systemd on Linux.
- Config drift: a Completed change covers new drift only for 30 minutes after it actually finished (not until its planned end), so out-of-band edits alert again.
- Certificate renewal: the deploy change lands in the certificate's organization, so the non-admin who renewed it can open it.
- CVE SSVC enrichment (CISA data from cveawg.mitre.org, hosted on AWS): the last sync time is saved, so restarts and upgrades no longer trigger a burst of up to 1,500 lookups; each CVE is re-checked at most weekly.
### Docs
- docs/test-cases/windows-agent-monitoring.md; config-drift-remediation.md now covers the unexpected-drift alert and the four non-admin change entry points.

## [0.22.0] - 2026-12-11
Small-team UX wave + live lab drills (ITIL, monitoring, CVE, config drift, Fedora RPM scan).
### Added
- Fedora / RHEL / CentOS / Rocky / Alma / Oracle / Amazon Linux vulnerability scanning from the vendor's own dnf security advisories (dnf5 `advisory`, dnf4 `updateinfo`); About lists the supported scan OSes.
- Findings open on **Fix available, by package**: one row per host + package (worst priority, CVSS, CVE count, installed → fixed) with **Open remediation ticket** covering all of that package's CVEs; *All findings* keeps the raw list.
- Guided new-change form: live readiness checklist, required marks, "use next hour" window, Save as draft.
- Live progress bar while a credentialed scan runs; dashboard badge **Scheduled scans: Off** (or what is on).
- Vulnerability finding → remediation ticket → change; completing the change re-scans the host and writes the result on the ticket.
- Monitoring recovery: DEVICE_RECOVERED alert, the DOWN alert is resolved, the incident gets a note and the recovery alert links it.
### Changed
- Scans and network sweeps never start on their own: built-in schedules are off (upgrade turns the seeded ones off once), missed runs are not caught up at startup, SNMP topology walks are opt-in.
- Outage alerts say **Agent stopped** (agent quiet for 3 missed 60 s check-ins, was 5 min) or **Host unreachable**; every outage and recovery is its own alert.
- Single-team installs get one organization: org-less records move in and staff become members, so engineers never hit a bare "Not found"; scope errors are plain English.
- Agent OS string refreshes on every check-in (a hand-typed OS is kept).
### Fixed
- SSH-key scan credentials failed for every key type (TypeError in key loading).
- Vulnerability finding status dropdown offered "Fixed", which returned HTTP 400.

### Fixed (found by the live drills)
- Vulnerabilities page returned an error after the grouped view was added (template variable clash).
- Opening a change from config drift, findings, certificates or tickets failed for non-admin engineers; those changes now inherit the asset's (or ticket's) organization.
- A change completed hours earlier no longer marks new config drift as "expected"; completed changes cover drift for 30 minutes after their end.
## [0.21.2] - 2026-12-11
Live lab re-check (patched TEST server, PAN-OS 12.1.9 FIPS-CC PA-VM, Panorama, PA-440, FortiGate, F5, C8000V, FTDv, VyOS, MikroTik, pfSense, Ubuntu 24.04 + Fedora 45 agents).
### Fixed
- Cisco IOS-XE config backup / rules / compliance pulls over SSH: a device that pauses more than 4 s before a large `show running-config` (many crypto PKI certs) was cut off and reported "no configuration content found". Interactive pulls now read until the final `end` (up to 20 s quiet). Other vendors unchanged.
- Agent enrollment: a token with a trailing CR/LF (pasted or piped from Windows/PowerShell) was refused as "invalid enrollment token". The Linux installer and the server now trim whitespace.
### Added
- About > Supported devices: every device family with Monitoring / Config backup / Rules / Hardening push methods, built from the connector tables (alphabetical), plus agent platforms.
- Linux agent 2.0.1 reports the distro name (e.g. "Fedora Linux 45 (Server Edition) · kernel …") instead of the libc build string; enrolling onto a discovered-only asset fills its empty OS field.
- Linux agent: Fedora listed with RHEL / Rocky / Alma (live-tested on Fedora 45 Server, SELinux enforcing).
### Changed
- Vendor pickers in alphabetical order: Add device, Config backup, Backups, DCIM PDUs.

## [0.21.1] - 2026-12-06

### Changed

- Update check (shared module, same as the other app tools): the "Include pre-releases" box starts ticked on a pre-release install; `MMIT_UPDATE_CAFILE` adds a trusted root for TLS-inspecting proxies; certificate errors now say what to do.

## [0.21.0] - 2026-12-06

### Changed
- **Check for updates** (About, global admins) is now one click with no separate opt-in toggle, and still never runs on its
  own (no background check, no telemetry). It reads `mmit-v*` GitHub releases, shows release notes, offers
  **Include pre-releases**, and **Download and verify** keeps the source tarball only if the Ed25519-signed `SHA256SUMS`
  verifies against the pinned MMIT key and the SHA-256 matches. Offline servers get a clear message and the
  **Get the latest version** link (now also in the footer). `MMIT_UPDATE_PROXY`, `MMIT_UPDATE_REPO`,
  `MMIT_UPDATE_TOKEN_FILE`, `MMIT_UPDATE_DISABLED`. CLI: `python -m app.updates`. Shared module `app/toolupdate.py`
  (identical in PAAT and Auto-Certificate-Renewal). `scripts/release.sh` publishes the signed checksums.


### Added
- **Tamper-evident audit log**: every audit entry is sealed into a SHA-256 hash chain within seconds, and the chain head is signed
  with the server's Ed25519 key. Database triggers make the audit table append-only. `/audit` (filter, fingerprints, CSV),
  `/audit/verify` (HTML or `?fmt=json`) shows the first changed or missing entry, and `/audit/head` gives a signed fingerprint to
  keep outside MMIT. (`tests/e2e_auditlog.py`)
- **Auditor accounts** (`/auditors`): read-only (every non-GET request refused), limited to the customers picked, with an end date
  (max 180 days; extend or end now). Expired accounts are signed out and deactivated automatically. A customer admin can create
  auditors for their own customers. The audit view for tenant users only shows people on their customers.
- **OMB M-26-14 log retention** (replaces M-21-31): logs searchable 183 days and retrievable 365 days by default. Older whole days
  move to gzip JSON-lines archives with a SHA-256 manifest (rows are deleted only after the file verifies); expired archives are
  deleted and logged. New page `/logs/retention` with a storage estimate vs free disk, one-click M-26-14 settings, and tenant-scoped
  search inside archived days. `/logs` warns when retention is shorter. Saving forwarding settings no longer resets retention.
  (`tests/e2e_logretention.py`)
- **Remediation rule per RMF system** (replaces hard-coded windows in ConMon 30/90/180 and GRC 15/30/90/180): CISA BOD 26-04,
  FedRAMP 2026 VDR (impact rating x likely exploitable x internet reachable, by class A-D; KEVs capped by BOD 26-04), custom days,
  or the old fixed windows. Used by the POA&M, OSCAL/eMASS exports, ConMon package and overdue counts, and the global POA&M export.
  Existing systems keep the old windows until an ISSO picks a rule (warning shown); new systems start on BOD 26-04. Audited.
  (`tests/test_remedpolicy.py`, `tests/e2e_remedpolicy.py`)
- **CISA BOD 26-04 vulnerability due dates** (replaces the revoked BOD 22-01 KEV-only dates): *Reachable from the internet* on
  each device, KEV status, CISA automatable / technical impact (SSVC from the CVE record, or set by an ISSO), and the clock start
  (KEV date or first found) give a due date from BOD 26-04 Table 1. New page `/vuln-due` with past-due filter, CSV, and a
  history of every due-date change. CVE list, device page and the vulnerabilities export/API show the new due date.
  Tenant scoped. See `docs/FEDERAL_COMPLIANCE.md`. (`tests/test_bod2604.py`, `tests/e2e_bod2604.py`)

### Security
- Accounts with no IT-staff role (no role at all, or only unknown/retired role names) are portal users, enforced server-side on
  every route: same customer allow-list as the Customer role, own tickets only, and a home page that explains why. The legacy
  `Security` role still maps to ISSO. (`tests/e2e_norole_portal.py`)
- `/ha/status` gives unauthenticated callers only `{"ok": ...}` (200 or 503). Detail needs a global admin session or the HA token.

### Fixed
- **CIS 1.7.1 IKEv2 post-quantum check** read a PAN-OS node that does not exist (`protocol/ikev2/pq/enable`), so every IKEv2
  gateway was reported "PQ off". It now accepts RFC 8784 PPK (`pq-ppk/enabled`) or RFC 9370 ML-KEM (`pq-kem/enable`) and lists
  which one each gateway uses. PAN-OS configs now report the full `detail-version` (for example 12.1.9). Found on a live 12.1.9
  PA-VM. (`tests/test_pan_pq.py`)
- A customer's operator could not raise a change from a ticket (500: the change lost the ticket's customer), and "Scan this
  asset now" returned 400 for tenant users. Both now use the device's/ticket's customer. (`tests/e2e_tenant_operator_flow.py`)
- Asset form: messages (for example SNMPv3 errors) were not shown, and tenant users had no customer picker (400 on save).
- Record tabs: links to a tab (such as "Close change") now open that tab.
- First login said "Welcome back"; empty charts showed odd axis labels; the new-asset breadcrumb showed "/0".
- Plainer wording on customer setup, Customers & API, and compliance library pages; next-step hints after adding a user or asset.
- Test suite: vuln-scan test no longer flaky (free ports, threaded mocks); tests that need public NIST content fetch it with
  `tests/fetch_test_content.sh` or self-seed synthetic content; unit tests run in `run_all.sh`.

### Added
- **ITIL Change Enablement** (ITIL 5 practice, detailed rules from the ITIL 4 practice guide; see `docs/CHANGE_ENABLEMENT.md`):
  - Change authority follows type and risk: peer review for low risk, then ISSO, then CAB for high risk. Emergency changes go to
    the ECAB and can be authorized retrospectively. Standard changes from an approved model are pre-authorized.
  - Readiness before approval: planned window, implementation plan, backout plan, and a test plan for high risk. A change that
    isn't ready is saved as a Draft and the record lists what's missing.
  - Five-question risk assessment that sets the risk and the approval route. Approvals reset if the type or risk changes
    after approval started.
  - State gates: no hand-set Approved, nothing starts unauthorized (except emergencies), no normal or standard work inside a
    freeze, closed records are read-only.
  - Close codes, actual start and end times, and a post-implementation review that is required for emergency, high-risk,
    failed or incident-causing changes.
  - Standard change catalog: models are e-signed by an Admin, reviewed every 12 months, and go back to Proposed on any edit.
    Four starter models are included as Proposed.
  - Change freezes (blackout windows) on the change schedule.
  - Incidents caused by a change.
  - Metrics: success rate, emergency %, standard %, time to approve, change-caused incidents, unauthorized changes, outstanding
    PIRs, and emergency changes awaiting retrospective approval.
  - Config drift outside an authorized change's open window is flagged as an unauthorized change.
- **CIS check registry** bound to the benchmark version:
  - CIS FortiGate 7.4.x 1.0.1: 45 checks. CIS Palo Alto Firewall 11 1.2.0: 62 checks.
  - Covers the benchmarks' Manual config items and the Automated items that are plain config checks.
  - License-aware N/A.
  - Read-only collector accounts that cannot see admin objects get INSUFFICIENT instead of a guessed result.
  - PAN certificate facts.
  - Live scored coverage on the lab: FortiGate 18 → 51 of 64 controls; PA-440 15 → 69 of 79; Panorama-managed PA-VM 0 → 69 of 79.
- **Read-only CIS evidence collectors:** FortiGate NTP status, firmware, policy usage and license status; PAN-OS license info.
- **ISSO attestation** for CIS semi, human and Manual items:
  - Propose, then an ISSO e-signs with a password re-check and separation of duties.
  - The signature is refused if the evidence changed after the proposal.
  - Expiry per check.
  - Drift-triggered re-review from scans and config backups.
  - Queue at `/checklists/attestations`.
- **Hardening push** (`/harden`, Network/ISSO roles): selected failed checks are applied to the device with an exact snapshot, re-checked, and revertible. Palo Alto standalone (direct XML API, own-lock + partial commit), Panorama-managed firewalls (Panorama template, then push only to that serial; refused unless the template is In Sync), Panorama itself, and FortiGate (REST PUT). Uses a separate **write credential** (`api_write`, encrypted) — scans and compliance never use it. Already-compliant settings are skipped (no write, commit, or push). Respects foreign config/commit locks. 401/403 from a FortiGate explains the API user's trusted hosts.
- **Cisco Firepower FTD (FDM REST)**: Monitoring poll, read-only settings/rules export for config backup and drift (token revoked after each session), and 9 FTD compliance checks.
- **VyOS, MikroTik RouterOS and pfSense** (read-only SSH exec, one command per exec channel, no configure mode): Monitoring poll (version, model, host name, serial/uptime), config backup with drift (VyOS `show configuration commands`; RouterOS `/export terse` plus `export verbose` of the hardening-relevant menus so defaults are visible; pfSense `/conf/config.xml`), compliance checks (VyOS 10, RouterOS 16, pfSense 10), and firewall-analyzer rule retrieval (VyOS firewall chains and groups, RouterOS filter rules and address lists, pfSense filter rules and aliases). Add-device wizard has least-privilege setup steps for each.
- Firewall-analyzer **rule retrieval for Cisco IOS/IOS-XE** (extended ACLs, applied interface/direction, object-groups), **F5** (LTM virtual servers and AFM rules) and **FTD** (access rules, network/port objects and groups).
- **Global (internal / MSP) contacts** in the contact directory for global administrators (contact with no customer). Tenant users never see or edit them.
- Per-tenant **customer contact directory**: name, title, email, phone(s), notes, active flag, and multi-select role tags from an editable list seeded with Project Manager, Finance, Service Delivery Manager, Application Owner, Network, Security, ISSO, CISO, ISSM, Executive Sponsor, Technical POC, and After-hours/Emergency. A contact can be marked primary for a role. MSP global admins can filter, search, and CSV-export across tenants (scope is honored). Tenant users with edit permission can add or edit only their own tenant's contacts. The **Update our contacts** page is a simple in-app form for customer users. The contact list appears on the customer page and in the customer report. Contacts are reference data only — MMIT does not send email or notifications from the directory.
- Per-customer **charge codes** (code, description, start/end dates, status, default flag) that can be selected on tickets, projects, and budgets/contracts. Shown on the customer page, customer report, and exports. Tenant-isolated.
- Design note only (no build): `docs/design/customer-intake.md` for a future new-customer intake form with admin-configurable required vs optional fields.
- Design only: `docs/design/access-model.md` describes MSP Teams, customer Groups, role templates, the tenant picker, enforcement, Effective access, audit, and a no-access-change migration. Not implemented in this change.

- Every CMDB asset has explicit **Hardware EOL** and **OS EOL** fields (each with source, source tier, and checked-at). Virtual assets (detected from type / hypervisor / cloud / VM SKUs, or a manual toggle) show Hardware EOL as N/A (virtual) and exclude it from **Overall EOL**, which is the earliest applicable date. Accept and fill writes the two tracks separately. Existing `eol_date` values are migrated (physical → hardware, virtual → OS) with an ambiguity flag — data is not dropped.
- Curated FortiGate hardware matching accepts FortiGate-61E / FG-61E / FGT61E / 61E. FortiGate-61E dates are included from a third-party (unofficial) checker and labeled as such; official FortiCare export was not fetched (login required). FortiGate-40F is listed with no invented dates (official EOO/EOS not published).
- **SNMPv3 only** for monitoring, discovery, topology, port walks, and PDU polling. Per-asset (and optional per-tenant vault profile) settings: username, security level (authPriv default; authNoPriv only with an explicit warning acknowledgement; never noAuthNoPriv), auth protocol (SHA-256 / SHA-512 preferred, SHA-1 legacy warned; no MD5), privacy protocol (AES-128 / AES-256; no DES). Passphrases are encrypted at rest with `secrets.key` and are never shown back.
- Isolated `e2e_browser_forms` sweep: major HTML forms POST with cookies and a hidden `csrf_token` only (no `X-CSRF-Token` header), plus an optional Playwright/Chrome crawl for JS errors on key pages.
- CMDB asset detail/edit page shows the normalized vendor lifecycle block (End of Sale, End of Software Updates, End of Support, Overall EOL with vendor term, source, and checked-at), a **Look up lifecycle dates** button, pending/unaccepted previews, PAN-OS/OS software EOL when data exists, and an **Accept and fill** button (explicit click) that writes selected dates and the CMDB End-of-life field (mapped to Overall EOL, hardware preferred).

### Fixed
- CIS XCCDF import labels Automated and Manual items correctly (title suffix, else check-content-ref), and takes the control number from the rule id.
- Device checklist page took about 45 s on large libraries. The STIG carry-forward badge lookup scanned every control in every framework with one query per control. It now reads only the asset's frameworks, in 2 queries.
- **Config backup corrupted XML**: the CLI-prompt filter dropped any column-0 line ending in `>` (for example `</pfsense>` or `</config></result></response>`), so every stored PAN-OS and pfSense XML backup was unparseable. Prompts never start with `<`, so XML lines are now kept. Existing versions stay as they were; the next pull stores a valid copy (one drift record per device from the format change).
- **Contacts for a global administrator with no customer** (`/contacts/update`) returned raw JSON `{"detail":"No customer is in your scope"}`. The page now opens, offers Global contacts, and users without a customer see a plain explanation.
- **Browser errors**: any HTTP error on a page load or HTML form post now renders a readable page with the reason, a Back link and the same status code. API, OAuth and JSON clients still get JSON.
- **OAuth2 `/oauth/token`** was blocked by the browser CSRF check (403) for real machine clients; it authenticates with the client secret and is now exempt. The e2e harness had hidden this because it injects CSRF into every httpx client.
- **Panorama-managed PAN-OS**: backup, compliance and rule retrieval use the effective running config (local + pushed), not local running only (pushed rules were missing; retrieval failed with "no rules"). Panorama compliance scores Panorama's own settings, not its templates. Pushed values carrying Panorama `ptpl` metadata no longer read as MISSING.
- **F5**: API backup authenticates with username/password (was "no API key"); compliance now runs (13 checks); SSH poll works when the login shell is tmsh.
- **Cisco IOS-XE**: Monitoring poll reports host name, model and serial; compliance scores all 11 checks from a complete running config instead of INSUFFICIENT.
- **FortiGate**: compliance uses the full SSH configuration when the API backup is refused; FortiOS 7.4 hides `strong-crypto` and shows an empty `config system fips-cc` block, so FGT-06 and FGT-07 now read those values from CMDB (read-only GET) instead of reporting a false MISSING.
- FTD export drops traffic hit counters so backups do not drift on every pull.
- `e2e_device_remed_loop` seeds its own STIG framework (passed only after a STIG import ran earlier in the suite).
- Firewall analyzer: FortiGate `show full-configuration` nests blocks such as `config quic` and `config realservers` under `config firewall vip`. The parser used to treat any `end` as leaving the VIP section, so only the first VIP was registered and later VIP names referenced by policies were marked unresolved (Partial). It now keeps a section stack so every VIP/address in the parent block is counted. Palo Alto predefined regions such as `US` were already resolved; a lab retrieve of those remains Success.
- Browser login (and other HTML form POSTs): CSRF middleware no longer consumes the request body before FastAPI `Form()` runs. Native form submits that send `csrf_token` in the body (no `X-CSRF-Token` header) were getting a raw 422 JSON `missing username/password`. CSRF is now a pure ASGI middleware that replays the body. HTML form validation errors render a friendly page instead of raw JSON.
- Isolated `run_all` / `dev_server` force `ITOPS_P4=1` and `ITOPS_SCANNER=1` so a parent shell with those set to 0 cannot silently disable collectors, ticks, and scheduled jobs.

### Changed
- The builtin **Nightly vulnerability scan — all assets** policy is off by default. Fresh installs seed it disabled (`next_run` empty). Existing installs run a one-time migration that disables that policy only if it is still system-seeded and unedited (`builtin=1`, `who=system`, schedule daily); user-created policies and a policy the operator re-enables after the migration are left alone. Weekly discovery and weekly compliance+certificate builtins are unchanged. Enable it from **Scans** with the existing Enable toggle.
- Existing assets that still had a plaintext SNMPv2c community are flagged **SNMP needs v3 setup**, listed on the CMDB and monitoring pages, and the community is nulled after the flag is recorded. Those rows are not polled with v2c. The retired count is stored in settings (`snmp_v2c_migrated_count`).

### Security
- Per-tenant **Require MFA** can be turned on by a tenant admin (default off). Members must enroll or complete TOTP before using the app; existing accounts are not auto-enrolled or changed. Disable is refused while the org flag is on.
- Login lockout is stored in SQLite (`login_fail` / `login_lock`) so multiple uvicorn workers share the same 8-fails / 15-minute window. Existing thresholds and generic messages are unchanged. Failed-login state is not migrated from the old in-memory dicts (those were per-process and already reset on restart).

### Security
- Remaining upload sites use `read_upload_limited` (size cap + type allow-list). Encrypted backup restores allow a larger cap via `MMIT_MAX_BACKUP_UPLOAD_BYTES` (default 512 MiB).

### Fixed
- CSRF: token-ack `/page/` links work without a session; JS `fetch` sends `X-CSRF-Token` via `mmitCsrf()`; `/netcfg/destinations` no longer captured by `{aid}` routes.
- Isolated e2e: global httpx CSRF helper (sitecustomize) so every suite — including bare `httpx.post` — still logs in and posts forms.

### Added
- Security hardening: CSRF, session idle timeout, Secure cookie behind TLS, login lockout, new-password policy, security headers, upload helper, first-run admin (no shipped default password), optional TOTP MFA + recovery codes, `SECURITY.md`, install hardening notes.
- `docs/security-hardening-audit.md` findings table (fixed vs deferred).

### Changed
- Demo user seed only when `MMIT_SEED_DEMO=1` or `MMIT_E2E=1`; production empty DB uses `/setup/first-admin`.

## [0.20.0] — 2026-11-10

### Added
- Safe `install/server/upgrade.sh` and `install/container/upgrade.sh` with preflight checks, automatic DB + app backup, migrations via app boot, health check, and automatic rollback on failure.
- About page **Check for updates** (opt-in, off by default, read-only GitHub Releases lookup, no telemetry).
- Operator docs: `docs/UPGRADING.md` and draft release notes under `docs/releases/`.
- Per-customer on-demand HTML/XLSX report (`/reports/customer`).
- Dependable isolated `tests/run_all.sh` PASS/FAIL/SKIP summary with NIST fixtures and env skips.
- Help guide pages for customer setup, assign, POA&M, lifecycle, diagnostics, and backup/restore.

### Changed
- App version `0.19.0` → `0.20.0`; schema stamp `2026.11.10-release`.
- Server installer also syncs `docs/` and stamps `DEPLOYED_COMMIT` / `BUILD_DATE` / `VERSION` under data.

### Fixed
- Isolated `e2e_vulnscan` host-key reset covered all targets; offline scan retry.
- Siteinfo Legal text aligned with Apache-2.0 NOTICE.

## [0.19.0] — 2026-11-09

Baseline before the release/upgrade tooling wave (certs, EOL dashboard, first-run checklist, regression harness, help skeleton, and stacked tenancy features through PR #34 tip). See `docs/STATE_OF_BUILD.md` and `docs/FEATURES.md` for the detailed history of earlier stacked PRs.

[Unreleased]: https://github.com/firehuge/mattsmasterittool/compare/v0.20.0...HEAD
[0.20.0]: https://github.com/firehuge/mattsmasterittool/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/firehuge/mattsmasterittool/releases/tag/v0.19.0
