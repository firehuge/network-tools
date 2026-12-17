# Tenancy access foundation (v2)

**Product rule (mandatory):** Every MMIT *business* module must be accessible to the end-customer tenant (isolated CMDB / data) **and** to the MSP **global administrator** (`users.platform_admin`), who sees and manages **all** tenants. Tenant administrator ≠ global authority. Platform/host operations (NTP on the MMIT host, MMIT self-backup/HA) may remain system-only.

This release is a **staged** foundation. Modules not yet route-audited stay **temporary-denied** (403) — that is not the final design.

## Guarantees

- **Global administrator** = explicit `users.platform_admin` (never inferred from missing membership; after one-time legacy migration never inferred from Admin *group*).
- **Tenant administrator** = per-org `tenant_admin` (cannot grant global admin or edit other tenants).
- No membership + no platform_admin → **fail-closed**.
- Roles: `tenant_admin`, `isso`, `operator`, `readonly`. Multi-org = union + intentional child subtree only (no siblings).
- `db.q()` / `db.ex()` rewrite org-scoped tables. Creates need **explicit `org_id`** for tenants (no first-membership stamp).
- Background jobs: enumerate with `q_raw`, run inside `as_org_scope(org_id)`.
- **Unassigned** NULL `org_id` on normal CMDB tables (assets, tickets, …) is **invisible** to tenants.
- **Shared facility** NULL `org_id` on DCIM structure tables is **visible** to tenants for co-location; **mounts/cables** never reveal another customer’s gear.

## Module ownership / access inventory

Source of truth in code: `app.p4.tenancy.MODULE_ACCESS` (plus `LOCKED_PREFIXES` / `GLOBAL_ONLY_PREFIXES`).

| Prefix | Status | Notes |
|--------|--------|-------|
| `/assets`, `/tickets`, `/changes`, `/findings`, `/vault`, `/scans`, `/mir`, `/ipam`, `/grc`, `/conmon`, `/certs`, `/compliance`, `/monitoring` (incl. `/monitoring/thresholds`, `/monitoring/maintenance`), `/alerts` (incl. `/alerts/routing`), `/noc`, `/views`, `/api/views/list`, `/jobs`, `/orgs`, `/apidocs` | **tenant** | Scoped; global admin sees all |
| `/dcim` | **shared_facility** | Structure: shared NULL or tenant-owned. Mounts follow asset org; co-tenant U shown as anonymous “Reserved”. |
| `/topology` | **tenant** | Links filtered to in-scope assets (incl. DCIM cable edges) |
| `/kb` | **tenant** | Articles org-stamped; versions/links/runs via article; export/delete scoped |
| `/sbom`, `/api/sbom` | **tenant** | Org-owned SBOM docs (+components) and per-tenant vendor assessments (`vrisk_org`); vendor names + public advisories are catalog; see SBOM section |
| `/licenses` | **tenant** | Shared catalog + org-owned entitlements/inventory/assignments/hosts; see Licenses section |
| `/vendors`, `/cases` | **tenant** | Org-owned vendor records; entitlements/cases via asset; see Vendors section |
| `/flows`, `/api/flows` | **tenant** | Flow data owned via exporter → bound asset → org; see Flows section |
| `/finance/procurement`, `/finance/requests`, `/finance/orders`, `/finance/invoices`, `/finance/capital`, `/stockroom` | **tenant** | fin_requests / fin_orders / fin_invoices / fin_approvals / fin_suggestions are org-owned; lines, quotes, receipts and fin_events follow their request or order; stockroom follows the asset org. Approval thresholds (fin_policy) are global. Customers 403. |
| `/projects`, `/projects/templates`, `/portal/projects` | **tenant** | projects, tasks and pm_deps / pm_baselines / pm_gates / pm_raid / pm_links / pm_events follow the project org. Customers see only customer-visible projects of their own org in the portal and sign acceptance there. |
| `/proposals` | **system_only** (GLOBAL_ONLY) | bd_* tables are never visible to tenants (scope predicate is false); customers and tenant users get 403 and Ctrl-K never returns proposals for them. fin_customer_contracts is org-owned. |
| `/people`, `/people/org-chart` | **tenant** | Internal work directory: people / teams with org_id NULL are visible to every staff account (work fields only); org-owned rows follow in_scope(org_id); team_members follow the person; people_customers also need the customer in scope; people_sync_queue (access suggestions) is global-admin only. Customers 403. |
| `/compliance/hub`, `/compliance/poam`, `/compliance/capa`, `/compliance/dr`, `/compliance/policies`, `/compliance/calendar`, `/compliance/access-reviews`, `/reports/iso` | **tenant** | cmp_poam / cmp_capa / cmp_dr_plans / cmp_policies / cmp_ar_campaigns / cmp_audit_dates: NULL org_id = internal record visible to staff, customer-owned rows follow in_scope(org_id); test logs, review rows and acknowledgements follow their parent. Auto-feed only proposes findings the viewer can see. Access reviews: ISSO / Auditor, plus assigned reviewers for their own rows. Customers 403. |
| `/compliance/cdrl`, `/reports/qbr`, `/portal/deliverables` | **tenant** | cmp_cdrl / cmp_qbr_snapshots are strictly org-scoped (NULL = global admin only); cmp_cdrl_log follows the deliverable. Staff need ISSO / Auditor / PM / Finance. Customers see only submitted, customer-visible deliverables of their own org in the portal (never internal notes) and e-sign acceptance there (operator / tenant admin, not viewers). |
| `/api/audit/verify` | **tenant** | ISSO / Auditor / global admin. GET or POST; POST checks the session CSRF token itself because /api/* is CSRF-exempt for machine clients. |
| `/hr` | **tenant** (requester-or-HR isolation) | hr_cases / hr_notes / hr_activity are not org data: every handler allows only the requester and HR group members (global admins not in HR get 404). No other module reads hr_* tables; customers 403. |
| `/vendors/{id}` | **tenant** | Vendor detail; vendor_reviews follow the vendor org. Incident vendor case # lives on the ticket. |
| `/oncall`, `/m/oncall` | **tenant** | Org-owned schedules/policies/pages; see On-call section |
| `/api/oncall/trigger` | **token_unowned** | Shared MSP token; creates/acks unowned pages only |
| `/projects` | **tenant** | Unlocked PR #12 — `projects.org_id`; tasks/raci/time_entries via project_id |
| `/cloud` | **tenant** | Unlocked PR #12 — `cloud_accounts.org_id`; resources/costs via account_id |
| `/finance` | **tenant** | Unlocked PR #12 — contracts/budgets.org_id; circuits only via owned asset |
| `/sam` | **tenant** | Redirects to `/licenses` |
| `/statuspage` | **tenant** | Private by default; public `/status` only `public=1` rows; org filter for global admin |
| `/backups` | **tenant** | Customer backup inventory (Veeam/etc.); org-stamped sources/jobs; restore = authorize-only mock. Distinct from host `/settings/backup` |
| `/services` | **tenant** | ITSM service catalogue: `services.org_id` (NULL = global service, global admin only); `service_links` scoped through the service. Ticket routes (`/tickets/{id}/itsm`, `/tickets/{id}/war-room*`) and change routes (`/changes/{id}/maintenance`, `/changes/{id}/itsm`) authorize through the parent ticket / change; `itsm_events` and `war_room_events` are scoped through their parent ticket or change |
| `/problems` | **tenant** | ITSM problems: `problems.org_id` (NULL = global problem, global admin only); `problem_links`, `problem_whys`, `problem_actions` and `itsm_events` (kind `problem`) scoped through the problem. Staff roles only; customers 403. |
| `/portal` | **tenant** | Self-service portal: KB rows limited to Published + Self-Service in the user's tenants; tickets limited to the signed-in requester and customer-visible notes; new requests go to the requester's lowest assigned organization; status notices from `sp_incidents` in scope. On `/kb` customers see only Published Self-Service articles (Internal / unpublished = 404) and every KB authoring route answers 403; `kb_reviews` scoped through the article. |
| `/api/search` | **tenant** | Ctrl-K live lookup (`/api/search/quick`): every query runs through SCOPE_HOOK; each record type also needs the matching menu permission (`can_open`). Customers: own tickets (requester) + Published Self-Service KB only; never assets, changes, problems or Internal KB. |
| `/api/activity` | **tenant** | Jobs & notifications drawer: `activity_jobs` rows shown to the owner, members of the row's org, or global admins (NULL org = global admin / owner only); scan / hardening rows via SCOPE_HOOK; Ansible and CMDB sync jobs global admin only; approvals from the approvals inbox for the user's groups. |
| `/api/ui` | **tenant** | Per-user UI preferences (`ui_prefs`: workspace, pins, drawer seen). Pins are validated against the user's own menu. CSRF checked in the route. |
| `/preview` | **system_only** | Global admin "View as role": session flag, privilege-lowering, read-only (every non-GET request 403 except `/preview/exit`). |
| `/change/cab` | **tenant** | CAB agenda: changes filtered by SCOPE_HOOK |
| `/itsm/sla` | **system_only** | Global SLA policies (global admin) |
| `/settings/time`, `/settings/backup`, `/ha` | **system_only** | Host NTP / MMIT self-backup / HA |
| `/status`, `/health`, `/login` | **public** | Unauthenticated or public status |

POA&M DoW tracker and IPsec are **not** in this change.

## DCIM shared-facility model

1. Global admin owns **shared** sites/rooms/rows/racks/circuits/PDUs (`org_id` NULL) and sees every mount/cable.
2. Tenants **see** shared structure and their **own** tenant-owned cages (`org_id` set).
3. On a shared rack, tenant A never sees tenant B’s device names, ports, or cables — only anonymous reserved U for collision/placement.
4. Fit checks use unscoped mount geometry (`q_raw`) so co-location cannot double-book U.
5. Tenants cannot create/delete/mutate shared (NULL) facility rows; they create org-stamped cages or mount their assets.
6. Cross-customer cabling requires global admin.
7. **No production NULL→org assignment** in this workstream — mapping remains a Matt-approved dry-run.

## Unlocked tenant / shared surfaces (this stage)

IPAM (tenant-owned vs shared NULL=global-only), assets, vault, MIR, scans/jobs, **DCIM**, **topology**, **statuspage**, **customer backups**, **KB**.

## Intentionally system-only

`/settings/time`, `/settings/backup`, `/ha` (UI).

### HA snapshot authentication

`GET /ha/snapshot` is **not** browser-session protected, but it **is** cryptographically authenticated: standby must present `Authorization: Bearer <token>` matching SHA-256 `settings.ha_token_hash` (`secrets.compare_digest`). Missing/wrong token → 403. Payload is encrypted with the same token. Covered by `tests/test_ha_snapshot_auth.py` and `tests/e2e_selfbackup.py` ("snapshot needs the token"). `/ha/health` returns role/ok only for load balancers. `/ha/status` returns only `{"ok": true|false}` (HTTP 200 or 503) to unauthenticated callers; role, lag, peer and last error need a signed-in global admin or the HA bearer token (covered by `tests/e2e_norole_portal.py`). Neither returns a DB archive or replaces the snapshot gate.


## Temporary-denied (business — next batches)

`/projects`, `/cloud`, `/finance` unlocked (PR #12). `/sam` redirects to `/licenses` (already tenant).

### Licenses / SAM — tenant unlocked (PR #3 follow-up)

`/licenses` is **tenant**. `/sam` redirects to `/licenses`; `LOCKED_PREFIXES` is empty for these modules.
All license SQL uses `q_raw` + explicit org filters (never `SCOPE_HOOK`).

**Ownership model** (additive nullable columns + two new tables; migrate is idempotent; **no backfill**):

| Data | Owner | Tenant visibility |
|------|-------|-------------------|
| `sam_products` | `org_id` NULL = **shared catalog** (platform-managed); set = tenant product | Shared rows readable by all tenants (name/publisher/regex/metric are intentionally non-sensitive; `notes` blanked). Tenant product only to its org subtree |
| `sam_entitlements` | `org_id` (customer); NULL = legacy global | Own orgs only; legacy NULL = global admin only |
| `sam_inventory` | scan rows: asset org (stamped on sync); import rows: stamped `org_id` | Own orgs only; NULL-owned rows global admin only |
| `sam_assign(product_id, org_id, username)` | customer named-user assignment | Own orgs; legacy `sam_users` = global admin only |
| `sam_org_hosts(org_id, host, procs, cores)` | customer host core data | Own orgs; legacy `sam_hosts` = global admin only |
| `sam_alerted` | key `o<org>:…` per org; legacy keys unchanged | n/a |

Devices and named users are counted by `(owner org, name)`, so identical hostnames/usernames in two tenants never merge, and host core data never crosses tenants (global `sam_hosts` applies only to NULL-owned devices).

**Routes** (all `require` license groups `Finance`/`Server` to edit, plus `Auditor`/`ISSO`/`PM` to view, **and** tenant role):

| Route | Behavior |
|-------|----------|
| `GET /licenses?org=` | Global admin: all tenants + legacy, or chosen tenant subtree. Tenant: union of its orgs (multi-tenant ISSO), optional filter (outside scope 403). Page no longer rebuilds scan inventory on load. Finance contracts list only for global admin |
| `GET /licenses/elp.csv?org=`, `GET /api/licenses/position?org=` | Same view as page |
| `POST /licenses/products` (+`pid` edit), `…/{pid}/delete` | Tenant: explicit writable `org_id` (400 without). Shared/legacy rows: global admin only (404 to tenants). Other tenant's product: 404 |
| `POST /licenses/entitlements`, `…/{eid}/delete` | Tenant: writable `org_id`; product must be shared or owned by **exactly** that org (parent/child/sibling refs 404); `contract_id` 403 for tenants (Finance still locked) |
| `POST /licenses/users` | Tenant: writable `org_id` → `sam_assign`; global admin with no org → legacy `sam_users` |
| `POST /licenses/import` `kind=inventory` | `import_inventory` (org-stamped; replace deletes only that org's import rows); optional cores/procs columns → owner's host table (restores pre-PR#3 core capture) |
| `POST /licenses/import` `kind=hosts` | Tenant: `sam_org_hosts` for writable org (400 without); global admin no org → `sam_hosts` |
| `POST /licenses/check` | Global admin: all orgs + legacy. Tenant: only its writable orgs, no legacy. Readonly: 403 |

**Jobs:** `check()`/`tick()` enumerate orgs with `q_raw`, then per org enter `as_org_scope(org)` → `sync_scan(org)` + exact-org position. Alert keys `o<org>:` and messages prefixed `[<org name>]`. Legacy pass refreshes only scan rows of unowned assets (`_sync_unowned`) and evaluates NULL-owned data with the **original** key format (no re-alert on upgrade). No global inventory rebuild/delete. `alerts.fire` itself is still a single global sink (webhook/SMTP/HEC) — per-tenant alert routing is future work; tests stub delivery and refuse to run with sinks configured.

**Readonly:** view/ELP/API only; every write and check 403. **Global admin** keeps full view plus tenant filter. Legacy NULL rows are never auto-assigned.

Tests: `tests/test_sam_tenancy.py` (unit), `tests/e2e_licenses.py` (HTTP: platform + A/B/C, readonly, ISSO), `tests/test_sam_import_scope.py`, `tests/test_sam_sync_scan_scope.py`.

#### `sync_scan` (foundation)

`app.p4.licenses.sync_scan(org_id=None)` is now **org-scoped, idempotent, and caller-authorized**:

- `org_id=<int>` under a **tenant** scope → org must be in caller’s `allowed` set (subtree ∩ allowed); otherwise `mode=denied` / `org_out_of_scope`. SQL filter alone is not sufficient.
- `org_id=<int>` under **platform** / unscoped background → rebuild that org subtree only.
- `org_id=None` under tenant scope → rebuild orgs the caller can **write** (`tenant_admin`/`isso`/`operator`; nearest ancestor role). `readonly` → denied. Empty allowed → no-op. Trusted `as_org_scope` jobs (`job_org_id`) may write.
- Platform / background with no `org_id` → full rebuild (legacy job behavior).
- Uses `q_raw` + explicit org filters so SCOPE_HOOK cannot widen a tenant delete into a global wipe.
- Non-`scan` inventory (`import`, …) is never deleted.


### SBOM / vendor risk — tenant unlocked (PR #5)

SBOMs are product documents, not CMDB asset rows; ownership is explicit.
| Data | Owner | Tenant visibility |
|---|---|---|
| `sbom_docs` (+ `sbom_comps` via doc) | `org_id` (additive, no backfill) | Own orgs; NULL = global admin only |
| `vrisk_org(org_id, vendor_id, …)` | tenant's own assessment of a catalog vendor | Own orgs only |
| `vrisk` | legacy global assessment | global admin only |
| `vendors` | `org_id` (PR #6) | Tenant upload/assessment may reference only a vendor record owned by the same org as the doc (else 404); legacy/unowned vendors global admin only |
| `vs_vuln` / `vs_feed` | public advisories | read-only catalog |

Routes: page/`/api/sbom/summary` (`?org=` filter for global admin; tenant union; outside scope 403), upload (tenant: writable `org_id` required; unknown vendor 404), delete (cross-tenant/legacy 404, readonly 403), vendor assessment (tenant → `vrisk_org`; global admin no org → legacy `vrisk`), rematch (tenant: own docs only), check (per-org `as_org_scope`, keys `o<id>|`, alerts owned by org; legacy keys unchanged). Rematch may use the existing OSV online source only if vulnscan source=online (read-only lookup); tests use offline.

### Vendors / support cases — tenant-scoped (PR #6)

Decision: vendor rows carry customer relationship data (support phone/email, **account ids**, notes, portal), so they are
**org-owned records**, not a shared catalog. There is no "shared safe metadata" tier; an MSP that wants a vendor available to a
tenant creates it in that tenant's org.

| Table | Ownership | Tenant sees |
|---|---|---|
| `vendors` | nullable `org_id` (in `ORG_TABLES`); NULL = unowned legacy/catalog | own orgs only; NULL rows global admin only |
| `entitlements`, `vendor_cases` | via `asset_id` (SCOPE_HOOK) | rows on own assets; asset-less rows global admin only |

- Upgrade: `vendors.name` was globally `UNIQUE` (and the old `ON CONFLICT(name)` upsert let any user overwrite another's contact
  record). Migration rebuilds `vendors` once (ids preserved, all rows kept with `org_id` NULL, no mapping) and adds unique index
  `(IFNULL(org_id,0), name)`. Idempotent; tested on a database from an earlier schema with nullable rows.
- `/vendors`: global admin all + `?org=` filter (filter excludes unowned rows); tenant union; filter outside scope 403.
- Save: tenant must name a writable org; edit by id requires ownership (foreign/legacy 404, readonly 403); same name allowed per org.
- Entitlement / case create: vendor and asset must both be visible and (tenants) in the same org, else 404; tenant cases require an
  asset (an asset-less case would be invisible/unowned); attached ticket must be visible (else 404); case ticket stamped with the asset's org.
- Case view/update by guessed id 404; readonly 403. Export `vendor_cases` is scoped by the hook.
- Vendor `api_hook` (outbound POST of case drafts, dry_run) is a destination setting: **global admin only**, fired only for unowned vendors.
- `/circuits` still auto-inserts a carrier name as an unowned vendor (name only, invisible to tenants) — left as is.

### Flows — tenant unlocked (PR #6)

Flow tables (`flow_if`, `flow_conv`, `flow_ctr`, `flow_ifnames`) are owned through their **exporter**: exporter IP →
`flow_exporters.asset_id` → `assets.org_id`. SCOPE_HOOK rewrites every read, so page, `/api/flows/series`, `/api/flows/top`,
top-N, aggregates and ifnames only include the tenant's exporters.

- Unbound exporters (no matching asset) are global admin only. The collector binds an exporter only if **exactly one** asset has
  that IP; overlapping tenant address space leaves it unbound (never guessed into a tenant).
- A guessed/foreign/unbound exporter IP → 404 on page, series and top (no existence oracle).
- Collector-wide counters, allow-list and retention (`/flows/settings`) are global admin only; tenants don't see collector stats.
- `/flows/ifname` requires write on the exporter's org (foreign/unbound 404, readonly 403).
- Attribution note: a tenant sees all conversations its own exporter observed, including remote IPs. That is its device's own view;
  it is not filtered by who owns the remote address.
- Previously `/api/flows/*` was outside the `/flows` lock prefix and returned all traffic to any Network/Server/ISSO user — fixed.
- No traffic capture or network actions are added; tests insert rows and use loopback datagrams only.

### On-call — tenant unlocked (PR #7)

| Table | Ownership | Notes |
|---|---|---|
| `oncall_schedules`, `esc_policies`, `pages` | nullable `org_id` (ORG_TABLES), no backfill | NULL = unowned MSP roster: global admin only |
| `oncall_overrides`, `page_log` | via schedule / page | |
| `oncall_contacts` | per user | tenants see contacts only of members of their own orgs; edit own only |

- Create (schedule/policy/manual page): tenant must name a writable org. Schedule members and overrides must be members of that org
  (else 400). Policy targets: same-org schedule (else 404), org member (else 400), or a group, which resolves **only to members of the
  policy's org** at send time.
- Edit/delete/override/ack/resolve on guessed foreign or unowned ids → 404 (web and `/m/oncall`); readonly may view, not write (403).
- Selector: an owned trigger (P1 ticket with `org_id`, tenant manual page) only picks that org's policy; an **unowned** trigger
  (unowned ticket, shared-token API) only picks unowned policies — it can never choose a customer roster. A tenant `policy_id` sent to
  the API is ignored. API dedup ack/resolve only touches unowned pages. The background tick escalates with the page's org.
- MSP transports (SMTP/SMS hook/global webhook), the shared API token and personal contact webhooks are global-admin settings.
- Page token links (`/page/{token}`) are unchanged: the unguessable per-page token is the credential.
- `/` page `oncall_now()` template helper is SCOPE_HOOK-scoped in requests.
- Tests use no transports: `e2e_oncall_tenancy` refuses to run if any destination is configured and asserts targets from `page_log`.

### FIM host names

`fim_hosts.name` stays globally unique (agents check in by name+token; an org+name migration would change the agent protocol).
Guard: a tenant enroll that collides with a host it cannot see gets a generic "name unavailable; ask a global administrator"
(no cross-tenant existence leak); a collision with its own host says "already enrolled".

### Orgs

Duplicate org name → 409 (was a 500 IntegrityError).

## Bootstrap (global administrator)

Idempotent migrate + one-time exact Admin-group → `platform_admin` with `settings.tenancy_legacy_admin_promoted=1`. Accounts preserved; no wipe; no auto remapping of device rows.

## Customer ownership mapping (dry-run)

```bash
python scripts/tenancy_inventory_dry_run.py /path/to/itops.db.copy
```

Never assign ownership from the bot. Approve site/owner_group→org and which DCIM objects stay shared vs tenant cages before any UPDATE.

### Remaining mapping decisions

1. NULL-org assets → customer org
2. IPAM: tenant-owned vs shared/facility subnets
3. DCIM: which sites/racks stay shared vs tenant cages (no live assign here)
4. NULL vault/MIR/scan_policies
5. Existing NULL-org status components / backup sources (legacy) stay invisible to tenants until Matt-approved mapping

## Installer / container

Both `install/server` and `install/container` pick up `migrate()` on startup. No claim of runtime container test when Docker is absent.

## Tests

- `tests/test_tenancy_foundation.py` — disposable DB foundation + DCIM shared visibility
- `tests/test_tenancy_legacy_admin.py`
- `tests/e2e_tenancy_foundation.py` — A/B/C, ISSO, readonly, DCIM/topology, guessed IDs
- `tests/e2e_tenancy.py`, `e2e_mir`, `e2e_ipamx`, `e2e_dcim` as applicable
- `tests/e2e_tenancy_status_backups.py` — statuspage private/public + backups org isolation + restore-auth mock
- `tests/e2e_tenancy_kb.py` — KB org isolation, readonly, export, cross-tenant 404
- `tests/test_sam_sync_scan_scope.py` — org-scoped/idempotent `sync_scan`
- `tests/test_sam_import_scope.py`, `tests/test_sam_tenancy.py`, `tests/e2e_licenses.py` — licenses tenant model
- `tests/test_ha_snapshot_auth.py` — HA Bearer token gate


## fwrules retrieve
`fw_retrievals` is scoped through `asset_id → assets.org_id`. Retrieve/run/hits/change require a writable asset; config body is writer-only; connection host must equal the asset IP; vault credential must share the asset org. Fallback across saved API/SSH connections re-authorizes every candidate in the background job (org unchanged since request, credential is this device's own); credentials of other devices/tenants are never tried. See FWRULES_RETRIEVE.md.

`cfg_targets.accept_banner` (FortiGate SSH login-banner opt-in) is edited only through the tenant-guarded Edit connection route (writer of the device's org; readonly 403; other tenants 404; same-origin).

- **Config backup download/pin/retention (PR #10):** version routes resolve the version through the scoped asset (other tenant → 404), then require Network/ISSO and a writable (non-read-only) role in that asset's org (→ 403). Global admins can act on all, including unassigned devices.

- **Config backup upload/pull/baseline/drift/view (PR #10):** same as download — scoped asset (other tenant → 404), Network/ISSO, writable role for mutations (readonly → 403). Global admins can act on all including unassigned devices. Closes the prior unscoped INSERT on `/netcfg/{id}/upload`.

- **Config offsite destinations/copies (PR #11):** `cfg_destinations` and `cfg_copies` are org-scoped (NULL = platform / global-admin only). A device may only use a destination with the exact same `org_id`. Worker refuses ownership mismatch or destination-revision change. Secrets never appear in pages, logs, or exports.

- **Projects (PR #12):** create requires writable org (tenants) or optional org (global admin; NULL = platform-only). Detail/task/time/RACI/export: other tenant → 404, readonly view ok / write 403. Legacy NULL org_id projects are global-admin only (no ownership guess).

- **Cloud (PR #12):** create stamps org_id; sync/delete use owned_write; FOCUS imports stamp org and skip foreign accounts; exports SCOPE_HOOK; sync(expect_org=) blocks ownership changes before decrypt; ITOPS_CLOUD_STUB for tests (no live providers). Azure public price OK; AWS price requires readable account_id.

- **Finance (PR #12):** contracts/budgets org-scoped (budgets unique per org+fy+category). Create stamps org; delete uses owned_write. Aggregates/export use SCOPE_HOOK cloud_costs/assets. Circuits with NULL asset_id excluded from tenant Network totals (global admin still sees all). NULL org contracts/budgets = global-admin only.

### Customer setup & legacy assignment
- `/setup/customer` and `/setup/assign` are **system_only** / `GLOBAL_ONLY_PREFIXES` (tenant → 403). Routes also call `require_platform`.
- Wizard drafts live in `customer_setup` (per actor, resumable). Creating a customer with an existing name resumes that org (idempotent).
- Assignment uses `org_assign_batches` / `org_assign_items`. Dry-run writes ledger only; confirm updates only rows that are still NULL; undo restores previous org_id when still at the assigned org.
- No live ownership remapping on TEST without Matt's approval. Child rows (cloud costs/resources, project tasks) follow via SCOPE_HOOK — documented in preview notes, not rewritten.

### STIG reviews (`stig_reviews`)
Per-asset reviews keyed by Rule_Ver + check digest. Rows stamp `org_id` from the asset; carry-forward and CKL/CKLB import require write access to that asset's org. Tenants cannot auto-create unmatched hosts on checklist import.

### POA&M tracker
- `poam_plans`, `poam_items`, `poam_milestone_hist` in `ORG_TABLES`. Create stamps org; mutations use `owned_write` / `require_org_access`.
- Assigned ISSO must exist as ISSO (org role `isso` or ISSO group); membership on the customer is ensured as `isso`.
- XLSX export uses the bundled DoW template; never remaps live findings ownership.

### FortiGate retrieve
No tenancy model change. Retrieval remains asset-scoped via SCOPE_HOOK; API 403 guidance is diagnostic text only.

### Config retention & POA&M reopen
`protect_closed_drift` (default on) is per cfg_target; no tenancy remapping. POA&M reopen is org-scoped write like complete.

### Vendor lifecycle
`asset_lifecycle`, `lifecycle_previews`, `lifecycle_flags` are org-scoped via the asset. Settings (`/settings/lifecycle`) are platform-admin only.


### Monitoring Batch 2 tables

`mon_thresholds`, `maint_windows`, `alert_suppressions`, `notify_routes` and `notify_route_log` are org-scoped (`ORG_TABLES`); NULL org = global default / platform-owned (global admin only). `iface_stats` is scoped through its asset. `saved_views` are personal, or shared with users of the creator's customer (global admins' shared views are visible to global admins only). Customer routes match only that customer's alerts. Global thresholds, global maintenance windows, all-customer routes and the IPsec poll-all setting are global-admin only.
