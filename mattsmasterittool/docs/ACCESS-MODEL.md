# MMIT access model (MSP + customer tenants)

Status: **beta, branch rbac-msp**. Companion to `docs/TENANCY.md` (data scoping) and the code in `app/p4/rbac.py`
(role templates, central check), `app/p4/useradmin.py` (Admin -> Users & access) and `app/nav.py` (sidebar).

## 1. Current state (before this branch)

Access is three independent axes:

| Axis | Where | Meaning |
|------|-------|---------|
| Functional roles | `users.groups` (Admin, Auditor, Customer, Finance, HR, Help Desk, ISSO, Network, PM, Server) | What pages a person may open. Every route calls `require(u, ...)`; the sidebar (`nav.NAV`) mirrors those groups. |
| Global administrator | `users.platform_admin` | Sees every customer and every setting. The Admin *group* alone gives nothing. |
| Customer scope | `org_members(username, org_id, role)` role in tenant_admin / isso / operator / readonly | Which customers' data. SQL rewrite (`db.SCOPE_HOOK`) filters org-owned tables; routes 404 on out-of-scope ids. |

Other pieces: time-boxed read-only **auditor accounts** (`users.auditor`, `/auditors`, customer admins can create them for
their own customers); **customer portal** users (no staff role -> `nav.CUSTOMER_ALLOW` allow-list); **API clients**
(OAuth2 client credentials, one customer each, scopes such as assets:read); **SSO/SCIM/CAC** (IdP group -> MMIT group JSON
map, SCIM group PATCH); **workspaces** (visual sidebar filter only); **HR cases** (requester-or-HR only); **View as role** preview.

## 2. Gap list (severity-ranked)

Found by `tests/leak_probe.py` (seeds a marker row owned by customer B, and an MSP-internal NULL-owned marker row, into every
table, then opens all ~470 GET routes as customer-A accounts) plus code review.

| # | Severity | Gap | Status |
|---|----------|-----|--------|
| 1 | **High** | **No provider vs customer distinction.** Any account holding a staff role (e.g. a customer's own engineer given Network/ISSO) is treated as MSP staff and sees **MSP-internal records with no customer** (internal people directory and org chart, internal Compliance Hub POA&M / CAPA / access reviews / DR / policies / audit dates). Confirmed live on main: customer-A staff saw the internal marker on /people, /people.csv, /people/org-chart(.json), /compliance/poam (+export.csv, item page), /compliance/capa, /compliance/access-reviews, /hr/new (people picker). | **Fixed on branch**: role templates carry a side; customer-side accounts get `msp=False` and the SQL scope hides NULL internal rows (`in_scope(-1)`). Existing staff-role accounts map to MSP-side (no change) until an admin assigns a customer template. |
| 2 | **High** | **Cross-customer operational history in tables without org_id**: /jobs, /pam/audit, /vulnscan, /approvals + ledger + verify. | **Fixed**: e-sign ledger and vulnerability scan runs got an owner column (idempotent migration, backfilled from the parent change / asset / vault record); Ansible jobs and PAM history are scoped through their parent change and vault credential (no new column, so they cannot drift). Provider-internal rows (NULL owner) are visible to provider-side accounts only. The e-sign hash chain itself is always read unscoped (it is one global chain), and customers get a viewer-shaped verification result. leak_probe: no customer-B marker on any route except the shared catalogs of item 7. |
| 3 | Medium | **Hidden page could still open.** The sidebar and route checks were kept in sync by convention + `e2e_nav_roles`. | **Fixed**: `rbac.gate()` runs in `user()` for every request; a path under a menu page the user's menu would hide answers 403 (hidden == forbidden). |
| 4 | Medium | **MSP staff "all customers"** required a membership row per customer (new customers silently invisible). | **Fixed**: MSP templates support scope `all` (dynamic, includes future customers) without becoming global admin. |
| 5 | Medium | **SSO/SCIM only mapped to raw groups**; no HR/Compliance role bundles; no admin UI. | **Fixed**: admin-editable directory / IdP group -> role template map with an optional customer and scope per group (Access & roles). Never Super Admin. SCIM group PATCH still writes raw groups (see section 6). |
| 6 | Medium | **No user lifecycle UI**: no admin password reset, MFA reset, unlock, session revocation, last sign-in, forced password change. | **Fixed**: Admin -> Users & access (see 5). |
| 7 | Low | Shared catalogs visible to all tenants by design: framework/control libraries, DCIM model library + shared facility, change models/freeze policy, SLA policies, log rules, license product catalog, contact role definitions, BOD 26-02 edge list. | By design; documented. Change freeze / SLA policy / log rules should become per-customer later. |
| 8 | Low | 403 vs 404: object routes return 404 for out-of-scope ids (no existence leak); section gate returns 403. Consistent with TENANCY.md. | OK |
| 10 | **High** | **LDAP account takeover**: with LDAP enabled, a wrong local password fell back to LDAP and, if the directory had the same username, `ldap_login` rewrote and signed in as the existing local row (keeping `platform_admin`). | **Fixed on branch**: LDAP refuses to bind to a non-LDAP account (same rule SSO already had). |
| 11 | Medium | LDAP: users with no mapped group got Customer (portal) instead of being denied; nested groups not expanded; no tenant mapping from directory groups. | **Fixed**: default deny (admin setting: allow a least-privilege portal user with no customer data), nested AD groups via the in-chain matching rule (switchable), LDAPS validates the server certificate (optional CA bundle), a directory group can carry the customer and scope. Group changes apply at the next sign-in and revoke open sessions when access is lost. SSO (OIDC/SAML) follows the same rules. |
| 9 | Low | Proposals (capture) were global-admin only. | **Fixed**: provider-side Business staff (Finance or PM role, MSP Business template) can use Proposals & pipeline; customer-side accounts cannot. Launching the Won transition (creates customers, budgets, contracts) stays global-administrator only; pipeline rows are provider-internal. |

Core CMDB/ticket/change/finance/project isolation held: no customer-B marker leaked through any id, list, search, export or
`/api/v1` route in the probe.

## 3. Role templates

Templates are data (`rbac_templates`, seeded idempotently by `rbac.migrate()`), applied by writing the existing fields
(groups, platform_admin, org_members). Upgrade mapping gives every existing account an equivalent template label and changes
nothing (`source=legacy-map`).

| Template | Side | Roles granted | Customer role | Default scope |
|----------|------|---------------|---------------|---------------|
| Customer Admin | customer | Help Desk, Network, Server | tenant_admin | own |
| Customer Auditor | customer | Auditor (read-only, time-boxed) | readonly | own |
| Customer User (portal) | customer | Customer | readonly | own |
| MSP Business (Finance / Projects / Capture) | msp | Finance, PM | operator | assigned |
| MSP Compliance / ISSO | msp | ISSO | isso | assigned |
| MSP HR | msp | HR | readonly | assigned |
| MSP NOC / Network | msp | Network, Server | operator | assigned |
| MSP Read-only / Auditor | msp | Auditor | readonly | assigned |
| MSP Service Desk | msp | Help Desk | operator | assigned |
| MSP Super Admin | msp | Admin + platform_admin | tenant_admin | all |

Scopes: **all** = every customer incl. future ones; **assigned** = listed customers (+ their child customers); **own** = exactly
one customer; customer templates can never be `all`.

## 4. Access matrix (designed around the upcoming top-level Business section)

Legend: A = all customers, S = assigned customers, O = own customer, R = read-only, Self = own records only, - = hidden and 403.
The live, generated per-page matrix is on Admin -> Access & roles and is asserted by `tests/e2e_rbac_matrix.py`.

| Section / feature | Super Admin | Business | Compliance/ISSO | HR | NOC/Network | Service Desk | MSP Read-only | Customer Admin | Customer User | Customer Auditor |
|---|---|---|---|---|---|---|---|---|---|---|
| Admin: Access & roles, Settings, SSO, Customers & API | A | - | - | - | - | - | - | - | - | - |
| Admin: Users & access | A | - | - | - | - | - | - | O (customer accounts only) | - | - |
| Business: Capture & growth (Customer report, Proposals & pipeline) | A | S (Customer report); Proposals: Super Admin today | - | - | - | - | - | O (Customer report) | - | - |
| Business: Finance (Capital budget, Cost showback, Finance, Procurement) | A | S | S (R) | - | S (R) | S (Procurement) | S (R) | O (Finance) | - | - |
| Business: Projects (Project templates, Projects) | A | S | S | S | S | S | S | O | portal: O, customer-visible | - |
| Inventory (CMDB, IPAM, DCIM, Topology ...) | A | S (property register) | S | - | S | S (subset) | S (R, subset) | O | - | O (R, subset) |
| Operate (Monitoring, Alerts, Config backups, Patching ...) | A | S (alerts/NOC R) | S | - | S | S (subset) | S (R) | O | - | O (R) |
| People & HR (People directory, HR requests) | A | S | S | S + HR cases | S | S | S | O, no internal directory | - | - |
| Reports | A | S | S | S | S | S | S | O | - | O (R) |
| Security & Compliance (Findings, POA&M, Compliance Hub, Audit log ...) | A | S (subset) | S | - | S (subset) | S (subset) | S (R) | O, no internal records | - | O (R) |
| Service Desk (Tickets, Changes, Problems, KB, Catalog, On-call ...) | A | S | S | S | S | S | S (R) | O | Self (portal, own tickets, published KB) | O (R) |

HR cases remain requester-or-HR only regardless of template (global admins not in HR get 404).

## 5. Admin -> Users & access

Global admins see every account; customer admins see only customer-side accounts entirely inside their own customers and can
grant only customer templates. List: search, filter (template, customer, source, status), name, username, template,
customers, source (SSO badge), status/locked, MFA, last sign-in, bulk disable/enable/assign. Detail: profile (read-only with
badge for SSO/SCIM/CAC), template + scope + customers + extra roles, effective-permissions preview with data scope, password
reset (one-time temporary password shown once, change forced, sessions revoked; never emailed or logged) or an emailed single-use reset link (30 minutes, never contains a password), optional self-service Forgot password for local accounts only (off by default, generic answer, rate-limited, audit-logged); AD/SSO/CAC accounts never get a public reset, only an optional admin-set https link to the organization's own reset portal (AD account management/write-back is a later, authenticated in-app feature), MFA reset,
disable/enable, clear lockout, sign out all sessions (`users.sess_epoch`), API clients created by the user (revoke), recent
audit activity. Every mutation is POST + CSRF + audit.

## 5a. AD account management

Sysadmin -> AD accounts writes users and groups back to Active Directory inside admin-chosen OUs, gated by the per-customer ad.manage permission with step-up and audit. See [AD-ACCOUNT-MANAGEMENT.md](AD-ACCOUNT-MANAGEMENT.md).

## 6. Not implemented yet

- SCIM group PATCH honouring templates and customers (SCIM still writes raw functional groups).
- Per-customer change freeze / SLA policies / log rules.
- Live test against Active Directory (LDAPS, nested groups): blocked in the lab (the management account was refused); the Keycloak OIDC/SAML paths are live-tested. A ready setup script is in docs/lab/.
- Entra ID, Okta, Google Workspace, Ping and Duo: documented formats only.
