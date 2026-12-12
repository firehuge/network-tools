# MMIT access model

Design only. This document is the source of truth for a later implementation. No code in this change implements the model, and nothing here should be taken as a change to users' effective access on TEST or anywhere else.

Related: `docs/design/customer-intake.md` (also design-only) for a future new-customer intake form whose required vs optional fields are admin-configurable.

## Goals

Matt's MSP runs many customer tenants in one MMIT. Access has two sides that share the same permission building blocks but never mix scope:

1. **MSP-side Teams** — groups of staff. Each team is a set of customers (tenants) crossed with per-module permissions.
2. **Customer-side Groups** — groups scoped to **exactly one** tenant. Customer users never see MSP-only pages or a tenant picker.

A user's **effective access** is the union of their team (or group) grants plus any optional direct per-user grant. The UI and every server path (pages, APIs, exports, CSV, reports) must honor that intersection.

Existing access must be preserved exactly on upgrade: no one gains or loses access because of the migration to this model.

## Modules and permission levels

Modules (stable identifiers; display names may vary):

| Module id | Covers |
|-----------|--------|
| `assets` | CMDB / assets |
| `monitoring` | Monitoring, alerts, device health |
| `netcfg` | Firewalls / network config / backups of device config |
| `compliance` | Compliance, STIG, POA&M, GRC |
| `tickets` | Tickets and changes |
| `finance` | Finance, budgets, contracts, charge codes |
| `projects` | Projects |
| `cloud` | Cloud / FinOps |
| `reports` | Reports and customer report |
| `backups` | Backup jobs (tenant-scoped), not MMIT self-backup |
| `admin` | Tenant or org administration within allowed scope |

Permission levels, in increasing order: **none** (no nav, 404/403 on the route), **view**, **edit**, **admin**.

`admin` on a module includes view and edit, plus module-specific administration (for example managing that module's settings for the allowed tenants). It is not automatically global / platform admin.

Platform / host operations (`/setup`, `/settings/backup`, `/settings/time`, `/ha`, first-run, legal/license, granting platform admin) remain **MSP platform-admin only**. They are not granted through team module permissions.

## MSP-side Teams

- A **Team** has a name, optional notes, members (MSP users), and a grant matrix: for each assigned customer, a permission level per module.
- A team may cover one customer, many, or (explicitly) all current customers. "All current customers" is a stored intent that must be re-evaluated when customers are added — new customers are not silently included unless the team is marked to include them, and that mark is itself an auditable grant change.
- Users can belong to more than one team. Effective permission for (user, tenant, module) is the **highest** level among all team grants plus any direct per-user grant for that tuple.
- Direct per-user grants exist for exceptions (a single person who needs Finance edit on one customer). They are visible on the user's Effective access page and appear in the audit log.

MSP users may see a **tenant picker** (phase 3). Customer users never do.

## Customer-side Groups

- A **Group** belongs to exactly one tenant. It cannot be assigned to a second tenant.
- It uses the same role building blocks (module × level), for example Finance-only, Servers-only (assets + maybe projects), Read-only (view on an allowed subset or on all tenant modules).
- **Tenant admins can only grant within their tenant, and never above their own permissions.** If a tenant admin has `edit` on Finance and `none` on Compliance, they cannot grant Finance `admin` or Compliance `view`.
- Customer users never see MSP-only pages (platform settings, customer setup, assign-legacy, global administrator controls, all-tenant directory tools beyond their tenant, etc.) and never see a tenant picker. If they belong to only one tenant (the normal case), lists and reports are that tenant.

## Built-in role templates

Templates are starting points for a team or group. They can be copied and then customized; changing a template later does not silently rewrite already-assigned teams/groups (unless an admin explicitly reapplies).

| Template | Typical use | Starting grant (sketch) |
|----------|-------------|-------------------------|
| Help Desk | MSP or customer support | `tickets` edit; `assets` view; `monitoring` view; others none |
| Network Engineer | Network staff | `assets` edit; `netcfg` edit; `monitoring` edit; `tickets` edit; `projects` view |
| Compliance / ISSO | ISSO / audit | `compliance` admin; `assets` view; `reports` view; `tickets` edit |
| Finance Viewer | Billing / finance (often customer-side) | `finance` view; `reports` view |
| Customer Admin | Tenant administrator | admin on all **tenant** modules for that one tenant; never platform / MSP-only |
| Customer Read-only | Stakeholder viewer | view on all tenant modules for that one tenant; no edit, no admin |

Exact default matrices are finalized at implementation time and reviewed so the upgrade mapping (below) does not change anyone's effective access.

## Tenant picker (phase 3)

- Hidden when the user can access exactly one tenant (all customer users; some MSP users).
- Lists only tenants the user is permitted to see.
- Supports **All my customers** and **multi-select**.
- Selection is persisted per user (session and DB) so it survives a new browser.
- Every list, dashboard, report, and CSV query honors the selection, **intersected server-side** with the user's permissions. Today this is the `SCOPE_HOOK` idea: the hook (or its successor) must intersect picker selection ∩ permitted tenants ∩ per-module permission. A client-side hide is not sufficient.
- Nav shows only modules for which the user has at least **view** on at least one selected (and permitted) tenant. Server enforcement is on every route, export, and API, including deep links and bulk actions.

## Effective access page and audit

- Each user has an **Effective access** page that explains, for each tenant and module, the resulting level and **where it comes from** (which teams, groups, and direct grants).
- Grant changes (create/update/delete of teams, groups, memberships, matrices, direct grants, picker "include new customers" flags) are written to the audit log with actor, time, and before/after.

## Migration from the current model

Current building blocks, which must keep working until cutover and then map without changing outcomes:

- `users.platform_admin` — MSP global / platform admin. Maps to a built-in, non-deletable **Platform Admin** capability, not to a customer-facing template. These users keep access to every tenant and to platform-only routes.
- `org_members.role`: `tenant_admin`, `isso`, `operator`, `readonly` (and any others in `TENANT_ROLES`).
- Group strings on the user record (Network, Finance, ISSO, …) used by `require()`.

Mapping principles:

- A platform admin remains a platform admin. They do not lose host/platform routes.
- A `tenant_admin` of org X becomes (or is attached to) a Customer Admin-equivalent grant **for org X only**.
- `isso` / `operator` / `readonly` map onto templates or explicit matrices that reproduce today's `can_write_tenant` / `require_org_access` / `view_orgs` behavior, including which modules they can already reach.
- User group strings (`require()`) are folded into module grants so that a user who today can POST to Finance still can, and a user who cannot still cannot.
- Unassigned (`org_id` NULL) rows stay invisible to tenant users, as today.
- **On upgrade, walk every user, compute effective access before and after, and refuse to apply a mapping that adds or removes a (user, tenant, module, level) tuple.** If a case cannot be mapped cleanly, leave the user on a compatibility grant that preserves the old outcome and flag it for review. Do not "fix" apparent over-privilege as part of this migration.

Do not change existing users' effective access on TEST when this is later built.

## Phasing

1. **Phase 1** — Roles, module permission enforcement, and MSP Teams (including direct per-user grants, Effective access, audit of grant changes, and the migration/compatibility layer). Customer Groups and the picker are not required yet, but enforcement must already be server-side so later phases do not punch holes. *Build phase 1 only when usage allows (under the current threshold).*
2. **Phase 2** — Customer Groups, tenant-admin grant constraints (never above own permissions, never outside the tenant), hide MSP-only pages from customer users.
3. **Phase 3** — Tenant picker, All my customers, multi-select, persistence, and making every list/dashboard/report/CSV honor the intersection of picker and permissions (`SCOPE_HOOK`).

Nav hiding can land progressively but is never a substitute for server checks.

## Non-goals for this design

- Changing passwords, MFA policy, SSO, or API client scopes (API scopes should later align with module permissions, but that is a follow-on).
- Sending email or notifications about grants.
- Building the new-customer intake form (see `docs/design/customer-intake.md`).
