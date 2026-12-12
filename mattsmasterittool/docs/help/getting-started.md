# Getting started

Plain-English guide for someone new to running an MSP (managed service provider) practice in MMIT. You do **not** need prior MMIT experience.

## What you will do first

1. Sign in as a **global administrator** (platform admin).
2. Open **Setup → Checklist** (`/setup/checklist`) — a progress list that links into the real guided flows.
3. Create your first **customer** (tenant).
4. Optionally assign any leftover “unowned” data to that customer.
5. Add devices, turn on collectors, take a backup, and read About / Legal.

Nothing on this path emails anyone or changes device passwords.

## First-run checklist (`/setup/checklist`)

Global admin only. Each row is a task with a link:

| Task | Where it goes |
|------|----------------|
| Create a customer | `/setup/customer` |
| Assign legacy data (optional) | `/setup/assign` |
| Add devices | Assets |
| Collectors / monitoring | Monitoring |
| Full backup | Settings → Backup |
| About / Legal | `/about`, `/legal` |

You can leave and come back; the checklist re-reads live progress.

## Create a customer (`/setup/customer`)

Think of a **customer** as one company you manage. In MMIT that company is an **org** (tenant). Their devices, tickets, findings, and reports stay separated from other customers.

Happy path:

1. Open **Setup → Customer**.
2. Enter the customer **name** (unique). You can resume later if you stop mid-wizard.
3. Create or attach the first **tenant admin** for that customer (someone who can run day-to-day work for *only* that customer).
4. Optional starter notes — skip if you do not need them.
5. Finish. The customer appears under Orgs and in customer pickers (reports, POA&M, assign, …).

Notes:

- Only **global administrators** can run this wizard. Tenant users get 403.
- Re-running with the same name is safe (idempotent) — it will not invent a second customer.
- Creating a tenant admin here does **not** make them a global admin.

## Assign leftover data (`/setup/assign`)

If MMIT was used before tenancy, some rows may still have **no customer** (`org_id` empty). Those rows are invisible to tenant users on purpose.

Happy path:

1. Open **Setup → Assign**.
2. Filter by module (assets, tickets, …). Counts show how many unowned rows exist.
3. **Dry-run preview** — see exactly what would move, including linked child notes. Nothing is written yet.
4. **Confirm** only when the preview looks right. An audit entry is recorded.
5. **Undo** is available if you confirmed the wrong set.

Rules:

- Nothing is auto-assigned. You must confirm.
- Tenants cannot use this page (403).
- Circuits without an asset link are listed as not assignable until you link them to an asset.

## After setup

- Add devices under **Assets** (or enroll an agent).
- Use **Reports → Customer report** when you need a printable HTML / XLSX pack for one customer and a date range (on-demand download only — no email).
- Under **Scans**, weekly discovery (Sunday 02:00, all known subnets) and weekly compliance + certificates (Saturday 03:00, all assets) are on by default. The **Nightly vulnerability scan** is off until you turn it on with Enable — it will then scan all assets every night at 01:00. You can still **Run now** at any time.
- Take a **full backup** before major changes (see [MMIT backup and HA](backup-ha.md)).

## Common failures

| Symptom | Likely cause | What to do |
|---------|--------------|------------|
| 403 on `/setup/...` | Signed in as tenant, not global admin | Use a platform admin account |
| Customer name rejected | Name already exists | Pick another name or resume the existing draft |
| Tenant cannot see old assets | Rows still NULL-org | Global admin runs `/setup/assign` dry-run → confirm |
| Checklist stuck | Linked step not finished | Open the linked page and complete it; refresh checklist |

## Related

- [Tenancy and customers](tenancy.md)
- [CMDB and assets](cmdb-assets.md) (lifecycle / EOL)
- [MMIT backup and HA](backup-ha.md)
- [FEATURES](../FEATURES.md)
