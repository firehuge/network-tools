# Tenancy and customers

MMIT is built for MSPs: one install, many customers, hard walls between them.

## Words to know

| Term | Meaning |
|------|---------|
| **Global / platform admin** | Sees all customers. Runs Setup, Diagnostics, host backup/HA, time settings. |
| **Customer / org / tenant** | One company you manage. |
| **Tenant admin** | Admin *for that customer only* — cannot touch other customers or host settings. |
| **ISSO / operator / readonly** | Day-to-day roles inside a customer. Readonly cannot write. |

A user can belong to more than one customer with different roles.

## What stays global on purpose

Host NTP, MMIT self-backup/HA, and `/setup/*` are **system-only**. Tenant users cannot open them. That is intentional — those controls affect the whole appliance, not one customer.

## Customer setup and assign

See [Getting started](getting-started.md) for the guided `/setup/customer` and `/setup/assign` flows.

## Day-to-day isolation

- Lists and exports only show rows for customers you belong to (global admin sees all, optional org filter on some pages).
- Creating tickets/changes/findings stamps the owning customer from the asset or an explicit org picker.
- Cross-customer IDs return 404/403 — not a soft “empty” list that leaks existence when it would be unsafe.

## Customer report

**Reports → Customer report** (`/reports/customer`): global admin or tenant admin of that customer picks one customer + date range → HTML (print to PDF) and optional XLSX. On-demand only — MMIT does not email or schedule this report.

## Common failures

| Symptom | Fix |
|---------|-----|
| Empty Assets for a tenant | Membership missing, or data still unassigned (NULL org) |
| Cannot grant tenant_admin | Only global admin or an existing tenant_admin of that org can grant it |
| Module says “not tenant-scoped yet” | Ask a global admin; some facility modules stay shared/locked by design |

## Related

- [Getting started](getting-started.md)
- [Security and access](security-access.md)
- [TENANCY.md](../TENANCY.md)
