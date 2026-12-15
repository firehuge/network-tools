# Compliance, STIG, and POA&M

This page is for the guided **POA&M** tracker and how it fits with findings and checklists. You do not need prior RMF experience to start a plan.

## POA&M in one sentence

A **Plan of Action & Milestones** is the list of weaknesses you still need to fix for a customer/system, with owners and due dates — suitable for export into DoD-style workbooks.

## Open the tracker (`/poam`)

1. Sign in as someone with ISSO / Network / Server / Finance access for that customer (or global admin).
2. **POA&M → New**: pick the customer, system name, and optional ISSM header fields.
3. Assign an **ISSO** user who exists in MMIT (one ISSO can cover multiple customers). Global admins cannot be the assigned ISSO on a tenant plan.
4. Add items (13 DoW-style columns): weakness, control, POC, resources, scheduled completion, milestones, risk, …
5. Log **milestones** as you work; history is kept.
6. **Complete** an item when done — it moves to the Completed sheet. You can **reopen** with a reason if needed.
7. Export **XLSX** (fills the DoW template) or **CSV**. Exports stay inside that customer.

Optional: create an item **from a finding** (and link an asset). From a device checklist, “Can’t apply a fix?” can open a formal POA&M item with evidence path — still no email and no automatic device push.

## Device checklist (related)

`/devices/{id}/checklist` is the per-device STIG/CIS checklist (tenant-isolated). Pull collectors are read-only and never auto-mark Compliant. Official DISA library import and CIS uploads are covered under Library — see FEATURES for provenance rules (no invented STIG V-IDs).

## Common failures

| Symptom | Fix |
|---------|-----|
| Cannot write POA&M | Readonly role, or wrong customer membership |
| Empty export | Wrong plan id / out of tenant scope |
| ISSO picker empty | Create an ISSO-group user and add them to the customer |

## Linux STIG / CIS scans (OpenSCAP)

Scan several profiles per host (scan option **profiles**, for example `stig, cis_server_l1`), compare MMIT's score with OpenSCAP's own score, download the stored XCCDF/HTML artifacts, and manage the SCAP Security Guide content on **Linux scan profiles** (`/linux-scans`). Host and server prerequisites (packages, `openscap-engine-sce`, sudo): [LINUX-COMPLIANCE-PREREQUISITES](../LINUX-COMPLIANCE-PREREQUISITES.md).

## Related

- [Tickets, changes, MIR](tickets-changes.md)
- [CMDB and assets](cmdb-assets.md)
- [FEATURES](../FEATURES.md)
