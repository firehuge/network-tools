# ITIL: ticket → change → approval → execution → closeout

Run 2026-12-11, 3:20–3:25 PM CT (21:20–21:25 UTC). MMIT 0.21.2.

## Setup
- `lab-linux-01` (Ubuntu 24.04 lab server, MMIT agent) and `lab-fw-121` (standalone PAN-OS 12.1 VM, API key stored encrypted in MMIT).
- Three lab users: engineer, team lead, ISSO.

## Steps and results
| Step | Server path | Firewall path |
|---|---|---|
| Engineer opens ticket (asset linked) | Ticket #7 *Create service account svc-drill-report*, P3, Server team → New | Ticket #8 *Add address object for new web server*, P3, Network team → New |
| Engineer raises change (plan, backout, test, window) | Change #4, Medium → auto-submitted, **Pending Approval** 21:20:59 | Change #5, Medium → **Pending Approval** 21:21:01 |
| Link ticket ↔ change, add affected asset | #7 ↔ #4, asset lab-linux-01 | #8 ↔ #5, asset lab-fw-121 |
| Approval chain (Medium = owner team + ISSO) | Step 1 Technical review (Server) – team lead e-signed; step 2 Security review (ISSO) – ISSO e-signed → **Approved** 21:21:10 | Step 1 Technical review (Network); step 2 ISSO → **Approved** 21:21:14 |
| Schedule and start | Scheduled → **In Progress** (actual start 21:21:17) | Scheduled → In Progress (21:21:19) |
| Ticket follows | #7 → In Progress | #8 → In Progress |
| Live work | `useradd --system --shell /usr/sbin/nologin svc-drill-report`; `getent passwd` shows the account with nologin | `set address MMIT-DRILL-WEB01 198.51.100.10/32`, partial commit (this admin only) job OK; running config returns 198.51.100.10/32 |
| Backout (drill cleanup) | `userdel`; getent returns nothing | delete object, commit job OK; running config: *No such node* |
| Close change with evidence note | **Completed / Successful**, closed 21:25:01 | **Completed / Successful**, closed 21:25:03 |
| Ticket closeout | #7 Resolved → Closed | #8 Resolved → Closed |

Every transition is in the change history, both e-signatures are stored with signer, decision, time and hash, and
the audit log has an entry per action.

## Found while running it
- A new staff account that is not a global admin gets a bare **Not found** when it opens a ticket on an asset that
  has no organization (single-team installs leave assets unassigned). The drill users were made global staff;
  see the UX list in the report.
- An engineer has to know the change form needs a plan, backout plan and window before it will submit; the form
  only says so after the fact.
