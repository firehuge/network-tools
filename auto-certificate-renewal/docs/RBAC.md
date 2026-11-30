# Users, teams, ownership and approvals

**Default: single-admin mode.** One admin login (from `ACR_ADMIN_USER` and the generated
`initial_admin_password`) can do everything, and no user database is needed. API bearer tokens and the
local CLI always act as admin.

Turn on role-based access with `acr rbac on`, or from **Users → Role-based access** in the GUI.

| Role | Can |
|---|---|
| viewer | read everything |
| operator | Renew now, deploy, and edit bindings, schedules and groups for certificates and devices **owned by one of their teams**. Any operator can act on unowned resources. |
| approver | everything an operator can do, plus approve or reject requests for their teams |
| admin | everything for all teams; manage users, teams and settings; **override** a pending request (a reason is required) |

Ownership: `acr set-owner cert pa440-gp netsec` or `acr set-owner device f5 apps`. A binding belongs to its
certificate's team. If the certificate has no team, it belongs to the device's team.

## Approvals

`acr approvals on` turns the workflow on. After that, an operator's **Renew now** or **live deploy** becomes
a request on the **Approvals** page and does not run until someone decides on it:

- A **different** person must approve it: an approver of the owning team, or an admin (two-person rule).
- **Reject** ends the request.
- An **admin override** runs it straight away and needs a written reason.

Each step is written to the hash-chained audit log: `approval.request`, `approval.approved`,
`approval.rejected`, `approval.overridden` and `authz.denied`.

Passwords are stored as PBKDF2-HMAC-SHA256 with 600 000 iterations and a 16-byte salt (SP 800-132). They must
be at least 12 characters (SP 800-63B).

```sh
acr rbac on && acr approvals on
acr add-team netsec
printf '%s\n' "$PW" | acr add-user olga operator --team netsec
printf '%s\n' "$PW" | acr add-user abe approver --team netsec
acr set-owner cert pa440-gp netsec
acr approvals list
acr decide 4 approve --note "change CHG0042"
```
