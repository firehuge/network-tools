# Users, teams, ownership and approvals

**Default: single-admin mode.** One admin login (from `ACR_ADMIN_USER` and the generated
`initial_admin_password`) can do everything, and no user database is needed. API bearer tokens and the
local CLI always act as admin.

Turn on role-based access with `acr rbac on`, or from **Users → Role-based access** in the GUI.

While role-based access is off, users you add on the Users page **cannot log in**. Only the built-in
admin works. The page shows a banner that says so. After you turn it on, those users can sign in
with the passwords you set.

When role-based access is on, the built-in login still works and is treated as an admin, even if there
is no matching user in the list. It uses `ACR_ADMIN_USER` (default `admin`) and the password in
`ACR_ADMIN_PASSWORD_FILE`, or `initial_admin_password` in the data directory if that file is not set.

| Role | Can |
|---|---|
| viewer | read everything |
| operator | Renew now, deploy, and edit bindings, schedules and groups for certificates and devices **owned by one of their teams**. Any operator can act on unowned resources. |
| approver | everything an operator can do, plus approve or reject requests for their teams |
| admin | everything for all teams; manage users, teams and settings; **override** a pending request (a reason is required). Admins do not need a team. |

Ownership: `acr set-owner cert pa440-gp netsec` or `acr set-owner device f5 apps`. A binding belongs to its
certificate's team. If the certificate has no team, it belongs to the device's team.

## Managing users

Admins can add, edit, disable or enable, reset a password, and delete users from **Users & access**,
or from the CLI. Every change is written to the audit log (`user.add`, `user.update`,
`user.password_reset`, `user.delete`). Passwords are never stored in the log.

You cannot delete, disable, or demote the last enabled admin in the user list while role-based access
is on, unless the built-in admin login above is still available (the username is set and the password
file exists and is not empty). That keeps you from locking yourself out. The guard does not apply
while role-based access is off, because those list users cannot log in anyway.

Any signed-in user who has a row in the user list can change their own password at **Account**
(click your name in the header). The built-in admin password is not stored there; change the password
file instead.

```sh
acr rbac on && acr approvals on
acr add-team netsec
printf '%s\n' "$PW" | acr add-user olga operator --team netsec
printf '%s\n' "$PW" | acr add-user abe approver --team netsec
acr set-user olga --role approver --team netsec
printf '%s\n' "$NEW_PW" | acr passwd olga
acr set-user olga --disable
acr set-user olga --enable
acr delete-user olga --yes
acr set-owner cert pa440-gp netsec
acr approvals list
acr decide 4 approve --note "change CHG0042"
```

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
