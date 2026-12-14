# AD account management (write-back)

**Sysadmin -> AD accounts** (`/sysadmin/ad`, linked from *Users & access*) lets authorized MMIT users manage Active Directory
user and group accounts inside OUs an administrator chose. Every change is written back to AD over LDAPS, re-authenticated
(step-up) and audited.

> Status: unit and mock-directory tested (ldap3 MOCK_SYNC). **Not live-tested against a real domain controller yet**; see
> [test cases](test-cases/access-and-identity.md).

## What it can do

| Action | Notes |
|---|---|
| Create user | Created disabled, password set, then enabled. Optional "must change at next logon" (pwdLastSet = 0) and initial groups. |
| Disable / enable | Flips only the ACCOUNTDISABLE bit (0x2) of userAccountControl; other flags are kept. |
| Edit user | department, displayName, givenName, mail, sn, title. |
| List users and groups | Only objects inside the configured OUs. |
| Reset password | Admin-set, minimum 12 characters, "must change at next logon" on by default. The domain password policy still applies. |
| Set group membership | Only groups inside the configured OUs; the user must be in scope too. |

Not supported (by design): deleting accounts, moving objects between OUs, editing objects outside the configured OUs,
self-service password reset for AD users.

## Setup

1. **Give the DC a valid LDAPS certificate** (server auth EKU, the DC's FQDN in the SAN) issued by a CA MMIT trusts. If
   the CA is private, place its PEM bundle on the MMIT server and point the directory's *CA file* at it.
   MMIT refuses `ldap://` URLs and refuses certificates it cannot validate. There is no "ignore certificate" option.
2. **Create a dedicated service account** (for example `svc-mmit-ad`). Do not add it to Domain Admins, Account Operators
   or any other privileged group. Delegate rights on the managed OUs only (see below).
3. **Add the directory** (global administrators only): *Sysadmin -> AD accounts -> Directory*.
   - Customer: the customer this directory belongs to (leave empty for the provider's own directory).
   - URL: `ldaps://dc01.corp.example:636`
   - Bind DN or UPN of the service account, and its password (stored encrypted; never shown again).
   - Managed OUs: one DN per line, for example `OU=Staff,OU=CustA,DC=corp,DC=example`. Users and groups outside these
     OUs are never shown or changed.
   - UPN suffix used for new users (for example `corp.example`).
4. **Grant `ad.manage`** to the people who should manage accounts (global administrators only). A grant is per customer
   and only counts while the person is also a member of that customer. Global administrators hold it everywhere.

## Delegating the service account (PowerShell)

Run as a domain administrator **once**, on a management host with the RSAT ActiveDirectory module. This grants the
service account only what MMIT needs, on one OU and its children. Repeat per managed OU.

```powershell
Import-Module ActiveDirectory
$ou   = "OU=Staff,OU=CustA,DC=corp,DC=example"   # managed OU
$svc  = "CORP\svc-mmit-ad"                       # delegated service account

# Create user objects in the OU (no delete)
dsacls $ou /G "$($svc):CC;user"
# Read and write the user properties MMIT edits, on user objects below the OU
foreach ($p in "cn","department","displayName","givenName","mail","name","pwdLastSet","sAMAccountName","sn","title","userAccountControl","userPrincipalName") {
    dsacls $ou /I:S /G "$($svc):RPWP;$p;user"
}
# Reset password (extended right) on user objects below the OU
dsacls $ou /I:S /G "$($svc):CA;Reset Password;user"
# Change group membership on group objects below the OU
dsacls $ou /I:S /G "$($svc):RPWP;member;group"
# Read access for listing
dsacls $ou /I:T /G "$($svc):GR"
```

Check the result with `dsacls $ou` and confirm the account is in no privileged group:
`Get-ADPrincipalGroupMembership svc-mmit-ad | Select Name`.

Also recommended: mark the account "Account is sensitive and cannot be delegated", deny interactive logon by GPO,
use a long random password kept in your vault, and rotate it on a schedule.

## Security model

- **Audit.** Each attempt is recorded in the AD audit table (time, actor, customer, directory, action, target DN, before,
  after, result) and in the main audit log. Passwords are never stored or logged.
- **CSRF.** Every form carries the CSRF token; the global middleware rejects mutations without it.
- **Least privilege.** The bind account is delegated per OU; MMIT never needs Domain Admin. The web app does not run as
  root.
- **OU scoping.** Reads search only the configured OUs. Every write checks that the target DN, and each group DN, is
  strictly inside a configured OU (compared on DN component boundaries, case-insensitive). Anything else returns 403
  before any LDAP call.
- **Permission gate.** Every route checks `ad.manage` for the directory's customer; no grant returns 403.
- **Step-up re-authentication.** Every write asks for the actor's own password again (LDAP users are checked against
  their directory), or a current authenticator code when MFA is enrolled. 5 failures in 15 minutes lock step-up for 15
  minutes. There is no grace period.
- **Tenancy.** A directory belongs to one customer. A user only sees directories for customers they both belong to and
  hold `ad.manage` for. Asking for another customer's directory returns 404.
- **Transport.** LDAPS only, certificate required (`CERT_REQUIRED`), optional private CA bundle. Plain or unsigned
  binds are never used for writes.

## Password reset policy

- The login page **Forgot password?** emailed one-time link is for **local MMIT accounts only**.
- AD and SSO users see only the reset-portal link their organization's administrator configured (*Users & access*).
- There is no AD self-service in MMIT. AD passwords are reset only on this page, by signed-in users with `ad.manage`,
  after step-up.

## Future work

- Microsoft Entra ID through Microsoft Graph (cloud-only and hybrid tenants), using an app registration with
  administrative-unit scoped roles instead of OUs.
- Optional approval (four-eyes) for password resets and group changes on privileged groups.
