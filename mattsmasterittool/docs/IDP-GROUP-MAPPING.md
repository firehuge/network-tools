# Identity provider group -> MMIT role mapping

MMIT maps directory / IdP groups to **role templates** on Admin -> Access & roles (IdP group -> template; MSP Super Admin can
never come from an IdP). The per-protocol JSON maps (Settings -> SSO / SCIM / CAC, `ldap_group_map`) still apply too.
A mapping can also name the customer (customer-side templates) and the scope (provider templates), so a directory group can scope access. Users whose groups map to nothing are denied unless Access & roles allows the least-privilege portal default.

| IdP | Status |
|-----|--------|
| Active Directory (LDAP/LDAPS) | Unit-tested with a faked directory (nested groups, deny, removal); live run blocked in the lab; setup script in docs/lab/ |
| Duo (SSO, SAML) | Documented, not live-tested |
| Google Workspace (SAML) | Documented, not live-tested |
| Keycloak (OIDC + SAML) | **Live-tested** (41 checks); LDAP federation to AD not yet tested |
| Microsoft Entra ID (OIDC / SAML) | Documented, not live-tested |
| Okta (OIDC) | **Okta (live-tested) 2026-12-15**; SAML documented, not live-tested |
| Ping Identity (PingOne / PingFederate) | Documented, not live-tested |

## Active Directory (LDAP / LDAPS)
- Settings (Settings -> Active Directory / LDAP): `ldap_url` (use `ldaps://dc.example.com:636`), `ldap_user_dn_format` (`{username}@example.com`), `ldap_base_dn`,
  optional `ldap_ca_file` (PEM bundle to trust for LDAPS; the server certificate is always validated), `ldap_nested` (default on).
- Requires the optional `ldap3` package (the installers add it).
- Groups: direct `memberOf` plus, when `ldap_nested` is on, **nested groups** through the AD in-chain rule (`member:1.2.840.113556.1.4.1941:=<user DN>`). A server that does not support the rule falls back to direct membership.
- Map the full group DN or just its name (CN) on Access & roles. Pick the customer for customer-side templates, and the scope for provider templates.
- Group changes apply at the **next sign-in**: roles and customer membership are rewritten from the groups every time. A user who is no longer in any mapped group is refused and their open sessions are revoked.
- A user with no mapped group is **denied** by default. Admin -> Access & roles can instead allow a least-privilege portal user with no customer data.
- Contradictory groups are refused: provider and customer templates together, or customer templates for two different customers.
- A directory account can never take over a local or SSO account with the same username.

## Duo
- Duo SSO (SAML): send group membership from the authentication source as attribute `groups` (group names). Duo used only as MFA in front of another IdP adds no groups.

## Google Workspace
- SAML app -> Group membership: map selected groups to an app attribute (e.g. `groups`); only listed groups are sent. "Sign in with Google" OIDC carries no groups, so use SAML.

## Keycloak
- OIDC: client scope mapper "Group Membership", claim name `groups`, "Full group path" **off** (else values look like `/MMIT-Finance`). Confidential client, authorization code flow with PKCE (MMIT sends it). Live-tested.
- SAML: mapper "Group list", attribute name `groups`, full group path off. Sign the **assertion** (MMIT verifies a signed assertion and rejects anything else) and add attribute mappers `username`, `email` and `name`; set the same names in Settings -> SSO. "Single Group Attribute" may be on or off: off sends one Attribute element per group and MMIT merges them. Live-tested.
- The client ID of the SAML client must equal the SP entity ID shown on Settings -> SSO; the redirect / ACS URL is the `/sso/saml/acs` shown there.
- With LDAP user federation add a group-ldap-mapper to import AD groups (not live-tested).

## Microsoft Entra ID
- OIDC: App registration -> Token configuration -> Add groups claim. Entra sends group **object IDs (GUIDs)** by default: map the GUIDs, or emit sAMAccountName / cloud group display names for groups assigned to the app.
- Overage: over 200 groups (JWT) or 150 (SAML) Entra drops `groups` and sends `_claim_names` / `hasgroups`, expecting a Microsoft Graph call. MMIT stays offline and does not call Graph: use "Groups assigned to the application", or App roles (`roles` claim) and set the MMIT groups claim to `roles`.
- SAML group claim: `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` (set `saml_groups_attr`).

## Okta
Status: **Okta (live-tested) 2026-12-15**: 27/27 checks passed with a headless browser driving Okta's hosted sign-in (tests/okta_live_oidc.py) against an Okta Integrator Free org, plus 13 unit tests with a mocked Okta-style provider (tests/test_oidc_okta.py). Live: admin-group user signed in and landed on the dashboard with the Admin group from the groups claim (never global administrator: platform_admin stays 0, Settings -> SSO answers 403); viewer-group user got the MSP Read-only / Auditor template and was denied Settings -> SSO and Access & roles; Sign out ended the MMIT session and revoked the cookie (local sign-out only, no RP-initiated logout); a tampered state was rejected (400), a changed nonce was rejected (401 Nonce mismatch), a replayed callback was rejected (400); a user with no mapped group was refused (403) by default, or signed in as a Customer portal user with the portal default on.

### Okta app setup (OIDC)
1. Okta admin console -> Applications -> Create App Integration -> **OIDC - OpenID Connect** -> **Web Application**.
2. Grant type: **Authorization Code** only (MMIT always sends PKCE S256; leave Implicit and Client Credentials off). Client authentication: client secret.
3. Sign-in redirect URI: `https://mmit.example.com/sso/oidc/callback`, exactly the callback shown on Settings -> SSO / SCIM / CAC. It is built from
   the **Base URL** setting, so set that first. Add one URI per hostname users really type (a lab might use `http://localhost:8091/sso/oidc/callback`).
   Sign-out redirect URI (optional): `https://mmit.example.com/login`.
4. **Assignments**: assign the MMIT groups (or users) to the app. Unassigned users get Okta's own page "You are not allowed to access this app" and
   never reach MMIT. With the custom authorization server, also make sure it has an **access policy** that applies to the app
   (Security -> API -> Authorization Servers -> default -> Access Policies) with a rule for the Authorization Code grant; with no policy Okta refuses
   the sign-in the same way ("You are not allowed to access this app"), even for assigned users. The app's authentication policy must also let them in, and it decides whether Okta asks for MFA (MMIT does not see Okta's MFA).
5. Copy the **Client ID** and **Client secret** into Settings -> SSO / SCIM / CAC. The secret is stored encrypted and never shown again.

### Issuer
- Custom authorization server (recommended): issuer `https://<your-org>.okta.com/oauth2/default` (or `/oauth2/<server id>`). MMIT reads
  `<issuer>/.well-known/openid-configuration` and refuses a discovery document whose `issuer` differs, so do not mix the org issuer
  (`https://<your-org>.okta.com`) with a custom server's issuer.
- The org authorization server (`https://<your-org>.okta.com`) also works. The groups claim then comes from the app's Sign On tab instead (below).

### Groups claim
- Custom authorization server: Security -> API -> Authorization Servers -> default -> Claims -> Add Claim: name `groups`, include in **ID Token**
  (Always), value type **Groups**, filter such as Matches regex `^mmit-.*` (or `.*`). Okta puts at most 100 groups in a token, so filter.
- Org authorization server: the app's Sign On tab -> OpenID Connect ID Token -> Groups claim type **Filter**, name `groups`, same filter.
  That app-level setting does not apply to tokens from a custom authorization server.
- MMIT: `oidc_groups_claim` = `groups`, `oidc_username_claim` = `preferred_username` (Okta sends the user's login, usually an email address;
  MMIT accepts email-style usernames). Scopes stay `openid profile email`.
- A missing groups claim counts as "no groups": the user is denied unless the portal default is on (below).

### Group mapping
- Admin -> Access & roles -> Directory / IdP group table: map each Okta group name to a role template, for example `mmit-viewers` -> **MSP Read-only / Auditor**,
  `mmit-noc` -> **MSP NOC / Network**, `mmit-custa-users` -> **Customer User** (pick the customer). Names match case-insensitively.
- The per-protocol map on Settings -> SSO can put the Admin *group* on a user (oidc_group_map maps the Okta admin group to Admin, only with "Allow mapping to Admin" ticked), but the
  Admin group alone gives no global access: global administrator is users.platform_admin, which no IdP can grant. Seen live: the admin-group user got groups Admin, platform_admin 0 and 403 on Settings -> SSO.
  A global administrator promotes such a user by hand on Admin -> Access & roles if that is intended.
- A user whose groups map to nothing is refused with "Your directory groups do not map to any MMIT role" (the default), or becomes a
  least-privilege Customer portal user with no customer data when Access & roles allows the portal default.

### Okta Integrator Free (developer) org gotchas
- The free org only lets you add users whose email address uses the **same email domain as the account that created the org**. An org created
  as `admin@example.com` can add `alice@example.com` but not `alice@example.net`. Plan test-user addresses on that domain.
- The free plan caps users (10 at the time of testing), so two or three test users are plenty.
- New orgs default to an authentication policy that requires Okta Verify. For unattended test users, give the MMIT app its own policy
  (for example password only, lab use only) or a browser test stops at the MFA prompt.

### Sign-out
- MMIT's Sign out ends the MMIT session, and the signed cookie is revoked server-side too. It does not call Okta's end-session endpoint (no
  RP-initiated logout yet), so the Okta session stays and clicking the SSO button again signs straight back in until Okta's session ends.
  On shared machines, also sign out of Okta.

### SAML
- Group Attribute Statement `groups`, same filter. Values are group names.

## Ping Identity
- PingOne: map `memberOfGroupNames` (or `memberOfGroupIDs`) to claim `groups`.
- PingFederate: attribute `memberOf` from the LDAP data store (DNs); map DNs or CNs.

## Setup steps (all IdPs)
1. Create groups such as MMIT-Compliance, MMIT-CustA-Admins, MMIT-CustA-Auditors, MMIT-CustA-Users, MMIT-Finance, MMIT-HR, MMIT-MSP-Engineers (Super Admin is granted inside MMIT only).
2. Configure the groups claim as above and set its name in Settings -> SSO / SCIM / CAC.
3. Map each IdP group to a template on Admin -> Access & roles (customer templates need their customer). Groups mapped to nothing deny sign-in unless the portal default is on.
4. Give new accounts their customers on Admin -> Users & access.
