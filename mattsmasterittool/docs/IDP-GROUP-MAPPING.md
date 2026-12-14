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
| Okta (OIDC / SAML) | Documented, not live-tested |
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
- OIDC: authorization server -> Claims -> `groups` (ID token, Groups type) with a filter such as "Starts with MMIT-" (tokens carry at most 100 groups). MMIT `oidc_groups_claim` = `groups`.
- SAML: Group Attribute Statement `groups`, same filter. Values are group names.

## Ping Identity
- PingOne: map `memberOfGroupNames` (or `memberOfGroupIDs`) to claim `groups`.
- PingFederate: attribute `memberOf` from the LDAP data store (DNs); map DNs or CNs.

## Setup steps (all IdPs)
1. Create groups such as MMIT-Compliance, MMIT-CustA-Admins, MMIT-CustA-Auditors, MMIT-CustA-Users, MMIT-Finance, MMIT-HR, MMIT-MSP-Engineers (Super Admin is granted inside MMIT only).
2. Configure the groups claim as above and set its name in Settings -> SSO / SCIM / CAC.
3. Map each IdP group to a template on Admin -> Access & roles (customer templates need their customer). Groups mapped to nothing deny sign-in unless the portal default is on.
4. Give new accounts their customers on Admin -> Users & access.
