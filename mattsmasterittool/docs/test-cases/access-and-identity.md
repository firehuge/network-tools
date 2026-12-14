# Access model, user management and identity providers

Status per item. "Isolated E2E" = automated against a throwaway test server and synthetic data (no lab hosts).

| Item | Status | Evidence |
|---|---|---|
| Active Directory LDAP/LDAPS group -> role/customer, nested groups, no-group deny, removal | Unit (faked ldap3) **and live against a real lab Active Directory over LDAPS with full certificate validation** (CA from the lab enterprise CA, DC certificate with the DC name and Server Authentication; signing requirement left on). 29 + 6 live checks pass: all six mapped groups give the right role and customer; nested group resolves through the in-chain rule and is refused when nesting is off; provider+customer conflict refused; SuperAdmins group never grants Super Admin; no-group user denied (portal default on/off both tested); wrong password refused; promotion applies at next sign-in; removal from every mapped group is refused at next sign-in, the open session is revoked and the customer membership/role are removed (live run found stale grants staying behind: fixed with a test); TLS negatives: wrong CA, no CA, name not in the certificate, and plain LDAP simple bind (refused by the DC) all fail closed | tests/test_idp_mapping.py, tests/ad_live.py, docs/lab/ad-mmit-test-setup.ps1, docs/lab/ad-dc-ldaps-cert.md |
| Admin password reset (temp password once, forced change), emailed single-use link | Isolated E2E (local fake SMTP) | tests/e2e_users_access.py |
| Cross-customer isolation (id, list, search, export, API) | Isolated E2E + full-route probe | tests/e2e_rbac_matrix.py, tests/leak_probe.py |
| Customer admin confinement (own customer, customer-side roles only) | Isolated E2E | tests/e2e_users_access.py |
| Duo, Google Workspace, Microsoft Entra ID, Okta, Ping Identity | Documented, not live-tested | docs/IDP-GROUP-MAPPING.md |
| Forgot password (local only, off by default, generic, rate-limited, audited); AD/SSO org reset link | Isolated E2E | tests/e2e_users_access.py |
| Keycloak OIDC + SAML login with group claims -> role and customer (default deny, no-group, contradictory groups, Super Admin refused, promotion, removal + session revoke, scope all) | **Live-tested** (Keycloak on Rocky Linux 9.9, 41 checks, OIDC and SAML) | docs/IDP-GROUP-MAPPING.md |
| Keycloak federated to AD over LDAP | **Live**: Keycloak LDAPS user federation to the lab AD (read-only edit mode, OU=MMIT-Test scope, bind as an ordinary test user, group mapper with nested groups, CA trusted through the Keycloak truststore). 23/23 live checks pass: only the 10 OU users are visible (administrator, service and break-glass accounts are not), AD users sign in to MMIT through Keycloak OIDC with the right roles/customers, nested group, conflict refused, SuperAdmins not Super Admin, no-group denied, wrong password refused, Keycloak cannot edit users or reset the AD password | tests/kc_ad_live.py |
| LDAP refuses to take over local / SSO accounts | Unit (faked ldap3) | tests/test_idp_mapping.py |
| SAML attribute repeated per value (groups merged) | Unit + live (Keycloak default) | tests/test_saml_attrs.py |
| Provider Business role opens Proposals; customer side never | Unit + isolated E2E | tests/test_projects_proposals.py, tests/e2e_rbac_matrix.py |
| Operational history scoped (Ansible jobs, PAM history, scan runs, e-sign ledger) | Isolated probe (no customer-B marker) | tests/leak_probe.py |
| MSP-internal records hidden from customer-side accounts | Isolated E2E | tests/e2e_rbac_matrix.py |
| Role templates x sidebar pages (visible == opens, hidden == 403) | Isolated E2E (10 templates x 101 pages) | tests/e2e_rbac_matrix.py |
| Session revocation, MFA reset, disable/enable, lockout clear, bulk actions, SSO read-only badge | Isolated E2E | tests/e2e_users_access.py |
| AD write-back: ad.manage gate, tenancy (404 for other customer), OU scoping, refuse writes outside scope, ldap:// refused | Unit + mock directory (ldap3 MOCK_SYNC) | tests/test_ad_account_mgmt.py |
| AD write-back: create, edit, disable/enable, groups, password reset (must change), audit without secrets, step-up + CSRF on routes | Unit + mock directory (ldap3 MOCK_SYNC) | tests/test_ad_account_mgmt.py |
| AD write-back against a real domain controller | **Live** (2026-12-13, lab Active Directory over LDAPS with certificate validation): listed 10 users and 8 groups in the test OU; created and then deleted a throwaway user inside the test OU; refused a create outside the allowed OU; refused the action after a bad step-up re-auth; the audit trail recorded each action with no passwords or other secrets | docs/AD-ACCOUNT-MANAGEMENT.md, tests/test_ad_account_mgmt.py |
