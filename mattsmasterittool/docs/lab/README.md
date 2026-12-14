# Lab fixtures for the identity tests

- ad-mmit-test-setup.ps1: creates one OU (MMIT-Test) with test groups (including a nested group) and users in a lab Active Directory domain.
  Generated passwords go to a root/Administrators-only file on the DC; nothing is printed or committed. Remove the OU to clean up.
- Keycloak: any current release (Apache-2.0). Create a realm with the groups from docs/IDP-GROUP-MAPPING.md, an OIDC client with a Group Membership mapper
  and a SAML client with a signed assertion, a Group list mapper and username / email / name attribute mappers. Details in docs/IDP-GROUP-MAPPING.md.
