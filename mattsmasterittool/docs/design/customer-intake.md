# Future: new-customer intake / sign-up form (design only)

This is a design note. Nothing in this document is implemented in the current release.

## Intent

When a new customer is brought onto MMIT, an intake / sign-up form should collect the information the MSP needs to stand up the tenant — without inventing a public self-service portal in this phase. The existing guided **Customer setup** (`/setup/customer`) stays the operator path for naming the org and attaching a tenant admin. Intake would sit in front of or beside that flow.

## Configurable required vs optional fields

A platform administrator should be able to mark each intake field as **required** or **optional** for new customers, and change that configuration later without a code change. Suggested field catalog (not final, and not built):

- Organization legal name and display name
- Primary address / sites
- Billing / finance contact and (once charge codes exist) a default charge code
- Technical POC, after-hours / emergency contact, executive sponsor (directory roles already defined in the contact directory)
- Contract or PO reference
- Requested modules or scope notes
- Data-handling or compliance flags the MSP needs on file

Required vs optional should be stored as configuration (for example a settings table or a small JSON document), not hard-coded in the form template. Tenant-side users who later use **Update our contacts** should not be able to raise the requiredness of MSP-only fields, and the form must not send email or invites.

## Out of scope for now

- Public anonymous sign-up on the internet
- Automatic tenant provisioning from the form without an MSP admin
- Email confirmation or notification (standing MMIT rule: no email / SMTP / notifications from this work)
- Changing the current access model or existing users' effective access

The access model in `docs/design/access-model.md` (when present) should describe who can configure the field list and who can submit intake. This note only records the requirement that required vs optional is admin-configurable.
