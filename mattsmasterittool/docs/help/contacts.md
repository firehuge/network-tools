# Contacts and charge codes

## Contact directory

Each customer (tenant) has a contact directory under **Ops → Contact directory** and on the **customer page** (`/orgs/{id}/customer`).

Fields: name, title, email, phone and alternate phone, notes, active flag, and role tags. Roles are multi-select from a shared seeded list (Project Manager, Finance, Service Delivery Manager, Application Owner, Network, Security, ISSO, CISO, ISSM, Executive Sponsor, Technical POC, After-hours/Emergency). Platform admins can edit the shared list; tenant editors can add roles that apply only to their customer. A contact can be marked primary for a given role (one primary per role per customer).

**Who can see and edit**

- Global (MSP) administrators see every tenant, can filter and search, and can download a CSV that honors the selected scope.
- Tenant users see only their own customer(s). Users with edit permission (tenant admin, ISSO, operator) can add or edit contacts in those tenants only. Read-only users can view.

**Update our contacts** is a simpler form for customer users to add or change directory entries.

Contacts are **reference data only**. Saving a contact does not send email, SMS, or any other notification.

The customer report includes the contact list for the selected customer.

## Charge codes

Each customer can keep charge codes with a code, description, start and end dates, status (active/inactive), and a default flag (one default per customer). Codes are selectable as an optional field on tickets, projects, budgets, and contracts, and they appear in the customer report and in ticket / project / contract exports. A charge code cannot be applied to a record in a different tenant.
