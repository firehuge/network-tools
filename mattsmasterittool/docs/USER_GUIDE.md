# Matt's Master IT Tool (MMIT) — User Guide

**Version 0.39.0-beta.1 · Public Beta.** This guide walks through every part of MMIT in plain language. You do not need to be an IT expert: each page below says **what it does**, **who uses it**, **how to use it step by step**, and **tips and safety defaults**.

> MMIT is in public beta. It is free, open-source (Apache-2.0) and provided as-is. Try it in a lab first, keep backups, and send feedback.

## Contents

- [1. Before you start: key ideas](#1-before-you-start-key-ideas)
- [2. First-time login and setup](#2-first-time-login-and-setup)
- [3. Users, roles (RBAC) and customers](#3-users-roles-rbac-and-customers)
- [4. Finding your way around](#4-finding-your-way-around)
- [5. Admin](#5-admin)
- [6. Assets & Network](#6-assets--network)
- [7. Monitoring](#7-monitoring)
- [8. Operations](#8-operations)
- [9. Reports](#9-reports)
- [10. Security & Compliance](#10-security--compliance)
- [11. Service Desk](#11-service-desk)
- [12. Agents and 1-click self-update](#12-agents-and-1-click-self-update)
- [13. Check for updates (upgrading MMIT)](#13-check-for-updates-upgrading-mmit)
- [14. Safety defaults (what never runs on its own)](#14-safety-defaults-what-never-runs-on-its-own)
- [15. Troubleshooting](#15-troubleshooting)
- [16. Glossary](#16-glossary)

## 1. Before you start: key ideas

- **Single pane of glass.** Assets, monitoring, tickets, changes, security and cost live in one place and link to each other. A CVE links to the asset, the asset links to its ticket, the ticket links to the change that fixed it.
- **Agents for servers, agentless for appliances.** Servers and PCs (Linux, macOS, Windows) run a small MMIT agent that calls home over HTTPS 443. Firewalls, switches and appliances are never given an agent: MMIT reads them through their API, a read-only service account, SSH or SNMPv3.
- **Nothing runs by surprise.** Scans, discovery, syncs, patching and exports run only when you click a button or turn on a schedule. Every schedule ships OFF.
- **Everything is audited.** Logins, changes, exports and approvals are written to a tamper-evident audit log.

## 2. First-time login and setup

1. Install MMIT (see the [README](../README.md#quick-start); the [Tested platforms](../README.md#tested-platforms) table lists the operating systems checked live, including Rocky Linux 9 and 10). The installer prints the address, for example `https://mmit.example.com/` (Linux full install) or `http://127.0.0.1:8080/` (standalone, container, Windows).
2. Open the address in a browser. A fresh install has **no default password**: you are sent to **/setup/first-admin**.
3. Create the platform admin: username, a password of at least 12 characters with letters and digits, and your email.
4. Sign in. Open **Admin → First-run checklist** and work through it:
   - **Change the initial admin password** if you used a temporary one: click your name (top right) → **Change password**. Any user can change their own password; admins can reset anyone's from **Admin → Settings → Users**.
   - Set **Admin → Settings → Server URL** to the address agents and users will use (for example `https://mmit.example.com`). Agent install commands use it.
   - Check **Admin → Time / NTP**.
   - Take a first backup in **Admin → Backup & HA**.
5. Add your first server (**Monitoring → Add Agent**) or device (**Monitoring → Add Device**).

## 3. Users, roles (RBAC) and customers

**Groups (roles)** decide what each person can open. A user can have several. In alphabetical order:

| Group | Typical person | Can do |
|---|---|---|
| Admin (platform admin) | MMIT owner | Everything, including Settings, users, updates and all customers |
| Auditor | Internal/external assessor | Read-only access to evidence, audit log and compliance; accounts can expire |
| Customer | Requester at a customer | Short, request-focused menu: tickets, catalog, knowledge base, status page |
| Finance | Finance / TBM | Costs, licenses, property, cloud spend, EOL |
| Help Desk | Service desk agent | Tickets, catalog, on-call, status page |
| ISSO | Security officer | Findings, compliance, approvals, POA&M, audit |
| Network | Network engineer | Network devices, configs, IPsec, topology, firewall rules |
| PM | Project / program manager | Projects, reports, POA&M views |
| Server | Server / systems engineer | Servers, agents, patching, software |

**Create a user:** Admin → Settings → **Users & groups** → **Add user** → pick groups → Save. Prefer the least access that lets the person do their job.

**Customers (tenants):** MSPs and multi-department shops create one customer per organisation in **Admin → Customers & API**. Customer users see only their own records. The customer picker at the top of the page lets staff with access to several customers view one or many at once. Single-company installs can ignore customers.

## 4. Finding your way around

- The **left menu** has seven sections in alphabetical order; each opens into one alphabetical list. You only see pages your role can open.
- Lists work like ServiceNow: sort by clicking a column, filter in the column header, save a view, select rows for bulk actions, export to CSV/Excel.
- **Light / Dark / System** theme buttons are at the top right.
- The footer shows the version, **About**, **Get the latest version**, and (for admins) **Check for updates**.

## 5. Admin

Pages in this section: [About](#about) · [API docs](#api-docs) · [Assign existing records](#assign-existing-records) · [Auditor accounts](#auditor-accounts) · [Backup & HA](#backup--ha) · [Customer setup](#customer-setup) · [Customers & API](#customers--api) · [Diagnostics](#diagnostics) · [First-run checklist](#first-run-checklist) · [Legal](#legal) · [Settings](#settings) · [SSO / SCIM / CAC](#sso--scim--cac) · [System health](#system-health) · [Time / NTP](#time--ntp)

### About

`/about`

- **What it does:** Shows the MMIT version (0.39.0-beta.1, Public Beta), build date, git commit, the Supported devices tables (Agentless network devices and Agent-based servers & endpoints, both alphabetical, built from the live connector and agent code) and the **Get the latest version** link to the public `network-tools` folder.
- **Who uses it:** Everyone; platform admins also see **Check for updates**.
- **How to use it:**
  1. Open **Admin → About**.
  2. Read the version and build date before you ask for support.
  3. Use **Supported devices** to see which collection methods (Device API, SNMPv3, SSH) each network vendor supports (**Agentless (Network Devices)**), and what the MMIT agent does on each server OS (**Agent-based (Servers & Endpoints)**: live metrics and inventory, patching, hardening checklists, file integrity, certificates). Cells show only what ships today; a dash means not supported.
- **Tips / safety defaults:** Include the version and commit from this page in every bug report.

### API docs

`/apidocs`

- **What it does:** Offline OpenAPI 3.1 documentation of MMIT's REST API, generated from the live routes: endpoints, scopes, the filter columns of every list, the error, paging, rate-limit, ETag and idempotency rules, and curl and Python examples. A static copy per release and a dependency-free Python client are in `docs/api/`.
- **Who uses it:** Platform admins and integrators.
- **How to use it:**
  1. Open **Admin → API docs**.
  2. Create an API client under **Customers & API** first.
  3. For scripts, create a personal access token on **API tokens** (`/apitokens`): pick the scopes, an expiry and, if you like, the addresses it may be used from. It is shown once and can be revoked. Or exchange the client credentials for a 1-hour token.
  4. Every call is audited, and the API tokens page lists recent requests, including refused ones.
- **Tips / safety defaults:** Give each integration its own API client so you can revoke it alone. Create calls (tickets, assets) need an `Idempotency-Key` so a retry never makes a second record.

### Assign existing records

`/setup/assign`

- **What it does:** Maps records that have no customer (assets, tickets, findings) to the right customer in bulk.
- **Who uses it:** Platform admins of multi-customer (MSP) installs.
- **How to use it:**
  1. Open **Admin → Assign existing records**.
  2. Filter, select rows, pick a customer, click **Assign**.
- **Tips / safety defaults:** Single-company installs can ignore this page.

### Auditor accounts

`/auditors`

- **What it does:** Creates time-limited, read-only Auditor accounts that expire automatically.
- **Who uses it:** Platform admins and tenant admins.
- **How to use it:**
  1. Open **Admin → Auditor accounts** and click **Add auditor**.
  2. Pick the customer(s) and an expiry date.
  3. Send the auditor the sign-in link out of band.
- **Tips / safety defaults:** Auditors can read evidence and the audit log but cannot change anything.

### Backup & HA

`/settings/backup`

- **What it does:** Takes a single all-in-one backup file of MMIT (database, keys, settings), restores it, and optionally copies backups to S3, Azure Blob or other object storage. Also shows warm-standby / HA status.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Backup & HA**.
  2. Click **Back up now** and download the file to a safe place.
  3. Optional: add an off-box destination and test it.
- **Tips / safety defaults:** Backups contain encrypted secrets; keep the file as safe as the server itself. Off-box copies are OFF until you configure them.

### Customer setup

`/setup/customer`

- **What it does:** A guided wizard that collects a new customer's sites, contacts, networks and preferences in one pass.
- **Who uses it:** Platform admins onboarding a customer.
- **How to use it:**
  1. Open **Admin → Customer setup**.
  2. Fill each step; required fields are marked.
  3. Finish to create the customer and its starter records.
- **Tips / safety defaults:** You can come back later; nothing is emailed to the customer.

### Customers & API

`/orgs`

- **What it does:** Creates customers (tenants), their admins, and OAuth2 API clients.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Customers & API**.
  2. Click **Add customer**, then add users or a tenant admin.
  3. Under **API clients**, create a client and copy the secret (shown once).
- **Tips / safety defaults:** Tenant isolation is enforced on every page: customer users only ever see their own records.

### Diagnostics

`/diagnostics`

- **What it does:** Health of background workers, database size, recent errors, and a downloadable support bundle with secrets removed.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Diagnostics**.
  2. Review red items first.
  3. Click **Download support bundle** when asked for logs.
- **Tips / safety defaults:** The support bundle redacts passwords, keys and tokens.

### First-run checklist

`/setup/checklist`

- **What it does:** A step list of everything a new install should do: admin password, Server URL, time sync, first backup, first agent, first device.
- **Who uses it:** Platform admins on day one.
- **How to use it:**
  1. Open **Admin → First-run checklist**.
  2. Work top to bottom; each item links to the right page.
  3. Items turn green when done.
- **Tips / safety defaults:** Nothing on the list starts a scan or schedule by itself.

### Legal

`/legal`

- **What it does:** The Apache-2.0 license, NOTICE, third-party licenses and the as-is legal notice you accepted at install.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Admin → Legal**.
- **Tips / safety defaults:** MMIT is free, open-source software provided as-is.

### ServiceNow integration

`/integrations/servicenow` (beta)

- **What it does:** Connects MMIT to a ServiceNow instance through the REST Table API. Optional and off by default. Three parts, each switched on separately:
  - **Incidents:** an urgent MMIT alert (severity Critical or High by default) opens one ServiceNow incident. The same alert again adds a work note instead of a second incident. When every MMIT alert linked to the incident has cleared, MMIT resolves it (state Resolved, with a resolution code and notes). The incident number and state show under the alert in **Monitoring → Alerts**.
  - **Change requests:** new MMIT changes are sent as ServiceNow change requests once they leave Draft. That includes changes filed by Server patching, Network patching (PAN-OS and FortiGate upgrades), firewall rule requests, IPsec tunnels, config drift and certificate automation. Any change can also be sent from its page (**Related** tab → **Send to ServiceNow**). ServiceNow's approval and state are read back and shown there. MMIT's own approvals still decide the MMIT change.
  - **CMDB push:** one-way push of the customer's MMIT assets to `cmdb_ci` (or another `cmdb_ci_*` or custom `u_*` class). It always starts with a dry-run preview. Each asset is matched on a stable correlation ID, so pushing twice never creates duplicates.
- **Who uses it:** Each customer's tenant admins, for their own customer. Global admins can set up any customer, plus a **Platform** connection for records that belong to no customer. On a single-team install, records belong to the default organization, so set up that one.
- **How to use it:**
  1. In ServiceNow, create an integration user with the roles to read and write incidents, change requests and CMDB CIs (for example `itil` plus a CMDB role).
  2. Open **Admin → ServiceNow (beta)** and pick the customer.
  3. Enter the instance URL (for example `https://<instance>.service-now.com`), the user name and password, then **Save**. OAuth client credentials are optional. They need an OAuth application registry entry with the client credentials grant enabled.
  4. Click **Test connection**. It reads one record from the incident table.
  5. Tick **Connection on**, choose **Incidents from urgent alerts** and/or **Change requests**, then **Save**. Only alerts raised and changes filed after you switch these on are sent.
  6. For the CMDB, click **Preview (dry run)**, review the list, then **Push**.
  7. **Sync now** runs a cycle immediately. Otherwise MMIT syncs in the background and reads states back on the schedule you pick (5, 15, 30 or 60 minutes).
- **Tips / safety defaults:**
  - Nothing is sent while the connection is off.
  - The password and client secret are encrypted at rest and never shown again. Leave the field blank to keep the saved value. **Disconnect** turns the integration off and erases them.
  - Tenant admins can use ServiceNow-hosted instances (`*.service-now.com`) only. A global admin can set a custom host. MMIT always requires https.
  - Calls time out and retry with backoff on rate limits (HTTP 429) and server errors. A failing connection pauses for longer after each failure, up to an hour.
  - Every settings change, test, sync, CMDB run and record MMIT creates is in the audit log (never the secret). The page also shows the last 50 integration actions.
  - Free developer instances sleep when idle. Wake yours from the developer portal if Test connection reports a redirect or a non-JSON answer.

### Settings

`/settings`

- **What it does:** Server URL (used in agent install commands and links), email/SMTP, webhook, alerting, LDAP / Active Directory, users and groups, and the audit trail of settings changes.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Settings**.
  2. Set **Server URL** to the address agents and users reach (for example `https://mmit.example.com`).
  3. Add users, assign groups (roles), and save.
- **Tips / safety defaults:** Use groups for access; avoid giving everyone Admin.

### SSO / SCIM / CAC

`/settings/sso`

- **What it does:** Optional single sign-on (SAML / OIDC), SCIM user provisioning and CAC/PIV smart-card login. Username/password login stays on by default.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → SSO / SCIM / CAC**.
  2. Enter your identity provider metadata and test with one user.
  3. Enable when the test works.
- **Tips / safety defaults:** Keep one local break-glass admin in case the identity provider is down.

### System health

`/health`

- **What it does:** A simple status page of MMIT services and collectors, readable by every signed-in user.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Admin → System health**.
- **Tips / safety defaults:** For deeper detail, platform admins use Diagnostics.

### Time / NTP

`/settings/time`

- **What it does:** Sets the NTP servers the MMIT server syncs to (default NIST with Google as backup).
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Admin → Time / NTP**.
  2. Pick servers and save; status shows the current offset.
- **Tips / safety defaults:** Accurate time matters for certificates, logs and audit evidence.

## 6. Assets & Network

Pages in this section: [Certificate Automation](#certificate-automation) · [Certificates](#certificates) · [Circuits](#circuits) · [CMDB](#cmdb) · [CMDB Sync (Master CMDB Sync)](#cmdb-sync-master-cmdb-sync) · [Config backup export (Git / FTP / SFTP)](#config-backup-export-git--ftp--sftp) · [Config backups](#config-backups) · [Data center (DCIM)](#data-center-dcim) · [DCIM model library](#dcim-model-library) · [DHCP](#dhcp) · [DNS audit](#dns-audit) · [Edge devices past end of support](#edge-devices-past-end-of-support) · [IPAM](#ipam) · [IPsec tunnels](#ipsec-tunnels) · [Lifecycle / EOL](#lifecycle--eol) · [NetFlow / sFlow](#netflow--sflow) · [PDU power](#pdu-power) · [Software inventory](#software-inventory) · [Switch ports](#switch-ports) · [Topology map](#topology-map)

### Certificate Automation

`/certauto`

- **What it does:** Issues and renews certificates automatically (ACME / Let's Encrypt, your private CA, or AD CS) and installs them on supported targets (IIS, F5, Palo Alto, FortiGate, HAProxy, Tomcat and more).
- **Who uses it:** Network, Server and ISSO teams.
- **How to use it:**
  1. Open **Assets & Network → Certificate Automation**.
  2. Add a CA / ACME account, then a certificate job with its target.
  3. Click **Run now** to test; renewals happen only on the schedule you set.
- **Tips / safety defaults:** Renewal schedules are OFF until you enable them per job. Private keys are stored encrypted.

### Certificates

`/certs`

- **What it does:** Inventory of every certificate MMIT finds (TLS endpoints, agents, devices) with expiry dates and alerts.
- **Who uses it:** Network, Server, ISSO.
- **How to use it:**
  1. Open **Assets & Network → Certificates**.
  2. Add hosts to check or let agents report local certificates.
  3. Sort by **Expires** to see what needs attention.
- **Tips / safety defaults:** The certificate check schedule (`certmon_schedule`) is OFF by default; use **Check now** or turn the schedule on.

### Circuits

`/circuits`

- **What it does:** Tracks WAN / internet circuits: carrier, circuit ID, sites, cost, renewal date, support number and up/down status.
- **Who uses it:** Network and Finance.
- **How to use it:**
  1. Open **Circuits**, click **Add circuit**, fill the form.
- **Tips / safety defaults:** Link each circuit to its edge device so outages show the carrier details.

### CMDB

`/assets`

- **What it does:** The configuration management database: every server, PC, firewall, switch, cloud VM and appliance, with owner, site, serial, OS, hardware/OS EOL, software, patches, certificates and linked tickets/changes.
- **Who uses it:** Everyone (edit rights depend on role).
- **How to use it:**
  1. Open **Assets & Network → CMDB**.
  2. Use the search box and column filters; save views you use often.
  3. Click an asset to see its full record, **Installed software**, **Patch status**, and **Sync Now**.
  4. Add assets by hand, by CSV import, by agent, or by Device API/SNMP/SSH.
- **Tips / safety defaults:** Hand-typed fields are protected: syncs never overwrite them unless an admin turns on the overwrite option.

### CMDB Sync (Master CMDB Sync)

`/cmdb/sync`

- **What it does:** One button that pulls fresh data from every source (Agents, Certificates, Device API, SNMP, SSH, Topology) and fills in the CMDB. Includes run history, CSV export and an optional schedule.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Assets & Network → CMDB Sync** (or click **Sync All to CMDB** on CMDB / Monitoring).
  2. Tick the sources you want (alphabetical list).
  3. Click **Sync all to CMDB** and watch the run; open a run to see each changed field.
  4. On a single asset, use **Sync Now** after a change (for example after upgrading a server's OS).
- **Tips / safety defaults:** The schedule (every 4/6/12/24 h, daily or weekly) is OFF by default and never runs at startup.

### Config backup export (Git / FTP / SFTP)

`/netcfg/exports`

- **What it does:** Copies stored configs off the MMIT server to Git (HTTPS token or SSH deploy key), FTP/FTPS (explicit TLS by default) or SFTP (password or key with pinned host key), in `<prefix>/<site>/<vendor>/<device>/YYYY/MM/DD/` folders plus a `latest` file for easy diffs.
- **Who uses it:** Platform admins.
- **How to use it:**
  1. Open **Assets & Network → Config backup export**.
  2. Click **Add destination**, choose Git, FTP/FTPS or SFTP, fill the form.
  3. Click **Test connection**, then **Sync now**.
- **Tips / safety defaults:** Unchanged configs are skipped (SHA-256), credentials are redacted from errors, and per-destination schedules are OFF by default.

### Config backups

`/netcfg`

- **What it does:** Pulls and stores running configs from firewalls, routers and switches, shows diffs between versions, and flags changes made without an approved change.
- **Who uses it:** Network and ISSO.
- **How to use it:**
  1. Open **Assets & Network → Config backups**.
  2. Pick a device with saved credentials, click **Pull now**.
  3. Open two versions and click **Compare**.
- **Tips / safety defaults:** Configs may contain secrets; access is role-limited and every view is audited.

### Data center (DCIM)

`/dcim`

- **What it does:** Racks, rack elevations, devices per U, power and cable/port connections.
- **Who uses it:** Network, Server, Help Desk.
- **How to use it:**
  1. Open **Data center (DCIM)**, add a site and racks.
  2. Drag devices into rack units; add cables between ports.
- **Tips / safety defaults:** Use **DCIM model library** to add device shapes and sizes.

### DCIM model library

`/dcim/library`

- **What it does:** Catalog of device models (height in U, power draw, ports) used by DCIM.
- **Who uses it:** Network, Server.
- **How to use it:**
  1. Open the library, add or edit a model.
- **Tips / safety defaults:** Accurate power values make the PDU view meaningful.

### DHCP

`/ipam/dhcp`

- **What it does:** Read-only view of DHCP scopes and leases collected from supported servers.
- **Who uses it:** Network, Server, Help Desk.
- **How to use it:**
  1. Open **DHCP**, pick a scope.
- **Tips / safety defaults:** Use with IPAM to find conflicts.

### DNS audit

`/ipam/dns`

- **What it does:** Checks forward/reverse DNS records against IPAM and the CMDB and lists mismatches.
- **Who uses it:** Network, Server.
- **How to use it:**
  1. Open **DNS audit**, click **Run audit**.
- **Tips / safety defaults:** Runs only when you click it.

### Edge devices past end of support

`/assets/lifecycle/edge`

- **What it does:** Lists internet-facing edge devices (firewalls, VPN, routers) that are past vendor end of support.
- **Who uses it:** Network, ISSO, Finance, Auditors.
- **How to use it:**
  1. Open the page; export to CSV for leadership.
- **Tips / safety defaults:** Pair with Lifecycle / EOL to plan replacements.

### IPAM

`/ipam`

- **What it does:** IP address management: subnets, VLANs, utilization and per-address owners.
- **Who uses it:** Everyone (edit by role).
- **How to use it:**
  1. Open **IPAM**, add a subnet, then click it to see addresses.
- **Tips / safety defaults:** Discovery sweeps run only when you start them or schedule them.

### IPsec tunnels

`/ipsec`

- **What it does:** Builds site-to-site IPsec tunnels: customer worksheet, matching CLI for both ends (Cisco, Fortinet, Palo Alto and more), and tunnel status. PSKs are encrypted at rest and visible to admins only.
- **Who uses it:** Network.
- **How to use it:**
  1. Open **IPsec tunnels**, click **New tunnel**.
  2. Fill local/peer addresses (for example `203.0.113.10` and `198.51.100.20`) and protected networks.
  3. Export the worksheet for the other party, copy the generated CLI, then track status.
- **Tips / safety defaults:** The tool warns when a vendor does not support the chosen encryption.
- **pfSense status prerequisite:** A pfSense SSH account that is not root cannot read strongSwan's control socket, so the read-only status check first tries `swanctl --list-sas` and, if that is refused, retries it with `sudo -n`. To let a non-root account (for example a read-only MMIT account) report real Up / Down:
  1. Install the **sudo** package on pfSense (System > Package Manager > Available Packages).
  2. As an administrator, create `/usr/local/etc/sudoers.d/mmit-swanctl` (mode 0440) containing only this rule, with your MMIT SSH account in place of `mmit`:
     `mmit ALL=(root) NOPASSWD: /usr/local/sbin/swanctl --list-sas`
  3. Check it with `visudo -c`, then click **Check tunnel status** in MMIT.
  The rule allows only that one read-only command; other `swanctl` commands, extra arguments and a shell are refused. Without it, MMIT shows **Unknown** with the reason (permission denied, sudo package missing, or sudo not allowed), never Down.
- **Status meanings (pfSense):** **Up** = IKE SA established and a child SA installed. **Down** = the SA is present but not established, or the SA list was read and the peer has no SA. **Unknown** = the SA list could not be read.
- **Status meanings (Juniper Junos, beta):** the device's SSH account only needs the read-only class (it runs three 'show' commands: IKE security associations, IPsec security associations, and the configured IKE gateway addresses). **Up** = an IKE SA is UP and an IPsec SA is installed for the peer. **Down** = the SA lists were read and the peer has no usable SA. **Unknown** = the output could not be read, or no IKE gateway to that peer is configured on the device.
- **Junos hardening checks (beta):** open Hardening on a Juniper asset that has a Config backup (SSH). MMIT scores the newest stored backup and shows suggested commands that you copy and apply yourself (use `commit confirmed 5`, check a new SSH session, then `commit`). MMIT never pushes Junos changes. Replace every <placeholder> before applying.

### Lifecycle / EOL

`/assets/lifecycle/eol`

- **What it does:** Hardware and OS end-of-life dates for every asset (hardware EOL is N/A for VMs), with colour-coded warnings.
- **Who uses it:** Network, ISSO, Server, Finance.
- **How to use it:**
  1. Open **Lifecycle / EOL**.
  2. Click **Look up** on an asset to fetch vendor dates, then accept or edit them.
- **Tips / safety defaults:** Lookups only run when clicked.

### NetFlow / sFlow

`/flows`

- **What it does:** Receives NetFlow v5/v9/IPFIX and sFlow and shows top talkers and conversations.
- **Who uses it:** Network, ISSO.
- **How to use it:**
  1. Point your devices' flow export at the MMIT server (UDP 2055 for NetFlow, 6343 for sFlow).
  2. Open **NetFlow / sFlow** to see traffic.
- **Tips / safety defaults:** Collectors listen only for data you send them.

### PDU power

`/dcim/pdus`

- **What it does:** Power readings and capacity per PDU and rack.
- **Who uses it:** Network, Server.
- **How to use it:**
  1. Open **PDU power** and add PDUs (SNMPv3).
- **Tips / safety defaults:** Watch racks above 80 % of their rated power.

### Renewal & EOL reminders

`/reminders`

- **What it does:** One reminder schedule for asset end of life, certificate expiry, contract renewals and license end dates. By default it notes each item at 365, 270, 180, 120, 90, 60 and 30 days, weekly at 23, 16 and 9 days, daily for the last week and on the day, then daily after the date. Each customer gets one digest alert per day instead of one alert per item.
- **Who uses it:** Network, ISSO, Server, Finance, Auditor, PM (everyone sees only their own customers' items). Global administrators edit the schedule.
- **How to use it:**
  1. Open **Renewal & EOL reminders** to see what is coming up in the next 120 days (and what is past due) and the recent digests.
  2. Global administrators: change the days, the after-due mode (daily, weekly or off) or turn a type off in the **Schedule** table, set the digest hour, or click **Check now**.
- **Tips / safety defaults:** Each milestone is sent once, even after restarts. While a type is on, its old once-a-day reminder alert stays quiet. Certificates are off by default because the certificate monitor already alerts on expiry. Every schedule change is in the audit log.

### Software inventory

`/software`

- **What it does:** Every installed package / program reported by agents, grouped by title and version across all assets, with CSV export.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Assets & Network → Software inventory**.
  2. Search a title to see which hosts have which version.
- **Tips / safety defaults:** Use it to find unapproved or vulnerable software.

### Switch ports

`/ports`

- **What it does:** Port-by-port status, VLAN and connected device for switches.
- **Who uses it:** Network.
- **How to use it:**
  1. Open **Switch ports**, pick a switch.
- **Tips / safety defaults:** Collected over SNMPv3 or Device API.

### Topology map

`/topology`

- **What it does:** Multi-source network map built from LLDP/CDP, ARP, routing, firewall interfaces and the CMDB, with export to Visio (.vsdx), SVG and PNG.
- **Who uses it:** Network, Server, ISSO.
- **How to use it:**
  1. Open **Topology map**.
  2. Click **Rebuild** to collect links now.
  3. Use **Export** for Visio, SVG or PNG.
- **Tips / safety defaults:** Automatic topology refresh (`topo_enabled`) is OFF by default.

## 7. Monitoring

Pages in this section: [Alerts](#alerts) · [Backup jobs](#backup-jobs) · [Logs / SIEM](#logs--siem) · [Monitoring (and Agents)](#monitoring-and-agents) · [NOC wallboard](#noc-wallboard) · [Device charts and metric retention](#device-charts-and-metric-retention)

### Alerts

`/alerts` (Operate → Monitoring → Alerts; also **Alerts inbox →** on Home)

- **What it does:** One inbox for every alert MMIT raises (device down/warning, syslog rules, certificates, renewals and more), with **Open**, **Acknowledged**, **Snoozed**, **Resolved** and **All** tabs. Each tab shows its count.
- **Who uses it:** Network, Server, ISSO and Help Desk act on alerts. Auditors, PM and Finance can look but not change anything. Customers do not see it. Multi-tenant installs only show alerts for the customers you belong to; platform-owned alerts are global-admin only.
- **How to use it:**
  1. Filter by severity, alert kind, customer (when you can see more than one) or search text (message, device, assignee, notes).
  2. Per alert: **Acknowledge**, **Resolve** (or **Reopen**), **Create ticket** (the normal quick-ticket flow, linked back to the alert), and under **More**: **Snooze** 15m / 1h / 4h / 24h, **Assign** and **Add note**.
  3. Tick several alerts for **Bulk acknowledge**, **Bulk resolve** or **Bulk snooze**.
- **Tips / safety defaults:** While an alert is snoozed, MMIT does not raise or send the same alert for that device again (no webhook, email or Splunk repeat). When the snooze ends, new problems alert as usual. Every action is CSRF-protected and written to the audit log. DOWN alerts still resolve themselves when the device reports again.

### Backup jobs

`/backups`

- **What it does:** Tracks backup jobs from your backup software and alerts on failures or missed runs.
- **Who uses it:** Server, Network, ISSO.
- **How to use it:**
  1. Open **Backup jobs**, add a job or connect a source.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Logs / SIEM

`/logs`

- **What it does:** Receives syslog (UDP/TCP 5514, TLS 6514), searches it, and raises alerts from rules. Can forward to Splunk or other SIEMs.
- **Who uses it:** Everyone (by role).
- **How to use it:**
  1. Point devices' syslog at the MMIT server port 5514.
  2. Open **Logs / SIEM** and search.
- **Tips / safety defaults:** MMIT listens on 5514 instead of 514 so it does not need root. Forward 514 → 5514 at the firewall if a device cannot change port.

### Monitoring (and Agents)

`/monitoring`

- **What it does:** Live status of every monitored asset: servers through the MMIT agent, firewalls and appliances agentlessly through Device API, read-only service accounts or SNMPv3. Includes **Add Agent**, **Add Device**, **SNMP discovery** and the agent list with **Update agent**.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Monitoring**.
  2. Servers/PCs: click **Add Agent (servers & PCs)**, pick Linux, macOS or Windows, click **Get install command**, run the one-liner on the server.
  3. Firewalls/appliances: click **Add Device**, pick the vendor (alphabetical), enter the API key or read-only account and test.
  4. Agents page (`/monitoring/agents`): see versions; **Update agent** or **Update all outdated** upgrades agents in one click.
- **Tips / safety defaults:** Agents talk outbound only on HTTPS 443 to MMIT (pull model). Agent updates are click-only, SHA-256 verified and keep a `.bak`. Firewalls never get an agent. SNMP is v3 only.


**Live monitoring list (0.37):** four clickable tiles at the top (**Up**, **Warning**, **Down**, **Stale**, plus total and not-monitored counts), inline **CPU / Memory / Disk** bars (— when that value is not collected), and per-row quick actions: **Poll now**, **Open asset**, **Open ticket**, **Host logs** (Logs / SIEM filtered to that device). **Auto-refresh** (Off / 30s / 60s) is remembered in your browser and pauses while you have devices ticked or are typing in Search. Tick devices for **Bulk poll now** (up to 50 per run, polled one at a time in the background) or **Set method** (makes an already-saved API, SNMP or SSH credential the active collector; devices without that saved credential are skipped, nothing is invented). Agents push every 60 s, so Poll now on an agent-only host just says so.

### Interfaces, thresholds and maintenance

- **Interfaces:** SNMPv3 devices show an Interfaces table on the asset page (status, speed, utilization, 95th percentile, errors, discards). Pick 1h / 6h / 24h / 7d / 30d; click a column to sort. The plug button on /monitoring opens it.
- **Threshold rules** (Operate -> Monitoring -> Threshold rules): global defaults plus per-customer or per-device overrides. Set warning and critical levels and how many consecutive polls must breach. The Device down rule sets how many failed polls confirm an outage and whether it pages on-call right away.
- **Maintenance windows:** silence alerts for chosen devices, a customer, or everything for a one-time, daily or weekly window. Silenced alerts are listed on the same page and in the audit log.
- **Dependencies:** on the asset page, pick a Parent device (for example the core switch). While the parent is down, the child's down alerts are silenced and recorded.
- **IPsec tunnel-down alerts:** opt in per tunnel ("Alert me when this tunnel goes down") or for all tunnels on the Threshold rules page (global admin). Read-only checks; a permission error (for example a pfSense read-only account) is reported as such, never as down.
- **Alert routing** (Operate -> Monitoring -> Alert routing): send alerts for a team, customer, alert kind or minimum severity to a webhook, an email address or an on-call group.
- **Saved views:** on Monitoring, Alerts and Assets open Saved views to save the current filters (personal or shared), load, update or delete them.
- **Keyboard shortcuts:** press `?` anywhere for help. `g m` Monitoring, `g a` Alerts, `g h` Home, `j` / `k` move between rows on Monitoring and Alerts, Enter opens the row. Shortcuts are off while you type in a field.

### NOC wallboard

`/noc` (Operate → Monitoring → NOC wallboard, or the button on Monitoring)

- **What it does:** A distraction-free, full-screen view for a NOC screen: big Up / Warning / Down / Stale / Open alerts numbers, the down and warning devices, and open alerts. A **Live topology** view draws discovered links (or every monitored device when no links are collected yet) colored by live status.
- **How to use it:** Click **Full screen** for kiosk mode, **Rotate views** to switch between Overview and Live topology every 20 s, and **Light/Dark** to change theme (dark is the default and remembered). It refreshes itself every 30 s. Nothing loads from the internet.

### Device charts and metric retention

- **Charts:** each asset's Health card has an interactive chart (no external libraries). Pick **1h**, **6h**, **24h**, **7d** or **30d**, turn CPU / Memory / Disk on or off, and hover for the exact time and values. 1h and 6h show raw samples; longer ranges show averages (5 min, 30 min, 2 h). Data comes from `GET /api/assets/{id}/metrics?range=24h` (signed-in, tenant-scoped).
- **Retention:** raw samples are kept for 7 days (`MMIT_METRICS_RAW_DAYS`), then folded into hourly averages (with sample count and peaks) kept to 90 days (`MMIT_METRICS_KEEP_DAYS`); older rows are deleted. It runs in the background at most once an hour and is logged in the audit log, so the database never grows without bound.
## 8. Operations

Pages in this section: [Automation (Ansible)](#automation-ansible) · [Cloud & FinOps](#cloud--finops) · [Contact directory](#contact-directory) · [Cost showback (TBM)](#cost-showback-tbm) · [Finance](#finance) · [License compliance](#license-compliance) · [Property register](#property-register) · [SBOM & vendor risk](#sbom--vendor-risk) · [Server patching](#server-patching) · [Update our contacts](#update-our-contacts) · [Vendors & cases](#vendors--cases)

### Automation (Ansible)

`/jobs`

- **What it does:** Runs Ansible playbooks (STIG/CIS remediation, config tasks) with preview (check mode) and approval gates.
- **Who uses it:** Server, Network.
- **How to use it:**
  1. Open **Automation (Ansible)**, pick a playbook and targets.
  2. Run **Preview** first, then request approval and run.
- **Tips / safety defaults:** Nothing runs without a click (or an approved change).

### Cloud & FinOps

`/cloud`

- **What it does:** Read-only cost and inventory for AWS (incl. GovCloud), Azure (incl. Government) and GCP.
- **Who uses it:** Finance, Server.
- **How to use it:**
  1. Open **Cloud & FinOps**, add a read-only account.
  2. Review spend, idle resources and tags.
- **Tips / safety defaults:** Use read-only credentials only.

### Contact directory

`/contacts`

- **What it does:** Master directory of customer and vendor contacts with role tags (PM, finance, network, security, ISSO, CISO…).
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Contact directory**, add or search contacts.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Cost showback (TBM)

`/finance/tbm`

- **What it does:** Shows IT cost by customer, service and cost pool (Technology Business Management).
- **Who uses it:** Finance, PMs, leaders.
- **How to use it:**
  1. Open **Cost showback (TBM)**, pick a period.
- **Tips / safety defaults:** Costs come from assets, licenses, circuits and cloud.

### Finance

`/finance`

- **What it does:** Budgets, contracts, renewals and per-asset costs.
- **Who uses it:** Finance.
- **How to use it:**
  1. Open **Finance**, add contracts and renewal dates.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### License compliance

`/licenses`

- **What it does:** Compares installed software with owned licenses and flags shortfalls.
- **Who uses it:** Finance, Server, Auditors.
- **How to use it:**
  1. Open **License compliance**, add entitlements.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Property register

`/assets/lifecycle/property`

- **What it does:** Accountable property list (tag, custodian, location, value).
- **Who uses it:** Finance, PMs, Auditors.
- **How to use it:**
  1. Open **Property register**; export for inventories.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### SBOM & vendor risk

`/sbom`

- **What it does:** Imports SBOMs (CycloneDX / SPDX) and tracks vendor risk.
- **Who uses it:** Server, ISSO, Finance.
- **How to use it:**
  1. Open **SBOM & vendor risk**, upload an SBOM.
- **Tips / safety defaults:** Components are matched against CVEs.

### Server patching

`/patching`

- **What it does:** Shows pending OS/package updates per server (Ubuntu/Debian, Fedora/RHEL/Rocky/Alma, Windows) from agents, compliance by patch group, dry-runs and opt-in patch installs over the outbound-443 job queue.
- **Who uses it:** Server, ISSO, Network, Auditors, PMs.
- **How to use it:**
  1. Open **Operations → Server patching**.
  2. Pick a server or patch group and click **Dry-run** to see what would change.
  3. To allow real installs, the server's agent must be installed with `MMIT_ENABLE_PATCHING=1`; then queue **Apply**.
- **Tips / safety defaults:** Automatic patch groups are OFF by default; real installs need host opt-in.

### Network patching

**Operations > Network patching** (/netpatch; roles Network, ISSO, Server, Auditor, PM; Network and global admins change things, ISSO may also edit baselines) tracks firmware / OS versions on firewalls, switches, routers and load balancers next to Server patching. Supported vendors (alphabetical): Arista, Aruba, Check Point, Cisco ASA, Cisco FTD, Cisco IOS-XE, F5 BIG-IP, FortiGate, Juniper Junos, MikroTik, Palo Alto PAN-OS, Palo Alto Panorama, pfSense, Ubiquiti, VyOS.

- **Overview / Compliance:** every network device in the CMDB with its current version (read live from the asset's OS / firmware field, filled by SNMP, API, SSH or by hand), the matching baseline and a status: Compliant, Update Available, Behind Baseline (below the minimum supported version), Unknown Version or No Baseline. Filter by vendor or patch group.
- **Baselines:** target version, optional minimum supported version and advisory / CVE notes per vendor, optionally per model (a model-specific baseline wins over the vendor-wide one). The same tab shows which Panorama manages each Palo Alto firewall (automatic when the organization has one Panorama; pick one when there are several).
- **Patch groups:** devices, maintenance window and rollout ring (Lab, Non-Prod, Prod-Secondary, Prod-Primary). **Plan upgrades** creates plans for members behind their baseline.
- **Upgrade plans:** planned, approved, in progress, completed, rolled back or blocked. Approve needs the guardrails to pass (and a linked change to be approved), Start needs every pre-flight check ticked (config backup verified in Config backups, HA passive / standby first, licenses and content, rollback image), Complete needs every post-flight check (version, health, sessions / tunnels / routing neighbors, fresh backup) and can update the CMDB version, Roll back needs notes. Each plan has a vendor-specific step-by-step runbook (page and .txt download), a **Draft change request** button and an audit trail.
- **Guardrail:** a Panorama-managed Palo Alto firewall is never planned above its Panorama's PAN-OS version (Panorama must run an equal or higher version). Such plans are blocked until Panorama is upgraded; **Re-check guardrails** clears the block.
- **Reports:** per-device, per-group and per-vendor CSV plus a full JSON export.

MMIT never pushes firmware to, or reboots, a network device: the operator runs the runbook in the approved window and records the result.

- **Runbook detail (every vendor):** besides the pre / post-flight checklist, each runbook (plan page and .txt) lists copy-paste pre-flight CLI / GUI checks (version, free space, HA / cluster state, backups), the vendor-specific upgrade sequence (standby / passive first, manager first such as FMC before FTD or FortiManager before FortiGate, BIG-IP inactive boot volume, IOS-XE install mode), post-flight verification commands (version, HA, routing, VPN), exact rollback commands (previous boot bank, volume, image, snapshot or package downgrade) and the vendor's trial / licensing limitations. Ubiquiti is simulated / runbook only. Palo Alto runbooks keep the PAN-OS hop plan, HA sequence and pre / post-flight CLI, and add rollback commands and limitations.

- **Runbook detail (every vendor):** besides the pre / post-flight checklist, each runbook (plan page and .txt) lists copy-paste pre-flight CLI / GUI checks (version, free space, HA / cluster state, backups), the vendor-specific upgrade sequence (standby / passive first, manager first such as FMC before FTD or FortiManager before FortiGate, BIG-IP inactive boot volume, IOS-XE install mode), post-flight verification commands (version, HA, routing, VPN), exact rollback commands (previous boot bank, volume, image, snapshot or package downgrade) and the vendor's trial / licensing limitations. Ubiquiti is simulated / runbook only. Palo Alto runbooks keep the PAN-OS hop plan, HA sequence and pre / post-flight CLI, and add rollback commands and limitations.

#### Palo Alto PAN-OS and Panorama execution

Palo Alto PAN-OS firewall and Panorama plans can be run by MMIT over the XML API. Every other vendor stays runbook + compliance tracking (see **Vendor execution & limitations** on the Overview tab; Ubiquiti is simulated / runbook only).

1. Save an **API device credential** (Monitoring) with the device's API key for the firewall (standalone) or the Panorama (managed firewalls are reached only through their Panorama, so they need no key of their own).
2. Create and approve the plan, then open it. The **Hop plan** shows the computed path: same feature release = download, install, reboot; another feature release downloads its `x.y.0` base image first; multi-release jumps step through each intermediate feature release; downgrades across feature releases are flagged (load the config saved for that release). Advisories cover content, disk, HA passive-first, Panorama first and the Panorama 12.1.2+ 224 GB system disk.
3. **Run dry-run pre-flight (read-only)**: reads `show system info`, HA state, the software list and disk space (for a managed firewall: Panorama's version, `show devices all` and the firewall's facts with `target=<serial>`). Nothing is downloaded, installed or rebooted.
4. Tick every pre-flight checklist item, type **UPGRADE** (or **DOWNGRADE**) and press **Execute**. The steps table shows live progress (preflight, download_base, download_target, install, reboot, verify_online, completed / failed). On a verified finish the CMDB version is updated; then tick the post-flight checks and mark the plan completed.

Guardrails: a Panorama-managed firewall is refused on its own API (`direct_blocked`) and only runs once its Panorama is already on the target or newer; a Panorama is never downgraded below a managed firewall (downgrade the firewalls first). A failed step stops the run; run the dry-run pre-flight again before retrying. API keys are never logged, audited or shown.

### Update our contacts

`/contacts/update`

- **What it does:** Lets a customer update its own contact list.
- **Who uses it:** Customer users.
- **How to use it:**
  1. Open the page, edit, save.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Vendors & cases

`/vendors`

- **What it does:** Vendor list and pre-filled support cases (Palo Alto, Cisco, Fortinet, Splunk…) linked from monitoring issues.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Vendors & cases**, pick a vendor, click **Draft case**.
- **Tips / safety defaults:** MMIT drafts the case text; you submit it to the vendor.

## 9. Reports

Pages in this section: [Customer report](#customer-report) · [CVE posture](#cve-posture) · [Reports](#reports)

### Customer report

`/reports/customer`

- **What it does:** A ready-to-send report for one customer (assets, tickets, changes, posture).
- **Who uses it:** Tenant admins and platform admins.
- **How to use it:**
  1. Open **Customer report**, pick the customer and period, export PDF.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### CVE posture

`/posture/cve`

- **What it does:** Trend of open CVEs by severity, age and deadline (BOD style).
- **Who uses it:** Network, ISSO, Server, Finance, Auditors.
- **How to use it:**
  1. Open **CVE posture**, filter by customer or site.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Reports

`/reports`

- **What it does:** Report library with an in-browser viewer (tiles, charts, sortable colour-coded table) and Excel/CSV/PDF export; optional scheduled delivery.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Reports**, pick a report, click **View**.
  2. Use **Export** for Excel/CSV/PDF/JSON.
  3. To run it on a timetable, use **Export > Schedule this report** (see [Scheduled reports](help/scheduled-reports.md)): pick the format and time, and send it by email, keep it in the archive, or both. It runs as you, with your permissions at each run.
- **Tips / safety defaults:** Report schedules are OFF until you add one. Scheduled email goes only to you or to addresses an administrator has allowed for the organisation.

## 10. Security & Compliance

Pages in this section: [Approvals & e-sign](#approvals--e-sign) · [Audit evidence package](#audit-evidence-package) · [Audit log](#audit-log) · [CIS attestations](#cis-attestations) · [CIS manual checks](#cis-manual-checks) · [Compliance (STIG / CIS / NIST / OSCAL)](#compliance-stig--cis--nist--oscal) · [ConMon & SPRS](#conmon--sprs) · [Control libraries](#control-libraries) · [Credential vault](#credential-vault) · [Credentialed scan](#credentialed-scan) · [CVEs](#cves) · [File integrity](#file-integrity) · [Findings](#findings) · [Firewall rule analyzer](#firewall-rule-analyzer) · [Framework rollups](#framework-rollups) · [ISSO remediation](#isso-remediation) · [Nessus / CKL import](#nessus--ckl-import) · [POA&M tracker](#poam-tracker) · [Privileged access](#privileged-access) · [RMF / SSP & POA&M](#rmf--ssp--poam) · [Scans](#scans) · [Vulnerability due dates](#vulnerability-due-dates)

### Approvals & e-sign

`/approvals`

- **What it does:** Collects approvals and electronic signatures for findings, risk acceptances and evidence.
- **Who uses it:** ISSO, Auditors, Network, Server.
- **How to use it:**
  1. Open **Approvals & e-sign**, review pending items, sign or reject.
- **Tips / safety defaults:** Every signature is recorded in the tamper-evident audit log.

### Audit evidence package

`/evidence-package`

- **What it does:** Builds a zip of evidence (configs, scans, checklists, hashes) for an audit.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open the page, pick scope, click **Build package**.
- **Tips / safety defaults:** Each file is listed with its SHA-256 hash.

### Audit log

`/audit`

- **What it does:** Tamper-evident log of every login, change and export.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open **Audit log**, filter by user or date, export.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### CIS attestations

`/checklists/attestations`

- **What it does:** Records attestations for CIS controls that need a human answer.
- **Who uses it:** ISSO and owners.
- **How to use it:**
  1. Open, pick a benchmark, answer and attach evidence.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### CIS manual checks

`/checklists/manual`

- **What it does:** Focus list of CIS checks that cannot be automated.
- **Who uses it:** ISSO, Network, Server, Auditors.
- **How to use it:**
  1. Open, work the list, mark each check.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Compliance (STIG / CIS / NIST / OSCAL)

`/compliance`

- **What it does:** Device-centric checklists for DISA STIGs and CIS Level 1/2, NIST 800-53 / 800-171 mapping, STIG Viewer `.ckl`/`.cklb` export and OSCAL output.
- **Who uses it:** ISSO, Network, Server, Auditors.
- **How to use it:**
  1. Open **Compliance**, pick a device and benchmark.
  2. Run or import a scan, review each control, attach artifacts.
  3. Export `.ckl`/`.cklb` or OSCAL for your assessor.
- **Tips / safety defaults:** Compliance content is fetched from official sources at install or later from **Control libraries**.
- **CIS Benchmarks (bring your own):** MMIT never ships or downloads licensed CIS content. Open **Library > Upload CIS Benchmark > How to get your CIS Benchmark files** for the steps: create a free CIS WorkBench account, download the PDF / Excel / XCCDF yourself, or run the open-source `mitre/cis-bench` tool yourself with your own login to export XCCDF, CSV, YAML or JSON. Upload the file (ISSO or Admin), review the preview, pick product / version / device type, and import. NIST 800-53 and ATT&CK references in the file are kept. Details: [CIS-BENCHMARKS.md](CIS-BENCHMARKS.md).

### ConMon & SPRS

`/conmon`

- **What it does:** Continuous monitoring dashboard and SPRS score support.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open **ConMon & SPRS**, review monthly items.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Control libraries

`/library`

- **What it does:** Downloads or uploads compliance content (SCAP Security Guide, DISA STIG library, NIST OSCAL).
- **Who uses it:** Everyone (admins fetch).
- **How to use it:**
  1. Open **Control libraries**, click **Fetch** or upload a file.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Credential vault

`/vault`

- **What it does:** Encrypted storage for passwords, SSH keys and API tokens used by collectors and scans.
- **Who uses it:** ISSO, Server, Network.
- **How to use it:**
  1. Open **Credential vault**, click **Add secret**.
- **Tips / safety defaults:** Secrets are encrypted at rest and never shown in full after saving.

### Credentialed scan

`/vulnscan`

- **What it does:** Credentialed vulnerability scans of servers using vault credentials.
- **Who uses it:** Server, ISSO.
- **How to use it:**
  1. Open **Credentialed scan**, pick targets and a credential, click **Scan now**.
- **Tips / safety defaults:** Scans never run daily by default; schedules are opt-in.

### CVEs

`/vulns`

- **What it does:** Vulnerabilities matched to your assets, with severity, KEV status and due dates.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **CVEs**, filter by severity or KEV, open a CVE to see affected assets.
  2. Click **Create ticket** to assign the fix.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### File integrity

`/fim`

- **What it does:** Watches important files on agents and alerts on changes.
- **Who uses it:** ISSO, Server, Auditors.
- **How to use it:**
  1. Open **File integrity**, add paths to watch.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Findings

`/findings`

- **What it does:** All findings from scans, checklists and imports, with lifecycle (open → ticket → fix → verify → close).
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Findings**, filter, open one, click **Create ticket**.
- **Tips / safety defaults:** Closing a linked change triggers a rescan so the ISSO can verify.

### Firewall rule analyzer

`/fwrules`

- **What it does:** Pulls firewall rules read-only and flags risky, unused, shadowed or overly broad rules.
- **Who uses it:** Network, ISSO.
- **How to use it:**
  1. Open **Firewall rule analyzer**, pick a firewall, click **Retrieve**.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Framework rollups

`/frameworks`

- **What it does:** Compliance roll-ups across frameworks and customers.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Framework rollups**.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### ISSO remediation

`/isso`

- **What it does:** The remediation loop: finding → ticket → change → fix → rescan → ISSO sign-off, or an evidence package if a fix cannot be pushed.
- **Who uses it:** ISSO, Server, Network.
- **How to use it:**
  1. Open **ISSO remediation**, follow each item's stepper.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Nessus / CKL import

`/scans/imports`

- **What it does:** Imports Nessus `.nessus` files and STIG `.ckl` checklists.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open, upload the file, review the import summary.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### POA&M tracker

`/poam`

- **What it does:** Legacy per-system Plan of Action & Milestones (DoW workbook) with owner and ISSO, XLSX export. It is no longer a separate menu entry: open it from the **Legacy POA&M** tab of the Compliance Hub. New work goes in **POA&M & risks** (Compliance Hub).
- **Who uses it:** ISSO, Network, Server, Finance.
- **How to use it:**
  1. Open **Security & Compliance → Compliance Hub → Legacy POA&M**, add or import items, export XLSX.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Privileged access

`/pam`

- **What it does:** Check-out / check-in of privileged credentials with approval and logging.
- **Who uses it:** Network, Server, ISSO.
- **How to use it:**
  1. Open **Privileged access**, request a credential, return it when done.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### RMF / SSP & POA&M

`/grc`

- **What it does:** RMF package support: system security plan, control implementation and POA&M.
- **Who uses it:** ISSO, Auditors.
- **How to use it:**
  1. Open **RMF / SSP & POA&M**, pick a system, fill controls.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Scans

`/scans`

- **What it does:** Discovery and vulnerability scans (nmap, OpenSCAP) with job progress.
- **Who uses it:** Everyone (run by role).
- **How to use it:**
  1. Open **Scans**, pick targets, click **Start scan**.
- **Tips / safety defaults:** No scan or discovery sweep ever runs at startup or in the background; only on click or an opt-in schedule.

### Vulnerability due dates

`/vuln-due`

- **What it does:** Due dates per vulnerability based on policy (for example BOD deadlines) and what is overdue.
- **Who uses it:** Network, Server, ISSO, Auditors, PMs, Finance, Help Desk.
- **How to use it:**
  1. Open the page, sort by **Due**.
- **Tips / safety defaults:** Changes are audited; access follows your role.

## 11. Service Desk

Pages in this section: [Change calendar](#change-calendar) · [Changes](#changes) · [Knowledge base](#knowledge-base) · [Major incidents](#major-incidents) · [On-call](#on-call) · [Projects](#projects) · [CAB agenda](#cab-agenda) · [Request catalog](#service-catalog) · [Service catalogue](#service-catalogue) · [Status page](#status-page) · [Tickets](#tickets)

### Change calendar

`/calendar`

- **What it does:** Calendar of scheduled changes with conflict and freeze-window detection.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Change calendar**, switch week/month.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Changes

`/changes`

- **What it does:** ITIL 4 change management: standard / normal / emergency changes, risk-based approvals, affected CMDB assets, backout plan, post-implementation review, and links to incidents and findings.
- **Who uses it:** Everyone (approvals by role).
- **How to use it:**
  1. Open **Changes**, click **New change**.
  2. Pick the type, add affected assets, plan, backout and window.
  3. Submit for approval; implement; close with a review.
- **Tips / safety defaults:** Config changes detected without an approved change are flagged.

### Knowledge base

**Audience and review (ITSM Phase 2):** every article is **Internal** (staff only) or **Self-Service** (shown to customers and in the portal). Articles move Draft -> In Review -> Published -> Archived with the buttons in the Review card; a different person must approve (separation of duties), and approval sets the **Next review date**. The list flags articles past their review date. On a ticket, the Related tab suggests articles; **Attach & share** links one and, for Self-Service articles, posts it to the requester. **Create KB from resolved ticket** drafts an Internal article from the resolution notes.

`/kb`

- **What it does:** Articles and how-tos for users and staff.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Knowledge base**, search or add an article.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Major incidents

`/mir`

- **What it does:** NOC or SOC Major Incident Report with timeline, durations, contacts, sign-off and distribution lists (interim / final).
- **Who uses it:** ISSO, Server, Network, Help Desk.
- **How to use it:**
  1. Open **Major incidents**, click **New report**, choose NOC or SOC.
  2. Fill the timeline and impact; export or email.
- **Tips / safety defaults:** Without SMTP, the report downloads as .eml/.html.

### On-call

`/oncall`

- **What it does:** On-call rotations and paging with acknowledgement links.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **On-call**, create a rotation, add people.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Problems

Find and remove the root cause behind incidents (ISO/IEC 20000-1 clause 8.6.3). Open one from a P1, major, resolved or repeat incident ("Create Problem / RCA" on the ticket or in the war room), from a failed change, or with **New problem**. The record holds the root cause summary, a 5-Whys list, timeline / contributing factors and corrective actions (owner, due date, done). **Publish known error to KB** turns the workaround into an Internal article linked to every incident on the problem. **Raise permanent-fix change** opens a Draft change pre-filled from the root cause. **RCA report** prints a clean evidence report (Print -> Save as PDF). The root cause is required before a problem can be Resolved.

### Self-service portal

`/portal` is the front door for employees and customer requesters: search help articles (Self-Service only), report a problem or ask for something in plain English, follow your own requests and reply, see pending approvals and current service notices. It has no staff menu; staff can open it from Service Desk to see what requesters see.

### Projects

`/projects`

- **What it does:** Projects with tasks and a Gantt view.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Projects**, add a project and tasks.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Service catalogue

`/services`

- **What it does:** Lists your IT services (ISO/IEC 20000-1 clause 8.2.4) with owner, tier, SLA policy, customer scope and status. Open a service to link CMDB assets and see its open incidents, active changes and SLA targets.
- **Tickets and SLAs:** Every ticket is an Incident (`INC-0001`) or a Service Request (`REQ-0001`). Use **Classify** on the ticket to set impact and urgency (the priority is calculated), link a service (its SLA policy applies) or an alert. The SLA badge shows On Track, At Risk (75% of the time used), Breached, Paused (state *Waiting* on the customer) or Met. Internal notes are never shown to customers. SLA targets are edited under **Admin > SLA policies** (`/itsm/sla`).
- **Major incidents:** P1 Incidents (or any ticket you declare major) get a **War room** button: set the incident commander, log events and decisions, see impacted services and customers, raise an emergency change, and post customer updates to the status page in one click.

### CAB agenda

`/change/cab`

- **What it does:** Changes waiting for authorization, emergency first, then by risk, with change freeze and readiness flags, plus approved changes in the next 14 days and post-implementation reviews due. On a change record, **Create maintenance window for this change** silences monitoring for the affected CIs during the change window (or link an existing window).

### Service catalog

`/catalog`

- **What it does:** Self-service request forms (server builds, firewall rules with multiple rows, load balancers public/private, access requests) and a form builder.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Service catalog**, pick a form, fill dropdowns, submit.
- **Tips / safety defaults:** Submitted requests become tickets.

### Status page

`/statuspage`

- **What it does:** Public-style service status with incidents and maintenance notices.
- **Who uses it:** Help Desk, Server, Network, ISSO.
- **How to use it:**
  1. Open **Status page**, set component status or post an incident.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Tickets

`/tickets`

- **What it does:** ServiceNow-style incidents and requests with notes, assignment, SLA, and links to changes, findings and assets.
- **Who uses it:** Everyone.
- **How to use it:**
  1. Open **Tickets**, click **New ticket**.
  2. Assign a group, add notes, link a change or asset, resolve.
- **Tips / safety defaults:** Changes are audited; access follows your role.

### Procurement, capital budget, hardware stockroom and vendors

**Business > Finance > Procurement** (Finance, PM and IT staff): create a purchase request, add up to three vendor quotes and select the winner, then **Submit for approval**. The approval steps come from the amount (edit the thresholds at the bottom of the Procurement page; Finance only). Approvers sign from **Approvals** or the request page; the requester cannot approve their own request. Finance then issues the purchase order, the receiving team records what arrived (serials and asset tags create CMDB assets), and Finance records the invoice. The invoice is flagged when PO, receipt and invoice do not agree within 2%.

The **Suggested purchases** tab lists end-of-life hardware, upcoming contract and circuit renewals, expiring licenses and certificates. Click **Create draft PR** to start a request; nothing is ordered automatically.

**Capital budget** shows CapEx vs OpEx for the fiscal year. Set the capitalization threshold and fiscal-year start month in Settings (keys fin_capex_threshold and fiscal_start_month); group by quarter, cost center, customer or project and export CSV, XLSX, PDF or a printable view.

**Hardware stockroom** tracks each asset's lifecycle (Ordered, Received, In Stock, Assigned, Retired, Wiped, Disposed) separately from monitoring status. Wipes need a Retired asset and a witness; disposal needs a Wiped asset. The wipe and disposal log cannot be edited or deleted.

**Vendors**: click a vendor name for its detail page (account rep, 24x7 support, escalation, SLA, performance reviews, linked POs, renewals and end-of-life hardware). On an Incident ticket, use the Vendor case card to record the vendor and its case number.

### People directory, org chart and HR requests

- **People directory** (Service Desk → People directory): find anyone by name, title, department, email or phone. Only work contact details are kept. Never enter SSNs, dates of birth, home addresses, pay, banking or medical details: MMIT refuses SSN- and card-shaped numbers on these forms.
- **Org chart** (People hub tab): built from each person's manager. Click a name to collapse or expand their team, or type a name to highlight it.
- **Teams and customers:** HR or a global admin adds people to teams (which match ticket queues and on-call groups) and to customers. Any access change this implies is listed under *Access suggestions* for a global admin to apply; nothing changes a login by itself.
- **HR requests** (Service Desk → HR requests): any staff member can open a confidential request and see only their own. Members of the **HR** group see the HR queue, add internal notes the requester never sees, and reply. Administrators who are not in HR cannot open cases. Text is encrypted at rest; anyone with root access to the server and the app key could still decrypt it, so restrict shell access.
- **Send to IT:** on an Onboarding or Offboarding case (or a person's profile), HR clicks *Send to IT* to create one Service Request for the Help Desk listing work details, teams, customers and assigned hardware. HR notes and reasons for leaving are never included.

### Compliance Hub (POA&M, CDRL, ISO evidence, DR, access reviews, QBR, CAPA, policies)

Open **Security & Compliance → Compliance Hub**. The tab bar across the top (alphabetical) holds every compliance tool (including the **Legacy POA&M** tracker) and stays visible on item pages such as a POA&M, deliverable or review; the breadcrumb shows the full trail (for example **MMIT / Security & Compliance / Compliance Hub / POA&M & risks / POAM-2026-0001**); the overview shows open POA&M items, overdue dates, untracked live findings and anything due in the next 30 days.
- **POA&M & risks:** add items by hand, or use the yellow banner to import live findings (failed hardening checks, pending security patches, end-of-life assets, expiring certificates, open problems). Importing twice never creates duplicates. **Federal POA&M CSV / XLSX** export the standard columns.
- **CDRL deliverables:** add each contract deliverable (for example A001 Monthly status report), move it Draft → Internal Review → Submitted, then record acceptance with your password (e-signature) or let the customer accept it in their portal (**Contract deliverables**). Internal notes are never shown to customers. Monthly / quarterly / annual items create the next one automatically.
- **ISO/ITIL evidence:** every ISO/IEC 20000-1 clause shows live counts, links to the evidence and Evidenced / Partial / Gap. **Printable offline index** downloads a single HTML file for auditors. **Verify Audit Integrity** checks the tamper-evident audit log.
- **Audit calendar:** everything due across the hub plus certificate, contract and KB review dates; add your own audit dates.
- **DR & continuity:** one plan per service with RTO / RPO targets and failover steps; log each tabletop or failover test. A failed test can raise a CAPA automatically.
- **Access reviews:** start a campaign; flagged rows (people leaving, transfers, stale or never-used logins) sort to the top. Each person's manager (or ISSO) decides each row; **Raise access REQ** sends revocations to the Help Desk; ISSO signs the finished campaign.
- **QBR report:** pick a customer and period, then download the offline HTML, print to PDF, or save a snapshot and attach it to a CDRL.
- **CAPA register:** corrective / preventive / improvement actions. Someone other than the owner must verify effectiveness before it closes.
- **Policies & training:** acknowledge each required policy with your password; ISSO sees compliance % and who is overdue, and publishing a new version asks everyone to re-acknowledge.

### Projects, templates and proposals

- **Projects (/projects):** open a project to use its tabs: WBS / List (click the arrow to collapse a phase), Kanban (drag a card or use its status menu), Gantt (zoom Day / Week / Month, toggle the baseline; red bars are the critical path), Gates & milestones (stage gates are signed with your password), RAID (risks, assumptions, issues, dependencies; a score of 15 or more turns health red), Live links (link CMDB assets, changes, tickets, PRs and more; chips show what is ready), RACI and Reports (PM, Finance, Engineering, Customer).
- **Dependencies:** add finish-to-start links on the WBS tab. MMIT refuses links that would make a loop and shows the loop. Use **Reschedule from dependencies** to push dates out, and **Set baseline** to freeze the plan and see variance in days.
- **Templates (/projects/templates):** pick a template, a name, a start date and the organization, press **Preview**, then **Create project**.
- **Customer acceptance:** mark the project and its acceptance gate as customer-visible; the customer signs it from the portal (Projects) with their password.
- **Proposals (/proposals, global administrators only):** add an opportunity, score it on the Scorecard tab, record the e-signed Bid / No-Bid decision, paste requirements into the Compliance tab, and build the BOM on the Pricing tab (pick a CMDB model to pull its average cost). Hover any RFI / RFP / RFQ / SOW / BAFO label for its meaning.
- **Won -> Launch Transition:** set the stage to Won (a reason is required), review the preview, then press **Launch transition**. MMIT creates the customer organization (or links one), contract and budget, draft PRs and the transition project in one step. Running it again never creates duplicates.

### Workspaces, pins, hub tabs and Ctrl-K record lookup

- **Menu sections (0.37.0):** Service Desk, Inventory, Operate, Security & Compliance, **Business** (Capture & growth: Customer report, Proposals & pipeline; Finance: Capital budget, Cost showback (TBM), Finance, Procurement; Projects: Project templates, Projects), Reports and Admin. Hardware stockroom lives under Inventory > Assets. Vendors & cases stays under Service Desk and is also a tab on the Finance pages. Each section's sub-headings are accent-colored with a thin divider, and their items are indented under a faint guide line.
- **Alert emails:** an identical alert is recorded and emailed once an hour (urgent alerts such as P1 tickets, devices down and tunnels down) or once a day (reminders such as EOL, contract / license renewals, weak certificates, KEV matches and budget warnings). On upgrade MMIT collapses duplicate open alerts left by earlier builds (see the Audit log entry "Alert cleanup").
- **Workspace** (top of the menu): All Tools, Helpdesk / ITSM, ISSO / Compliance, NOC / Network, People / HR or Business. It hides menu links you do not need for that job; it never changes what you are allowed to open. Global administrators start on All Tools; other staff start on the workspace that matches their role. Choose **Show all tools** under the menu to go back.
- **Pinned**: click the star in the top bar (or next to a page in Ctrl-K) to pin the current page at the top of the menu. Pins follow your account to any browser.
- **Hub tabs**: related pages (Compliance Hub, Finance, Monitoring, People, Projects and Service Desk) show their sibling pages as alphabetical tabs across the top.
- **Ctrl-K / Cmd-K**: type at least two characters to see matching devices (name or IP), tickets (INC-0001), changes (CHG-0001), problems (PRB-0001), services and KB articles, as well as pages.
- **Jobs & notifications** (bell in the top bar): pending approvals, alerts and tickets for you, and recent background jobs. A small toast appears when a job you were watching finishes.
- **Credential vault -> Test All**: health-checks every saved credential and device connector (Pass / Warn / Fail). It never shows secrets.
- **Config diff -> Link to Change (CHG)**: tie detected configuration drift to the approved change that authorized it, or flag it as unauthorized.
- **Evidence pack** (change and incident records): downloads an audit-ready ZIP (HTML report, JSON, SHA-256 manifest).
- **View as role** (global admins, account menu): preview the menu and pages as Customer, Help Desk, ISSO, Network or PM. Nothing can be changed while previewing; click **Exit Preview** in the banner to return.

## 12. Agents and 1-click self-update

**Install an agent (server or PC):** Monitoring → **Add Agent (servers & PCs)** (or `/monitoring/agents`). The page is one stepped wizard; the command at the bottom updates as you click.
1. **Select the platform:** API, Linux DEB (Ubuntu / Debian), Linux RPM (RHEL / Rocky / Alma / Fedora), macOS or Windows.
2. **Server address:** prefilled from **Settings → Server URL**. Type a different `http://` or `https://` address only if this host must reach MMIT another way (for example an internal name).
3. **Enrollment token:** leave the defaults (valid 24 hours, 1 machine) or open **Token options** to set hours, how many machines, a label, owner group, site, or **Accept any platform**. Kept a token from earlier? Use the **Use an existing token** tab and paste it.
4. **TLS trust:**
   - **Verify with the system CA store**: MMIT has a certificate from a public or company CA the host already trusts.
   - **Trust MMIT's certificate (pinned)**: recommended for self-signed or private-CA certificates. The wizard shows the certificate's SHA-256; the install command carries it and the installer refuses to continue if the certificate it downloads does not match. Admins can paste a different certificate (for example your private CA) in **Certificate agents pin** on the right.
   - **Skip TLS verification (-k)**: lab only.
5. Click **Generate install command**. The token is created now (never before), the real command appears with a **Copy** button, and a live panel shows **Waiting for agent…**.
6. Run the command on the host as root / administrator. Within seconds the panel shows **✅ host connected — agent version** with a link to its CMDB asset (multi-use tokens show "X of Y enrolled"). **Generate another** starts over.
7. Optional: add `MMIT_ENABLE_PATCHING=1` to the command to allow MMIT to apply patches on that host. Without it, inventory and dry-runs still work.

**Air-gapped hosts:** download the **Linux / macOS / Windows bundle** under the command (installer, agent, `ca.pem`, `SHA256SUMS`, README; no token inside), copy it to the host, verify it with `sha256sum -c SHA256SUMS`, and run the **Offline bundle** command shown with your generated command. The host still needs outbound HTTPS to MMIT to enroll and check in.

**Token safety:** tokens are stored only as hashes, expire, are limited to a number of machines and to a platform family (Linux tokens refuse a Windows agent, and so on). A banner offers **Revoke unused tokens** when tokens nobody used are still active. Repeated failed enrollments from one address are blocked for 10 minutes (HTTP 429) and logged in the audit trail.

**Windows:** the agent is pure PowerShell and runs as a SYSTEM scheduled task every minute (the first run starts immediately). MMIT ships no compiled binaries, so there is no native Windows service: the task survives reboots, but it is not listed in Services.msc.

**How agents work:** the agent runs as its own low-privilege user (`mmit-agent` on Linux), connects **outbound only** on HTTPS 443, sends inventory and health, and picks up queued jobs (refresh, dry-run, update). No inbound port is opened on the server.

**Keys:** each agent has its own key. On `/monitoring/agents` use **Rotate** (the agent receives a new key on its next check-in) or **Revoke** (its next check-in is refused). Both require a signed-in admin and are CSRF-protected.

**1-click self-update:** agents show **Current**, **Update available**, **Queued** or **Re-run installer once** (very old agents). Admins click **Update agent** (one) or **Update all outdated**. The agent downloads the new script over its authenticated channel, checks the SHA-256, version and syntax, keeps a `.bak` copy, swaps atomically and restarts. Nothing updates automatically.

## 13. Check for updates (upgrading MMIT)

- Footer → **Check for updates** (platform admins). MMIT asks GitHub Releases for a newer `mmit-v*` release **only when you click**.
- A release is accepted only if its `SHA256SUMS` file is signed by the MMIT release key pinned in the app, and the download matches its hash.
- After a verified download, an admin reads the disclaimer, ticks the acknowledgement and chooses **Install now** or **Schedule later**. A root-owned helper (outside the app folder) applies it with a backup and automatic rollback if the health check fails. The web app itself never runs as root.
- Manual upgrade instead: download the release, verify it with the commands in the README section **Get the latest version and verify it** (`scripts/sign_sums.py --pubfile mmit-release-ed25519.pub verify SHA256SUMS SHA256SUMS.sig` to check the signature, then `sha256sum -c --ignore-missing SHA256SUMS`, which verifies the installer archives as well), and run `sudo MMIT_ACCEPT_LICENSE=yes bash install/server/upgrade.sh` (Linux), re-run `install-windows.ps1` (Windows), or re-run `install-container.sh` / `docker compose up -d --build` (container). Data is kept.

## 14. Safety defaults (what never runs on its own)

| Feature | Default |
|---|---|
| Certificate checks (`certmon_schedule`) | OFF |
| Config backup export schedules | OFF per destination |
| Credentialed / vulnerability scan schedules | OFF |
| Discovery and network sweeps | Only on click or an opt-in schedule; never at startup |
| Master CMDB Sync schedule | OFF; never at startup |
| Patch groups (automatic patching) | OFF; real installs also need host opt-in (`MMIT_ENABLE_PATCHING=1`) |
| Report schedules | None until you add one |
| Topology auto-refresh (`topo_enabled`) | OFF |
| Updates (MMIT and agents) | Click-only, signature and SHA-256 verified |

The Linux and container web app runs as the non-root user `mmit`; Windows runs it as `NT AUTHORITY\LocalService`.

## 15. Troubleshooting

| Symptom | What to check |
|---|---|
| Browser cannot reach MMIT | Linux: `systemctl status mmit` and `curl -I http://127.0.0.1:8080/login`. Windows: Task Scheduler → task **MMIT Web** and `C:\MMIT\logs\mmit.log`. Container: `docker logs mmit` / `podman logs mmit`. Check firewalls for 443 (or your custom port). |
| Port already in use | Re-run the installer with `--port 18080` (Linux/container) or `-Port 18080` (Windows). |
| "CSRF check failed" | Reload the page (the form token expired) and submit again. Do not post to MMIT from other sites. |
| Agent never shows up | On the server run the agent with `--once` to see the error; check **Server URL** in Settings, DNS, and outbound 443. Self-signed MMIT certificate? Use the insecure option only in labs. |
| Agent shows "Re-run installer once" | The agent is older than 2.4.0; re-run its install command once, then future updates are one click. |
| Device API test fails | Use a read-only API key / account; confirm the device allows the MMIT server's IP and that HTTPS/SSH is enabled. |
| SNMP shows nothing | MMIT uses SNMPv3 only. Check user, auth (SHA) and privacy (AES) settings; use **Monitoring → SNMP vendor library** for copy-paste device configs. |
| Locked out after failed logins | Wait 15 minutes, or have another admin reset the password. |
| Upgrade failed | The upgrade restores the previous version automatically; see `/opt/mmit/data/backups/upgrade/` and Diagnostics. |
| Need help | Admin → Diagnostics → **Download support bundle** (secrets removed) and open an issue on GitHub. |

## 16. Glossary

- **CMDB** — configuration management database, the list of everything you own.
- **CSRF** — a web attack where another site submits forms as you; MMIT blocks it with a per-session token.
- **EOL** — end of life / end of support.
- **KEV** — CISA Known Exploited Vulnerabilities.
- **OSCAL** — NIST's machine-readable format for security plans and assessments.
- **POA&M** — plan of action and milestones.
- **RBAC** — role-based access control.
- **STIG / CIS** — DISA Security Technical Implementation Guides / Center for Internet Security benchmarks.
- **TBM** — Technology Business Management (IT cost showback).
