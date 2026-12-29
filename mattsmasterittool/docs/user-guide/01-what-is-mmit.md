# What MMIT is

MMIT is a self-hosted IT operations, service management and compliance platform. It is one web app that network, server, security, service desk, finance and leadership staff can share, all fed by the same data.

MMIT is offline-first. The web pages load no content from the internet. Scans, syncs and integrations run only when a user starts them or an admin turns that feature on. MMIT is free and open source under the Apache License 2.0.

## Who uses MMIT

| You are | MMIT helps you |
|---|---|
| Network engineer | Back up device configs, build IPsec tunnels, map topology, review firewall rules, and track IP addresses and circuits |
| Server engineer | Run agents on servers and PCs, track software inventory, patch status and certificates |
| Security officer or auditor | Run scans, track findings and CVEs, review compliance rollups, manage POA&M items and export evidence packs |
| Service desk agent | Work tickets, changes, the service catalog and the knowledge base |
| Capture or proposal manager | Track opportunities, shred RFPs, build compliance matrices and price proposals |
| IT manager or executive | See tickets, changes, projects, risk and spend, with scheduled reports |
| Homelab user | Inventory, monitor and back up a lab from one place |

## Key ideas

- **One place for linked records.** A finding links to its asset, the asset links to its ticket, and the ticket links to the change that fixed it.
- **Agents for servers, no agents for appliances.** Servers and PCs (Linux, macOS, Windows) run a small MMIT agent that calls home over outbound HTTPS 443. Firewalls, switches and other appliances never get an agent. MMIT reads them through the device API, SSH or SNMPv3.
- **Nothing runs by surprise.** Scans, network sweeps, syncs, patching and exports run only when someone clicks a button or turns on a schedule. Scans, syncs, patching and export schedules ship off. MMIT does back up its own data on a schedule by default; see Part VI.
- **Everything is audited.** Sign-ins, changes, exports and approvals go to a tamper-evident audit log whose entries are hash-chained.
- **Secrets stay hidden.** Device passwords, API keys, SSH keys and tokens are encrypted at rest and are never shown in full again.

## What MMIT is not

MMIT does not replace your devices' own management tools, and it does not change a device unless an admin enables that feature and approves the change. Read-only checks are the default.
