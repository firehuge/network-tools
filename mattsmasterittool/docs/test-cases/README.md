# MMIT live test cases

Live end-to-end drills run against the lab (TEST server, real lab hosts and a lab firewall). Each file lists the
setup, every step with the record IDs and state changes MMIT produced, how the result was checked on the device,
the cleanup, and what the drill taught us. Lab labels are generic; no addresses, secrets or customer data.

| Test case | What it proves |
|---|---|
| [access-and-identity.md](access-and-identity.md) | Role templates, MSP/customer isolation, Users & access lifecycle, password reset paths, IdP mappings (live vs isolated vs documented-only). |
| [agent-install-wizard.md](agent-install-wizard.md) | Add Agent wizard: pinned TLS, offline bundles, platform enforcement, live enrollment status on Linux and Windows. |
| [agent-self-update.md](agent-self-update.md) | Click-only agent self-update: admin queues agent_update, Linux and Windows agents pull it over outbound 443, verify SHA-256 + syntax, keep .bak, swap atomically and report Done; older agents told to re-run the installer once; nothing automatic |
| [cert-renewal-push.md](cert-renewal-push.md) | Staged cert → Internal Lab CA signs → push refused while the change is pending → approved push to a FIPS-CC PA-VM with fingerprint read-back → rollback proves it is gone; management cert untouched |
| [config-drift-remediation.md](config-drift-remediation.md) | Out-of-band firewall change → drift + diff → linked change → revert on device → re-pull verifies → closed |
| [cve-remediation.md](cve-remediation.md) | Credentialed vulnerability scan → finding → ticket → approved change → patch → automatic re-scan marks it fixed |
| [enterprise-governance-pack.md](enterprise-governance-pack.md) | BOD 26-02 edge report, CIS extras, OSCAL 1.2.3, per-user time zones, signed evidence package, scoped read API, TBM, property register |
| [external-attack-hardening.md](external-attack-hardening.md) | Login and app protection for an internet-facing install: lockouts, enumeration, sessions, MFA limits, strict CSP, headers, request limits, OWASP ZAP before/after. |
| [fedora-rpm-vuln-scan.md](fedora-rpm-vuln-scan.md) | Fedora/RHEL-family host: RPM packages + DNF security advisories → grouped findings → patch → re-scan marks fixed |
| [ipsec-tunnels.md](ipsec-tunnels.md) | IPsec tunnels: Managed <-> Managed and Managed <-> External partner, matching vendor configs (7 vendors + Generic / Other vendor-neutral), Partner Handoff Sheet with PSK omitted, Change Request, topology links, read-only status check; no device changed |
| [itil-ticket-change.md](itil-ticket-change.md) | Ticket → change → two-step approval → execution → closeout, for a Linux server and a firewall |
| [master-cmdb-sync.md](master-cmdb-sync.md) | Admin Master CMDB Sync: agents (refresh jobs), Device API, SSH, SNMP, certificates, topology into the CMDB; hand-typed values kept; schedule OFF |
| [meraki-integration.md](meraki-integration.md) | Cisco Meraki read-only integration (beta): Dashboard API sync into assets, RBAC/tenancy/CSRF, loopback mock E2E and opt-in sandbox check (sandbox). |
| [monitoring-incident.md](monitoring-incident.md) | Outage alert → incident → approved change → live fix → recovery detected → alert resolved → closeout |
| [no-auto-scan.md](no-auto-scan.md) | MMIT never scans or sweeps the network unless a person starts it or turns on a schedule |
| [oscal-and-palo-hardening.md](oscal-and-palo-hardening.md) | OSCAL 1.2.3 SSP / POA&M / Assessment Results from the full NIST 800-53 Rev 5 catalog pass NIST's own schemas; read-only Palo Alto hardening check on a Panorama-managed and two standalone firewalls with zero changes |
| [release-0.43.0-beta.1.md](release-0.43.0-beta.1.md) | Release testing matrix for 0.43.0-beta.1: Service Catalog automated fulfillment + ITIL 4 / ISO 20000-1 approval chain + standalone/controller firewall guardrail, network/server/PKI/DNS handlers (live Route 53 TXT drill), Auditor Compliance ZIP/PDF export, 3-click ISSO Home, API token-use audit, targeted write API + HMAC webhooks; FIPS items tested on Rocky 9 FIPS; Rocky 10 untested. |
| [release-0.42.0-beta.1.md](release-0.42.0-beta.1.md) | Release testing matrix for 0.42.0-beta.1: six-tab Compliance hub, one-minute ISSO browser test, merged Vulnerabilities page, four read-only Device sources (Cisco Catalyst Center, Cisco Meraki, Cisco SD-WAN, Juniper Mist — each sandbox-tested), Expiring soon certs, unapproved config change alerts, REST API v1 + CMDB asset sync + security audit; FIPS items tested on Rocky 9 FIPS; Rocky 10 untested. |
| [release-0.41.0-beta.1.md](release-0.41.0-beta.1.md) | Release testing matrix for 0.41.0-beta.1: updates never go backwards, Start here on every Home, SNMP traps and tunnel links, no flapping device warnings, Linux and Windows config evidence (Windows live read-only), ISSO roll-up, business features; FIPS items tested on Rocky 9 FIPS; Rocky 10 untested. |
| [release-0.40.0-beta.1.md](release-0.40.0-beta.1.md) | Release testing matrix for 0.40.0-beta.1: compliance workspace, CSF 2.0 and CIS roll-up, evidence, FIPS mode (tested on Rocky 9 FIPS; Rocky 10 untested), PAN-OS FIPS-CC, Linux compliance, scheduled reports, API, Okta and ServiceNow live, full unit + E2E run |
| [release-0.39.0-beta.1.md](release-0.39.0-beta.1.md) | Release testing matrix for 0.39.0-beta.1: renewal & EOL reminders, live SNMPv3 / 95th percentile, nginx throttle and pfSense IPsec status, installers on 7 platforms, signed upgrade |
| [release-0.38.0-beta.1.md](release-0.38.0-beta.1.md) | Release testing matrix for 0.38.0-beta.1: access model, AD and Keycloak live, forgot/reset, installers on 7 platforms, ZAP rescan, strict-CSP crawl |
| [release-0.37.0-beta.1.md](release-0.37.0-beta.1.md) | Release testing matrix for 0.37.0-beta.1: CSRF, upgrade paths, load test, CIS import formats, installers per OS, Business navigation, alert fix. |
| [patching-and-software.md](patching-and-software.md) | Agent software inventory + pending updates (Ubuntu, Fedora, Windows) into the CMDB, /software search + CSV, /patching compliance, dry-run through the outbound-443 job queue; nothing installed |
| [servicenow-integration.md](servicenow-integration.md) | ServiceNow integration (beta): incidents from urgent alerts, change requests, one-way CMDB push, RBAC / tenancy / CSRF, resilience. **ServiceNow: mocked; live pending.** |
| [ssl-cert-monitoring.md](ssl-cert-monitoring.md) | SSL certificate monitoring from the right source per device (TLS probe, device API, Linux and Windows agents): 5-day test cert → Critical alert → renewed cert auto-resolves; tiered 30/14/7/expired alerts without spam; device-API inventory of 10 lab devices with CA/vendor-default noise rules |
| [standalone-cert-automation.md](standalone-cert-automation.md) | Built-in certificate automation (vendored ACR core): live inspect, read-only device facts, ML-DSA blocked on FIPS-CC / 11.x before any change, dry run, audit |
| [topology-map.md](topology-map.md) | Topology map from every source: read-only device API and SSH reads, stored config backups, IPAM subnets and IPsec tunnels; per-source banner; dark-mode canvas; view filters, tiered layout, per-source toggles; PNG / JPEG / SVG / Visio / Lucidchart exports; no device changed |
| [updates-verified-install.md](updates-verified-install.md) | Click-only update check → signed + hashed download → admin Install (disclaimer, now or later) through a root helper that re-verifies |
| [windows-agent-monitoring.md](windows-agent-monitoring.md) | Windows Server agent: outbound-only enrollment, accurate OS + metrics, "Agent stopped" alert and automatic recovery, watched services (stop alert → auto-resolve) |

Lab users for the drills: an engineer (Server + Network teams), a team lead (Server + Network), an ISSO and an admin (emergency change authority). Every
approval is an e-signature (password re-entry) and the same person cannot approve their own change.
