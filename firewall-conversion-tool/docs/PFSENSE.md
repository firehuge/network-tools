# Netgate pfSense: source and target (v0.13)

**Source.** `src/parsers/pfsense.js` reads `config.xml` (Diagnostics > Backup & Restore) from pfSense CE 2.6+ and Plus.

**Target.** `src/emitters/pfsense.js` writes config.xml sections. Restore them per area on a fresh pfSense, or merge them by hand. A restore replaces the whole area.

**Lab.** Target output was lab-tested on pfSense CE 2.9.2 with prefixed test objects only (see Verification).

## Mapping (source)

| pfSense | IR |
|---|---|
| assigned interfaces (wan, lan, optN; VLANs; laggs) | interfaces. Each becomes a zone named after its description. |
| filter rules per interface (inbound, quick) | security policies. From = that interface. To = zone by route lookup. Floating and IPv6 rules are skipped with a finding. |
| aliases (host / network / port; nested) | address groups / service groups. URL and URL-table aliases are unsupported. |
| port forwards, outbound NAT (automatic / hybrid / manual), 1:1 | DNAT, interface / pool SNAT, static. Automatic outbound NAT is expanded per internal subnet. |
| gateways, static routes | static routes |
| IPsec phase1 / phase2 | tunnels (VTI or policy-based per peer). PSKs are never read. |
| scheduled rules | disabled for review |

## Mapping (target)

| IR | pfSense |
|---|---|
| interfaces | `wan` = the default-route interface, `lan` = the first inside-like zone, then `optN`. VLANs, laggs and VIPs (secondary IPs, loopbacks as lo0 IP aliases) are included. Unused interfaces are not assigned. |
| policies | rules copied onto each interface of the from-zone, in order. Floating and interface-group rules are not used. Tunnel zones go on enc0. Destination any is narrowed to the to-zone networks. |
| addresses / services | host / network / port aliases. Names are limited to `[A-Za-z0-9_]` and 31 characters, and de-duplicated. |
| NAT | port forwards (no associated rule), 1:1, and hybrid outbound NAT (an IP pool range becomes a host alias with round-robin) |
| routes / syslog | gateways + defaultgw4, staticroutes (blackhole = Null4), up to 3 remote syslog servers |
| several source contexts | name prefixes in one config, with a guide note |
| IPsec | not generated: build tunnels with IPsec Tunnel Maker |

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn, logging.
- **Lab-tested** -> MikroTik: RouterOS 7.24 (CHR); sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> VyOS: VyOS rolling 2026.11; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> pfSense: pfSense CE 2.9.2; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Doc-inferred:** every other target and section, and pfSense interfaces as a target.

Fixture: `tests/fixtures/pfsense/synthetic-config.xml` (synthetic).
