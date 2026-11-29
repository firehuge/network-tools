# Forcepoint NGFW (SMC) as a source (v0.11)

`src/parsers/forcepoint.js` reads the SMC **Export elements** XML: in the Management Client, select the engine, its policy and the elements they use, then File > Export > Export Elements; the `.zip` contains `exported_data.xml` (root `<generic_import_export>`). The parser is inferred from Forcepoint SMC documentation and published readers of that export: there is no Forcepoint in the lab, and the NAT and VPN element layout is the least certain part. What the lab tests is that the converted output is accepted by the FortiGate 61E and Panorama.

Pre-shared keys are never read; targets get `<<SET-PSK:name>>` placeholders. Keep real exports on your own machine, never in git.

## Mapping

| Forcepoint | IR |
|---|---|
| `single_fw` / `fw_cluster`: `physical_interface`, `vlan_interface`, `tunnel_interface` (single node or CVI address, `zone_ref`) | interfaces `Interface N`, `Interface N.V`, `Tunnel N`; zones from `zone_ref` (interfaces without one get a zone named after the interface) |
| `routing_node` (interface > network > gateway > destination) | static routes, default route for `Any network` |
| `host` (+ secondary), `router`, `network`, `address_range`, `domain_name`, `country`, `group` | addresses / groups (a host with secondary addresses becomes a group) |
| `expression` (exclusion, union) | exclusion group / group |
| `$$ Interface ID N.ip` / `.net` aliases | the interface address / subnet |
| `service_tcp` / `service_udp` (dst and src ports), `service_ip`, `icmp_service`, service groups; Forcepoint default services (`HTTP`, `DNS (UDP)` ...) | services / groups |
| `fw_policy` access rules (Source / Destination / Service cells, action allow / discard / refuse / jump / continue, logging, disabled) | security policies in order |
| `sub_ipv4_fw_policy` (Jump) | inlined at the Jump rule |
| `fw_policy` NAT rules (static / dynamic source NAT, static destination NAT with port) | canonical NAT rules in order |
| `vpn` (policy-based, central / satellite gateways, sites) + `vpn_profile` | IKE gateway per external gateway, phase2 per site pair; tunnel `vpn-<name>` in zone VPN with routes |
| `rbvpn_tunnel` (route-based) | IKE gateway + one phase2 on its tunnel interface |

## What changes in meaning

- **Zones.** Forcepoint rules have no zone columns. Zone elements in a cell are kept; otherwise FCT sets zones from a route lookup on the rule's addresses, using the pre-NAT destination for published servers (the IR / PAN-OS convention).
- **Jump rules.** Sub-policy rules are inlined where the Jump rule was, inheriting its source / destination / service when they are ANY. When both are narrowed, the sub-policy rule's own match is kept and the rule comment says so.
- **Continue rules** set default options for later rules and are dropped; rules from the policy template (not in the export) are not converted, so check the template's default rules.
- **VPN rules** (Use VPN enforce / apply) become allow rules into zone VPN.
- **Disabled for review (FCT-REVIEW):** rules matching users or groups, IPv6 elements, elements the export does not contain.
- **Not converted:** deep inspection / file filtering / URL situations, mobile (client) VPN, dynamic routing, NDI node addresses of clusters, IPv6. Wildcard domains (`*.example.net`) lose the wildcard.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from Forcepoint documentation).

Fixture: `tests/fixtures/forcepoint/synthetic-smc.xml` (synthetic).
