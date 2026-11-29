# VyOS: source and target (v0.13)

**Source.** `src/parsers/vyos.js` reads `show configuration commands` (set lines) from VyOS 1.3, 1.4, 1.5 and rolling.

**Target.** `src/emitters/vyos.js` writes VyOS 1.4+ set commands for configure mode, followed by `commit` / `save`.

**Lab.** Target output was lab-tested on VyOS rolling 2026.11 with prefixed test objects only (see Verification).

## Mapping (source)

| VyOS | IR |
|---|---|
| `firewall zone` (1.4+) / `zone-policy zone` (1.3) | zones. Without zones, each interface is a zone. |
| zone-pair chains, the ipv4 forward filter, or chains bound to interfaces (1.3) | security policies, in order. Jump chains are inlined. State-only rules are dropped. A default action of accept becomes an explicit last rule. |
| address-group / network-group / port-group / domain-group / interface-group | address groups (nested via include), service groups, FQDN groups, zones |
| `nat source` / `nat destination` / `nat static` | interface or pool SNAT, DNAT, static 1:1. Exclude rules are reported. |
| `protocols static` (incl. blackhole), `vrf name` | static routes, virtual routers |
| IPsec site-to-site (vti bind, or tunnel prefixes) | route-based tunnels (zone VPN). PSKs are never read. |

## Mapping (target)

| IR | VyOS |
|---|---|
| zones | `firewall zone <Z> member interface`, default-action drop |
| policies | one named chain per zone pair (`<FROM>-<TO>`). A policy is copied into every chain of its zone pairs, in order. Established/related/invalid are handled once in `firewall global-options state-policy`. |
| addresses | network-group (ranges split into CIDRs), domain-group. Each rule side uses one group or literal. |
| NAT | `nat source` / `nat destination` with `outbound-/inbound-interface name X`; `nat static` with `inbound-interface X`. Static rules cannot be disabled, so inactive ones are emitted commented out as `# FCT-REVIEW`. |
| routes / VRFs | `protocols static`, `vrf name X table N` |
| several source contexts | name prefixes in one config, with a guide note |
| IPsec | not generated: build tunnels with IPsec Tunnel Maker |

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn, logging.
- **Lab-tested** -> MikroTik: RouterOS 7.24 (CHR); sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> VyOS: VyOS rolling 2026.11; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> pfSense: pfSense CE 2.9.2; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Doc-inferred:** every other target and section.

Fixture: `tests/fixtures/vyos/synthetic-vyos.set` (synthetic).
