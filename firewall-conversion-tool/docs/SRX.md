# Juniper SRX as a source (v0.6)

Parser: `src/parsers/srx.js`. It reads Junos `set` lines; the curly (hierarchical) format is converted to `set` lines first, and `inactive:` statements become `deactivate`.

## How to get the input
On the SRX: `show configuration | display inheritance | display set | no-more`. With `display inheritance`, apply-groups are expanded. Without it, group content is missing, and the report warns about that. Values like `$9$...` stay encoded and are never carried over.

## Mapping

| Junos | Model |
|---|---|
| `interfaces ge-0/0/N unit 0 family inet address` | port with an IP address. Other units with `vlan-id` become VLAN subinterfaces. `ae` gets members, `lo0.N` is a loopback, `st0.N` is a tunnel |
| `routing-instances X instance-type virtual-router/vrf` | virtual router (other types are not converted) |
| `security zones security-zone Z` (interfaces, host-inbound-traffic) | zone; host-inbound system-services map to interface allow-access |
| global / named / zone `address-book` | addresses and groups. A name used in two books gets a `_<zone>` suffix and is looked up per zone |
| `applications application` (incl. multi-term) / `application-set` / `junos-*` | services / service groups. `junos-*` uses a built-in table; unknown ones are reported |
| `schedulers scheduler` | recurring schedule. Several windows become a schedule group; `start-date` becomes a one-time schedule |
| `routing-options static` (next-hop, qualified-next-hop, discard, st0 next-hop) | static routes, default preference 5 |
| `protocols bgp group/neighbor` and export route-filters | BGP neighbors and networks |
| `security ike` / `ipsec` with `bind-interface st0.N` | route-based tunnel. Traffic selectors / proxy-identity become phase2 selectors; proposal-sets standard / compatible / suiteb are expanded |
| `security nat static` / `destination` / `source` | NAT rules in Junos order (static, destination, source). Static is a bidirectional static SNAT, destination pools are DNAT (address and port), `source-nat off` is an exemption, `port no-translation` means no PAT, and an interface overflow pool is a fallback |
| `security policies from-zone A to-zone B` / `global` / `default-policy permit-all` | ordered policies. `reject` becomes deny with a reset (send-deny-packet) |

## Pre-NAT destinations
SRX policies see the destination after destination/static NAT, while PAN-OS and FortiOS match the original destination. FCT rewrites a policy destination that matches a NAT rule's translated address (compared by value) to the pre-NAT address and port. Example: web-in on WEB-PUB TCP 8443.

## Disabled for review (FCT-REVIEW)
- `dynamic-application` (AppSecure), `source-identity`, `url-category`.
- `then permit tunnel ipsec-vpn` (policy-based VPN). Policy-based VPNs are reported as unsupported.
- Deactivated policies stay disabled.

## Not converted
irb / switching, chassis cluster (reth become plain interfaces), screens, ALGs (the target's own ALG handling applies), IDP / UTM, security flow options, functional-zone management, IPv6 addresses, and routing-instance NAT contexts (reported). All of these are listed in the report.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, dynamicRouting, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn, logging.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from Juniper documentation).

Fixture: `tests/fixtures/srx/synthetic-srx.set` (synthetic).
