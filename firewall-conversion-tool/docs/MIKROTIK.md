# MikroTik RouterOS 7: source and target (v0.13)

**Source.** `src/parsers/mikrotik.js` reads a RouterOS 7 `/export` (or `/export terse`). Do not use `/export show-sensitive`: FCT never reads secrets, and IPsec targets get `<<SET-PSK:name>>` placeholders.

**Target.** `src/emitters/mikrotik.js` writes a RouterOS 7 script. Paste it into the terminal or run it with `/import`.

**Lab.** Target output was lab-tested on CHR RouterOS 7.24.7 with prefixed test objects only (see Verification).

## Mapping (source)

| RouterOS | IR |
|---|---|
| `/interface list` + members | zones. An interface in no list gets a zone of its own. An interface that a rule matches on its own while its list has other members is split into a zone of its own; references to the list then expand to both zones. |
| ethernet / vlan / bridge / bonding / loopback (bridge named `lo*`) / `ipsec-*` | interfaces. Bridge members, VLAN parents and bond members are created even when the export lists them only by reference. |
| `/ip address` | interface addresses (the first one is primary, the rest are secondary) |
| `/ip route` (gateway, blackhole, routing-table) | static routes / virtual routers |
| `/ip firewall address-list` | address objects and one group per list |
| `chain=forward` filter rules (jump chains inlined) | security policies, in order |
| `chain=input` rules | management notes |
| `srcnat` masquerade / src-nat, `dstnat` dst-nat, netmap | interface SNAT, pool SNAT, DNAT, static 1:1 |
| `/ip ipsec peer/profile/proposal/policy/identity` | one route-based tunnel per peer (zone VPN) with the policy selectors. A peer with no identity, or with a PSK identity, is treated as PSK. |

## Mapping (target)

| IR | RouterOS |
|---|---|
| zones | `/interface list` + members |
| addresses / groups | `/ip firewall address-list` (lists cannot nest, so groups are flattened) |
| policies | `chain=forward` rules in order, with established/related accept and invalid drop first and a final drop |
| reject | `reject-with=tcp-reset` for TCP-only rules, `icmp-admin-prohibited` otherwise |
| NAT | masquerade / src-nat / dst-nat / netmap. Destinations are post-DNAT: the filter sees the real address. FortiGate VIPs and IP pools are lowered first (see DESIGN.md). |
| routes / VRFs | `/ip route` (with comments) and `/routing table` |
| several source contexts (VDOM / vsys / ASA context) | prefixed sections of one script, with a guide note to use one router per context |
| IPsec | not generated: build tunnels with IPsec Tunnel Maker |

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn, logging.
- **Lab-tested** -> MikroTik: RouterOS 7.24 (CHR); sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> VyOS: VyOS rolling 2026.11; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> pfSense: pfSense CE 2.9.2; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Doc-inferred:** every other target and section.

Fixture: `tests/fixtures/mikrotik/synthetic-routeros.rsc` (synthetic).
