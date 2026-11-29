# Barracuda CloudGen Firewall as a source (v0.12)

`src/parsers/barracuda.js` reads the **FCT Barracuda bundle**, built read-only by `tools/barracuda-export.sh` on a machine that can reach the box:

- forwarding-firewall network objects, service objects, connection objects, rules and rule lists from the REST API (`/rest/config/v1/forwarding-firewall/...?expand=true`, API token from `CGF_TOKEN`, never written out);
- the box addresses and routes from `ip -j addr` / `ip -j route` on the box shell (optional, but without them rule zones cannot be derived);
- an optional `vpn` list in FCT's own shape (below), filled by hand from the site-to-site tunnel settings.

It is inferred from Barracuda documentation and Barracuda's published REST automation: there is no Barracuda in the lab. What the lab tests is that the converted output is accepted by the FortiGate 61E and Panorama. Shared secrets are never read; targets get `<<SET-PSK:name>>` placeholders. Keep real bundles on the local PC or the lab server, never in git.

## Mapping

| Barracuda | IR |
|---|---|
| box interfaces (`ip -j addr`: VLAN `portN.V`, extra addresses, `tvpnN` tunnels) | interfaces; one zone per interface (Barracuda has no zones) |
| static routes (`ip -j route`; kernel and dynamic routes skipped) | static / blackhole routes |
| network objects (single / list / network, ranges, `hostname`, geo, references, excluded) | addresses / groups / exclusion groups |
| `Internet` | any, via the default-route interface |
| service objects (TCP / UDP ports and client port range, ICMP, IP protocol, references); Barracuda defaults (`HTTP+S`, `DNS` ...) | services / groups |
| rules (Pass, Block, Deny, Dst NAT, Map, Cascade, Group, deactivated, bidirectional) | security policies in order |
| connection objects: Dynamic NAT, custom translated source IP, No SNAT / Original Source IP | interface source NAT / IP pool / none |
| Dst NAT targets (with port) | destination NAT |
| `vpn` (FCT shape) | IKE gateway + phase2 per network pair, route-based on its tunnel interface |

FCT `vpn` entry: `{"name", "type": "site-to-site" | "client-to-site", "remoteGateway", "localInterface", "ikeVersion", "localNetworks": [...], "remoteNetworks": [...], "routeBased": false, "tunnelInterface", "phase1": {"encryption": "AES256", "hash": "SHA256", "dhGroup": "Group14", "lifetime"}, "phase2": {...}, "authentication": "psk"}`.

## What changes in meaning

- **Zones** are FCT's: one per interface, rule zones from a route lookup. `Internet` (any minus private networks) becomes any towards / from the default-route interface.
- **NAT** comes from the rule's action: a NAT rule with the same match as the security rule. Dst NAT keeps only the first target (fail-over / load-balancing target lists are not converted). Map (1:1 network) rules are disabled for review.
- **Bidirectional** rules get a mirrored rule (without NAT). **Cascade** rule lists are inlined at the cascade rule until Cascade Back.
- **Client port ranges** are kept on services, except the Barracuda default 1024-65535, which is treated as any.
- **Disabled for review (FCT-REVIEW):** user rules, MAC / IPv6 objects, IPv6 rules, Map rules.
- **Not converted:** IPS / application / URL / SSL inspection policies, dynamic routing (OSPF / BGP routes in the table are reported), client-to-site VPN, HA.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from Barracuda documentation).

Fixture: `tests/fixtures/barracuda/synthetic-cgf.json` (synthetic).
