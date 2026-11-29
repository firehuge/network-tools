# Cisco ASA as a target (v0.8)

`src/emitters/asa.js` renders the vendor-neutral IR as Cisco ASA 9.x CLI (single context, routed mode). There is no ASA in the lab, so the output is **doc-inferred**: it is tested by re-parsing it with FCT's own ASA parser (`tests/asa-render.test.mjs`) and by goldens (`tests/golden/*.asa.cfg`).

## Mapping

| IR | ASA |
|---|---|
| Physical ports | `GigabitEthernet0/0`... (Interface map in the UI to change), aggregates `Port-channelN`, VLANs `<parent>.<vid>`, loopbacks `LoopbackN` (9.18+) |
| Zone | one `nameif` per interface: the zone name, or `<zone>_<interface>` when the zone has several interfaces |
| Security level | 0 on the interface holding the default route, 100 elsewhere; `same-security-traffic permit inter-interface` / `intra-interface` |
| Addresses / groups | `object network` (host, subnet, range, `fqdn v4`), `object-group network`; wildcard and exclusion forms are flagged |
| Services / groups | `object service`, `object-group service`; IP protocol 0 = `service ip` |
| Schedules | `time-range` (periodic / absolute) |
| Policies | ACEs in `<nameif>_access_in` for each ingress interface (all interfaces when the source zone is any), `access-group ... in interface` for every active nameif |
| NAT | twice NAT `nat (real,mapped) N source static|dynamic ... [destination static mapped real] [service a b]` in source order |
| Static routes / BGP | `route <nameif> ...`, `router bgp` with `address-family ipv4 unicast` |
| IPsec | crypto map per peer on the tunnel's egress interface, crypto ACL per phase2 selectors, IKEv1/IKEv2 policies and proposals, `tunnel-group <peer> type ipsec-l2l` with `<<SET-PSK:name>>` placeholders, `no sysopt connection permit-vpn` |
| Syslog / DNS / NTP | `logging host`, `dns server-group DefaultDNS`, `ntp server` |

## What changes in meaning

- **No egress zone.** ASA ACLs apply on ingress. A rule `to <zone>` with destination any is narrowed to the networks connected or routed to that zone. When the zone holds the default route it cannot be narrowed and the ACE is broader than the source rule (flagged approximate).
- **Real addresses.** ASA ACLs (8.3+) match the real (post-NAT) address and port. Pre-NAT destinations from PAN-OS / SRX / Check Point / FortiOS VIP style rules are rewritten to the real server and port.
- **Destination NAT direction.** Twice NAT for port forwards is written `nat (<ingress>,<real server interface>) source static any any destination static <mapped> <real> service <mapped-svc> <real-svc>`.
- **FortiOS VIPs, IP pools and policy NAT (v0.14).** These are lowered first, with the same code (`src/core/lower.js`) the MikroTik / VyOS / pfSense renderers use:
  - A static VIP becomes twice NAT `destination static <VIP> <real>`. With port forwarding it adds `service <ext-port> <real-port>`. Its ingress is the VIP's extintf, else the policies' from-interfaces.
  - `nat-source-vip` becomes a `source dynamic <real> <VIP>` rule.
  - A policy with `nat enable` becomes `source dynamic <src> interface`, or `<pool>` with an IP pool.
  - The policy's ACE gets the real address and, when its service is the VIP's single external port, the real port.
  - Central SNAT, VIP groups and load-balance VIPs stay manual.
- **Route-based VPN.** Tunnels become policy-based crypto maps. With `no sysopt connection permit-vpn` decrypted traffic is checked by the crypto interface's ACL, so rules from the tunnel zone go there; a source of any is narrowed to the remote networks, or the rule is emitted inactive.
- **Unconvertible rules** (App-ID without application-default ports, URL categories, identity, profiles, negation, exclusion groups, wildcard masks) are emitted as inactive ACEs preceded by an `FCT-REVIEW` remark.

## Manual

Timezone, local users and AAA, management access lists beyond `ssh` / `http` / `icmp`, failover, certificates, multiple virtual routers, blackhole routes, DHCP server, FortiOS-native VIP / IP-pool NAT.
