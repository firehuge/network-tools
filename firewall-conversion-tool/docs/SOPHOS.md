# Sophos Firewall (SFOS) as a source (v0.9)

`src/parsers/sophos.js` reads the SFOS **Entities.xml** (Backup & firmware > Import export > Export full configuration; the `.tar` contains `Entities.xml`), or the same entities returned by the XML API `<Get>`. It is inferred from the Sophos Firewall XML API reference and admin help: there is no Sophos device in the lab. What the lab tests is that the converted output is accepted by the FortiGate 61E and Panorama.

Pre-shared keys in the export are never read; targets get `<<SET-PSK:name>>` placeholders. Keep real exports on your own machine, never in git.

## Mapping

| Sophos | IR |
|---|---|
| `Interface`, `VLAN`, `LAG`, `XFRMInterface` | physical / vlan / aggregate / tunnel interfaces; `NetworkZone` -> zone |
| Zone `ApplianceAccess` (HTTPS, SSH, Ping, SNMP) | interface allow-access on the zone's interfaces |
| WAN interface gateway, `UnicastRoute` | default route(s), static routes |
| `IPHost` (IP, Network, IPRange, IPList), `IPHostGroup`, `FQDNHost(Group)` | addresses / groups; an IP list becomes a group of `<name>-N` addresses |
| System hosts `#Port1` | `/32` of the interface address |
| `CountryGroup` | geography addresses, used directly in rules |
| `Services` (TCPorUDP, IP, ICMP), `ServiceGroup`; SFOS default services (HTTP, HTTPS, DNS ...) | services / groups |
| `Schedule` (Recurring, OneTime; several windows) | recurring / onetime / group of windows |
| `FirewallRule` (Network, User) | security policies in Position order, plus an explicit last `implicit-drop` |
| `NATRule` (SFOS 18+), linked NAT rules | canonical NAT rules in order (MASQ = interface, host = static, range = pool) |
| `VPNIPSecConnection` + `VPNProfile` | IKE gateways and phase2 selectors; policy-based -> tunnel `vpn-<name>` in zone VPN with routes |

## What changes in meaning

- **DNAT zones.** Sophos firewall rules for published servers name the original (public) destination but the *translated* server's zone (for example WAN -> DMZ). The IR and PAN-OS use the zone of the pre-NAT destination, so FCT moves those rules to that zone (WAN -> WAN) and says so in the rule comment.
- **Rule order.** Rebuilt by replaying each rule's Position (Top / After / Before / Bottom) in export order, as an import would. Rule groups are display only.
- **Implicit drop.** Sophos drops anything without a rule, including same-zone traffic. FCT adds an explicit last deny so PAN-OS intrazone-allow does not open same-zone traffic.
- **Disabled for review (FCT-REVIEW):** user / identity rules, WAF (web server protection) rules, IPv6 rules, MAC hosts.
- **Not converted:** security profiles on rules (web filter, application control, IPS, AV, TLS inspection, shaping; noted on the rule), SSL VPN / remote access IPsec, RED, SD-WAN routes, dynamic routing, bridges, wireless, admin / users. Wildcard FQDNs (`*.example.net`) lose the wildcard.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn, logging.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from the Sophos XML API reference).
