# SonicWall SonicOS as a source (v0.10)

`src/parsers/sonicwall.js` reads the SonicOS **E-CLI** configuration: `show current-config` from an SSH session (SonicOS 6.5 and 7), saved as text. The binary `.exp` settings export is not read. The parser is inferred from the SonicOS E-CLI reference: there is no SonicWall in the lab. What the lab tests is that the converted output is accepted by the FortiGate 61E and Panorama.

VPN shared secrets in the config are never read; targets get `<<SET-PSK:name>>` placeholders. Keep real configs on your own machine, never in git.

## Mapping

| SonicOS | IR |
|---|---|
| `interface X0` (`ip-assignment <ZONE> static`, `management`, `mtu`), `interface X3 vlan 20` | physical / vlan interfaces (`X3:V20`); the ip-assignment zone becomes the interface's zone |
| `tunnel-interface vpn` | tunnel interface in its zone |
| Default gateway on the WAN interface, `route-policy` (destination + gateway / interface) | default route, static routes |
| `address-object ipv4` (host, network, range), `address-object fqdn`, `address-group ipv4` | addresses / groups (one-line and block forms) |
| Built-in objects (`X0 IP`, `X0 Subnet`, `LAN Subnets`, `WAN Primary IP`, ...) | rebuilt from the interface addresses |
| `service-object` (TCP / UDP ranges, ICMP type, IP protocol), `service-group`; SonicOS default services (`HTTP`, `DNS (Name Service)`, `SMTP (Send E-Mail)` ...) | services / groups |
| `schedule` (recurring, once, several windows) | recurring / onetime / group of windows |
| `access-rule ipv4 from <zone> to <zone>` (name, action, source / destination address and service, schedule, users, logging, enable) | security policies in export order |
| `nat-policy` (inbound / outbound interface, original and translated source / destination / service, reflexive, enable) | canonical NAT rules in order; reflexive policies get a mirrored source NAT rule |
| `vpn policy site-to-site` (IKE proposal, IPsec proposal, PFS, local / remote networks) | IKE gateway + phase2 selectors; tunnel `vpn-<name>` in zone VPN with routes |
| `vpn policy tunnel-interface` | IKE gateway + one phase2 on its tunnel interface |

## What changes in meaning

- **DNAT zones.** SonicOS rules for published servers name the server's zone (WAN -> DMZ, destination the public object). The IR and PAN-OS use the zone of the pre-NAT destination, so FCT moves those rules to that zone (WAN -> WAN) and says so in the rule comment.
- **Default rules.** Default access rules that are not in the export are not created; the target's default (deny, or PAN-OS intrazone-allow) applies.
- **Disabled for review (FCT-REVIEW):** rules matching users / groups, MAC objects, IPv6 rules, IP protocols the target cannot express.
- **Not converted:** security services on rules (DPI, DPI-SSL, botnet filter, geo-IP; noted on the rule), group VPN / SSL VPN, policy-based routes with a source or service match, port redundancy / aggregation, wireless, users, syslog. Wildcard FQDNs (`*.example.net`) lose the wildcard. Default schedules (`Work Hours` ...) use assumed hours.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn, logging.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from SonicOS documentation).

Fixture: `tests/fixtures/sonicwall/synthetic-sonicos.txt` (synthetic).
