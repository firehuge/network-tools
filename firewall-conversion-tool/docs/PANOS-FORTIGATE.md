# PAN-OS / Panorama -> FortiGate (FortiOS 7.x)

Input: running config XML (`show config running` / export), Panorama XML, or `set` format (one leaf per line, as `set cli config-output-format set` prints it). Output: one FortiOS CLI script, plus manual steps.

| PAN-OS | FortiOS | Confidence |
|---|---|---|
| ethernet / units (VLAN) / aggregate-ethernet / loopback / tunnel | `portN` (mapping grid), `<parent>.<vlan>`, `aggN`, `loN` (type loopback), tunnel interface named after the phase1 | exact; layer2 / virtual-wire / tap: unsupported |
| interface management profile | `allowaccess` | exact for ping/https/ssh/http/snmp |
| zone (layer3) | `config system zone`, intrazone allow | exact; a loopback member stays outside the zone (FortiOS refuses it) and is added to the zone's policies: approximate |
| virtual routers | one routing table; several VRs -> VRF ids | approximate |
| static route (incl. discard, next-vr) | `config router static` (`edit 0`), blackhole, `device` for tunnels | exact / approximate |
| BGP | `config router bgp` neighbors and networks | approximate |
| address ip-netmask / ip-range / fqdn / ip-wildcard | ipmask / iprange / fqdn / wildcard (mask inverted) | exact |
| static address group / dynamic (tag) group | addrgrp / unsupported | exact / unsupported |
| service + service group, predefined service-http/-https | service custom (TCP/UDP ports, source ports) + group; predefined ones created as custom | exact |
| application group / filter, App-ID | default FortiOS services when `application-default` and a known app; otherwise the policy is disabled with FCT-REVIEW | approximate / manual |
| schedule recurring weekly / daily / non-recurring | recurring (one per time window + schedule group) / onetime (`set start hh:mm yyyy/mm/dd`, bare tokens) | exact / approximate |
| security rule | firewall policy (`edit 0`, order kept), negate, log, disabled, `reset-*` -> deny + send-deny-packet | exact; users, URL categories, HIP, service negate -> disabled + FCT-REVIEW |
| NAT destination translation | VIP (with port forward) used as the policy destination | exact |
| NAT bidirectional static | VIP with `nat-source-vip enable` | exact (approximate when the rule has several ingress interfaces) |
| NAT dynamic-ip-and-port (pool) / dynamic-ip / static source | ippool overload / one-to-one; one-to-one pool | exact / approximate |
| NAT interface address | policy `nat enable` | exact |
| NAT rule narrower than the policy | the policy is split: an earlier `<name>-natN` copy with the NAT rule's match, then the original | approximate |
| IKE gateway + crypto profiles | phase1-interface (proposals, DH, lifetime, DPD, NAT-T, local-gw); PSK placeholder `<<SET-PSK:name>>` | exact / manual (PSK) |
| IPsec tunnel + proxy IDs | one phase2-interface per proxy ID (or 0/0) | exact |
| system: hostname, DNS, NTP, syslog | global / dns / ntp / syslogd | exact; timezone and admins manual |
| multi-vsys / device groups | VDOMs (`config vdom`) | approximate (enable multi-VDOM first) |

Lab status: see `docs/TESTING.md`.
