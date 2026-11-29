# FortiGate -> PAN-OS / Panorama mapping (v0.2.0)

How each FortiOS construct converts, and its report rating. **exact**: same behavior. **approximate**: converted, with a difference the report spells out. **manual**: you finish it; a rule depending on it is emitted *disabled* with an `FCT-REVIEW:` description. **unsupported**: no PAN-OS equivalent; anything using it is disabled and flagged. Every parsed item appears in the report exactly once (test-enforced).

Output comes in two forms: standalone firewall `set` commands (multi-VDOM -> `vsys`), and Panorama `set` commands (template `FCT-TPL` for network/device, device group `FCT-DG` for objects and policy; names are editable in the UI).

## Network

| FortiOS | PAN-OS | Rating / notes |
|---|---|---|
| Physical port | Port picked in the mapping grid (catalog model, virtual NIC count, or typed list) | exact; unmapped ports are flagged and the rules using them disabled (an empty zone is still created so the rule loads) |
| `mgmt` port | MGT | manual (set the MGT IP yourself) |
| VLAN | `ethernetX/Y.N` subinterface with tag | exact; parent with no IP becomes bare `layer3` |
| Aggregate / redundant | `aeN` with LACP / members | exact / approximate (redundant != LACP); aggregate with no members (FortiLink) not converted |
| Hardware switch | One routed port | approximate (other members not migrated) |
| Loopback, IPsec tunnel interface | `loopback.N`, `tunnel.N` | exact; tunnel `/32` + remote-ip mask -> `/30`-style prefix |
| DHCP client | `dhcp-client enable` | exact; the leased address in the backup is not emitted |
| PPPoE | - | manual (credentials not in the export) |
| Alias / description | Interface comment | exact |
| `allowaccess` | Interface management profile `FCT-MGMT-...` | exact for ping/https/ssh/snmp/http; others flagged |
| Zones (`system zone`) | Zones | exact; interfaces without a zone get a zone named after the interface |
| Intrazone allow/deny | `intrazone-default` overridden to deny + explicit `FCT-intrazone-<zone>` allow rule | exact |
| Static route | Static route in VR `default` (one per VDOM) | exact; distance clamped to 10-240 (approximate); disabled routes not emitted (manual); SD-WAN routes manual |
| Route to named address / group | One route per prefix | approximate; FQDN/geo/wildcard destinations manual |
| Routes sharing a destination | Unique metric per destination | approximate (PAN-OS requires it) |
| Route comment | - | approximate (PAN static routes have no description) |
| BGP | Legacy VR BGP: router-id, AS (4-byte aware), peer groups `FCT-EBGP`/`FCT-IBGP`, local address from interface/tunnel/update-source, multihop | approximate; `network` statements -> redist profile `FCT-BGP-NETWORKS`; route-maps, neighbor-groups and `redistribute` flagged manual |
| OSPF, RIP, IS-IS, policy routes, route-maps, prefix lists | - | manual |

## Objects

| FortiOS | PAN-OS | Rating / notes |
|---|---|---|
| Address subnet / iprange / fqdn | ip-netmask / ip-range / fqdn | exact (renamed when PAN naming requires; the report lists renames) |
| Interface-subnet address | ip-netmask | approximate |
| Wildcard address | ip-wildcard | approximate (only usable in rules, not groups) |
| Geography | Region code used directly in rules | approximate (removed from NAT rules, which can't match regions) |
| Wildcard FQDN (`*.example.com`), dynamic/SDN/FSSO, MAC | - | unsupported; rules using them disabled |
| `all` / `none` | `any` / flagged | exact / manual |
| Address group | Static address group | exact; groups with `exclude-member` manual (rules disabled) |
| TCP/UDP/SCTP service | Service (one per protocol; multi-protocol -> service group) | exact / approximate when split |
| ICMP service | Application `ping` / `icmp` | approximate (ICMP type not matched exactly) |
| IP-protocol service | Application (gre, ipsec-esp, ipsec-ah, ospf, ...) or `any` for protocol 0 | approximate; unknown protocol numbers manual |
| Explicit-proxy services (HTTP/CONNECT/...) | - | unsupported (not used by firewall policy) |
| Service group | Service group; ICMP/IP members move to the rule's applications | exact / approximate |
| Schedules | Recurring / non-recurring schedules; `always` = none | exact; schedule groups manual |

## Policy

| FortiOS | PAN-OS | Rating / notes |
|---|---|---|
| Policy | Security rule (same order), from/to zones from interfaces | exact |
| Disabled policy | Rule with `disabled yes` | exact |
| `srcaddr-negate` / `dstaddr-negate` | `negate-source` / `negate-destination` | exact |
| `service-negate` | - | rule disabled (manual) |
| Services + ICMP/IP-protocol mix | Rule split: ports rule + `<rule>-apps` rule with `application-default` | approximate |
| FortiGuard application control, internet-service | - | rule disabled (manual): map to App-ID / EDL |
| Users / groups | - | rule disabled (manual): needs a User-ID source |
| Security profiles (AV, IPS, web filter, SSL inspection) | - | approximate: attach a PAN-OS profile group |
| `logtraffic` | log-end, log-start; syslog -> server profile `FCT-SYSLOG` + log forwarding `FCT-LOGFWD` | exact / approximate |
| IPv6 policies and addresses | - | rule disabled (manual), not converted yet |

## NAT

| FortiOS | PAN-OS | Rating / notes |
|---|---|---|
| VIP (static NAT / port forward) | Address object for the external IP + DNAT rule (placed first) | exact; port-forward note: FortiOS policy service matches the mapped port, PAN-OS the original port |
| VIP with several ingress zones | One DNAT rule per destination zone | approximate (PAN NAT takes one `to` zone) |
| VIP whose zone can't be derived | `to` = default-route zone, `FCT-REVIEW` description | approximate; disabled if there is no default route |
| `nat-source-vip` | static-ip source NAT rule | exact |
| Policy `nat enable` | Source NAT per egress interface: interface address, or IP pool -> dynamic-ip-and-port / dynamic-ip | exact; egress interface without an IP (e.g. unnumbered tunnel) -> rule disabled, use a pool |
| Central SNAT map | NAT rules after the VIP rules | exact |
| VIP group | Address group of the member VIPs' external addresses (NAT comes from each member VIP) | exact |
| Load-balance / other VIP types, NAT64/46 | - | manual |

## IPsec (route-based `phase1-interface`)

| FortiOS | PAN-OS | Rating / notes |
|---|---|---|
| phase1 proposals, DH, lifetime | IKE crypto profile `<name>-ike` | approximate when several proposals merge into one profile. any AES-GCM proposal adds hash `non-auth` (GCM-only: `[non-auth]`; mixed GCM+CBC: `[non-auth sha256 ...]`, lab-validated on PA-440) |
| phase1 peer, interface, local/peer ID, IKE version, DPD, NAT-T | IKE gateway (names limited to letters, digits, `.`, `_`, `-`) | exact |
| PSK | `<<SET-PSK:name>>` placeholder | approximate: secrets are never copied |
| phase2 proposals, PFS | IPsec crypto profile `<name>-esp` (GCM -> ESP auth none) | exact; differing phase2 proposals in one tunnel flagged |
| phase2 selectors (subnet, range, address, group) | Proxy IDs; groups and ranges expand to prefix pairs | exact / approximate |
| Policy-based / manual-key VPN | - | manual (rebuild as route-based) |
| Dial-up (dynamic peer) | Gateway with dynamic peer address | manual: review IDs and authentication |
| SSL VPN | - | not converted (GlobalProtect is a separate design) |

## System (guide items)

Hostname, DNS, NTP, timezone (named zones), DHCP server (on interfaces with a static IP), and syslog convert. Admin accounts, trusted hosts, admin ports, SNMP, HA (FGCP) and FortiOS-only features (FortiGuard, FortiLink, wireless/switch controllers, certificates) are listed as manual steps; HA is never enabled in the output.

## Validated on lab hardware

FortiGate (FortiOS 7.4) -> PAN-OS output was loaded into a PA-440 candidate and into a Panorama template / device group, and `validate full` passed; nothing was committed. The per-section lab-tested / doc-inferred labels are in `src/core/verification.js` and the README matrix.
