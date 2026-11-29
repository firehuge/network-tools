# Vendors: status and limitations

Every report lists the target's limitations (`src/core/limits.js`) and labels each item lab-tested / doc-inferred / unsupported.

| Vendor | Source (parser) | Target (renderer) | Lab device |
|---|---|---|---|
| Fortinet FortiOS | yes (v0.1) | yes (v0.3) | FortiGate-61E, FortiOS 7.4.9 |
| Palo Alto PAN-OS / Panorama | yes (v0.3) | yes (v0.2) | PA-440 (direct, validate only), PA-VM via Panorama (validate only) |
| Cisco ASA | yes (v0.4, inferred from Cisco docs; outputs lab-tested on FortiGate and Panorama) | yes (v0.8, ASA 9.x CLI; inferred from Cisco docs, round-trip tested through the ASA parser; see docs/ASA-TARGET.md) | none (no ASA in the lab) |
| Cisco FTD (FDM / FMC) | yes (v0.5, LINA `show running-config`; inferred from Cisco docs, outputs lab-tested on FortiGate and Panorama) | planned (FDM REST object loads lab-tested) | FTDv 7.4.2, FDM, evaluation licence (objects only, no deploy) |
| Juniper SRX | yes (v0.6, set or curly config; inferred from Juniper docs; outputs lab-tested on FortiGate and Panorama) | planned | none (no SRX in the lab) |
| Check Point | yes (v0.7, Management API JSON bundle + Gaia clish; inferred from Check Point docs; outputs lab-tested on FortiGate and Panorama) | planned | none (no Check Point in the lab) |
| Sophos Firewall (SFOS) | yes (v0.9, Entities.xml; inferred from the Sophos XML API reference; outputs lab-tested on FortiGate and Panorama) | planned | none (no Sophos in the lab) |
| SonicWall SonicOS | yes (v0.10, E-CLI `show current-config`; inferred from the SonicOS E-CLI reference; outputs lab-tested on FortiGate and Panorama) | planned | none (no SonicWall in the lab) |
| Forcepoint NGFW (SMC) | yes (v0.11, SMC Export elements XML; inferred from Forcepoint docs; outputs lab-tested on FortiGate and Panorama) | planned | none (no Forcepoint in the lab) |
| Barracuda CloudGen Firewall | yes (v0.12, FCT bundle from REST API + box shell; inferred from Barracuda docs; outputs lab-tested on FortiGate and Panorama) | planned | none (no Barracuda in the lab) |
| MikroTik RouterOS 7 | yes (v0.13, `/export`; outputs lab-tested on FortiGate and Panorama) | yes (v0.13, RouterOS script; lab-tested on the CHR, FCT-* objects only; see docs/MIKROTIK.md) | CHR RouterOS 7.24.7 |
| VyOS | yes (v0.13, `show configuration commands`; outputs lab-tested on FortiGate and Panorama) | yes (v0.13, VyOS 1.4+ set commands; lab-tested on the VyOS VM; see docs/VYOS.md) | VyOS rolling 2026.11 |
| Netgate pfSense | yes (v0.13, config.xml; outputs lab-tested on FortiGate and Panorama) | yes (v0.13, config.xml sections; aliases, rules and port forwards lab-tested through the GUI, never applied; see docs/PFSENSE.md) | pfSense CE 2.9.2 |
| Cisco IOS XE | out of scope | out of scope | not used |
| Ubiquiti EdgeOS (EdgeRouter) | yes (v0.14, `show configuration commands`; through the VyOS 1.3 model; doc-inferred, see docs/EDGEOS.md) | yes (v0.14, EdgeOS 2.x set commands; doc-inferred) | none (simulated) |
| Ubiquiti UniFi (UniFi Network 9.x zone-based firewall) | yes (v0.14, controller API JSON bundle; doc-inferred, see docs/UNIFI.md) | yes (v0.14, JSON import plan for the controller; doc-inferred) | none (simulated) |

Cisco coverage is ASA and FTD only. IOS XE is a router platform: its IPsec tunnels and routing are IPsec Tunnel Maker's job, so FCT has no IOS XE parser or target.

## Cloud form factor

A **cloud target** is the **same vendor's virtual firewall deployed in a public cloud** from its marketplace image. Examples: on-prem Palo Alto to VM-Series (PA-VM) in AWS, or FortiGate to FortiGate-VM in Azure.

- **The conversion is the same as for a virtual target.** Only two things are added:
  - **The cloud model's interface layout:** the management / data NIC order of that vendor's image in that cloud.
  - **Cloud notes** in the guide and the report: one NIC per subnet, with source/destination checks or IP forwarding set. Cloud route tables (VPC route tables, Azure UDRs, GCP VPC routes, OCI route rules) replace local routes for traffic through the firewall. VIPs and NAT addresses become the NIC's secondary private IPs, with Elastic / public IPs mapped to them. VLAN subinterfaces and L2 / ARP features don't carry over, and HA follows the vendor's cloud design.
- **Not supported:** converting to a **cloud-native firewall service**, such as AWS Network Firewall, Azure Firewall, GCP Cloud NGFW or OCI Network Firewall. Those are different products with their own rule models.

The cloud notes are doc-inferred: no cloud deployment is lab-tested.

Cloud availability per vendor (marketplace images) is in `catalog/models.json` (`virtual.cloud`). EdgeOS and UniFi have no cloud image.

## Target limitations

### PAN-OS
- NAT rules take exactly one destination zone; multi-zone rules are split (lab).
- Static routes cannot be disabled (docs). AES-GCM IKE profiles need hash `non-auth` (lab).
- Panorama templates have no vsys display-name (lab).
- Panorama device-group names are at most 31 characters; per-context names are shortened, keeping the context suffix (lab). A subinterface needs a VLAN tag (unit .0 is invalid) (lab).
- App-ID, URL categories and User-ID need PAN-OS-side sources; dependent rules are emitted disabled with FCT-REVIEW.

### Cisco ASA (see docs/ASA-TARGET.md; all doc-inferred, no ASA in the lab)
- One nameif per interface (zone name, or `<zone>_<interface>` when a zone has several); security-level 0 on the default-route interface, 100 elsewhere, with `same-security-traffic permit` so the ACLs decide.
- Policies become ACEs in the ingress interface's `<nameif>_access_in`; there is no egress zone, so a to-zone with destination any is narrowed to the zone's networks where possible, otherwise the ACE is broader (flagged).
- ACLs use real addresses: pre-NAT destinations and ports are rewritten to the real server and port.
- NAT becomes twice NAT in source order; destination NAT is placed `(ingress,real-server interface)`. FortiOS VIPs / IP pools / policy NAT are lowered to twice NAT (v0.14), as for MikroTik, VyOS and pfSense; central SNAT stays manual.
- Route-based IPsec becomes a policy-based crypto map per peer with `no sysopt connection permit-vpn`; tunnel-ingress rules with source any are narrowed to the remote networks or emitted inactive.
- No App-ID (port mapping only for application-default), URL filtering, identity rules, profiles, negation or exclusion groups: such rules are emitted inactive with an FCT-REVIEW remark. Blackhole routes, multiple VRs, timezone, users and failover are manual.

### FortiOS
- Interface and phase1 names: 15 characters; policy names: 35 (docs). A longer policy name is not rejected: the policy is created without a name (lab, 7.4.9).
- No application-default: App-ID rules become port-based services where a mapping exists, otherwise disabled for review.
- Source NAT is a per-policy setting; a NAT rule narrower than a policy splits the policy (approximate).
- Loopbacks cannot be zone members (lab, 7.4.9).
- Zones and interfaces (including phase1 tunnels) share one name space; a clashing zone is renamed `<name>-zone` (lab, 7.4.9).
- phase2-interface names (35 characters) must be unique; repeated stems get `-2`, `-3` (lab).
- A policy dstaddr cannot mix VIPs and plain addresses; such policies are split into an address part and a `-vip` part (lab, 7.4.9).
- With strong-crypto enabled the 61E accepts phase1 aes256-sha256/384/512 only (phase2 also aes256gcm); weaker proposals are flagged in the report (lab, 7.4.9).
- `config firewall schedule onetime` takes `set start hh:mm yyyy/mm/dd` as bare tokens; quoted it fails with "incomplete command" (lab, 7.4.9).
- Object names containing `#` are not created by a config script; FCT renames them (`#Port2` -> `Port2-addr`). Names with `( ) < > '` are not created either; FCT drops those characters (`DNS (Name Service)` -> `DNS Name Service`) (lab, 7.4.9).
- Two IP pools with the same addresses are rejected; static source NAT rules translating to the same host share one one-to-one pool (lab, 7.4.9).
- Multi-VDOM must be enabled before pasting multi-context output. Timezone, admins, certificates and HA are manual.

### MikroTik RouterOS (see docs/MIKROTIK.md)
- Zones become interface lists; policies become chain=forward rules in source order with in-/out-interface-list (docs).
- RouterOS forwards everything by default: the script adds established/related accept and invalid drop first and a final drop-all (design).
- Address lists cannot nest: groups are flattened into one list per group (docs).
- RouterOS filters after destination NAT: pre-NAT destinations are rewritten to the real address and port (docs).
- IPsec is not generated: build tunnels with IPsec Tunnel Maker; routes into tunnels and VPN zone members are left for it (design).
- No App-ID, URL categories, users or security profiles: such rules are emitted disabled with FCT-REVIEW (design).
- Users, HA (VRRP) and dynamic routing are not converted (design).
- reject-with=tcp-reset is only valid with protocol=tcp: reject on other protocols uses icmp-admin-prohibited (lab, CHR RouterOS 7.24.7).
- Routes are tagged with comments: disabled routes are not matched by find routing-table=X, and removing a routing table can orphan its routes (lab, CHR 7.24.7).
- RouterOS has no commit or config lock; changes apply line by line, so load into an unreferenced chain first and jump to it when reviewed (lab, CHR 7.24.7).
- Several source contexts (VDOM / vsys / ASA context) are emitted as prefixed sections of one config (design).

### VyOS (see docs/VYOS.md)
- VyOS 1.4+ syntax: zones become firewall zone with one named chain per zone pair (<FROM>-<TO>); policies with several zones are copied into each pair chain in order (docs).
- Established / related / invalid are handled once in firewall global-options state-policy (docs).
- A rule side takes one group or literal: IP objects become network-groups (ranges split into CIDRs), FQDNs domain-groups; a side mixing IP and FQDN objects is emitted disabled (docs).
- VyOS filters after destination NAT: pre-NAT destinations are rewritten to the real address and port (docs).
- IPsec is not generated: build tunnels with IPsec Tunnel Maker and add its vti interfaces to the VPN zone (design).
- Non-default virtual routers become VRFs; dynamic routing, users, HA (VRRP) and security profiles are not converted (design).
- Static (1:1) NAT uses inbound-interface <name> (no name keyword) and cannot be disabled: inactive static NAT rules are emitted commented out with FCT-REVIEW (lab, VyOS rolling 2026.11).
- A failed commit is not atomic across sections: earlier sections (for example VRFs) can be committed while NAT fails; load in a session and check before commit (lab, VyOS rolling 2026.11).
- Several source contexts are emitted with name prefixes into one configuration (design).

### pfSense (see docs/PFSENSE.md)
- Output is config.xml sections (interfaces, vlans, aliases, schedules, filter, nat, gateways, staticroutes, syslog): restore per area on a fresh pfSense or merge by hand; a restore replaces the whole area (docs).
- pfSense filters inbound on the interface the traffic enters: a policy is copied onto each interface of its from-zone; floating and interface-group rules are not used because they are evaluated before interface rules (docs).
- Destination any with a specific to-zone is narrowed to the zone's networks; when the to-zone holds the default route the rule stays broader (approximate) (design).
- Alias names allow letters, digits and _ only (31 characters): names are sanitized (docs).
- pfSense filters after NAT: pre-NAT destinations are rewritten to the real address and port; port forwards are emitted without associated filter rules (docs).
- Outbound NAT is emitted in hybrid mode; NAT and VIP addresses still need Virtual IPs (docs).
- IPsec is not generated: build tunnels with IPsec Tunnel Maker; rules from tunnel zones go on the IPsec (enc0) tab (design).
- One routing table (no VRFs); at most 3 remote syslog servers (UDP); users, CARP HA, dynamic routing (FRR) and security profiles are not converted (docs).
- Descriptions cannot contain a backslash (the GUI rejects it): backslashes become / (lab, pfSense CE 2.9.2).
- Host aliases holding an IP range are expanded into single addresses when saved (lab, pfSense CE 2.9.2).
- Saving rules, aliases or NAT marks the filter, aliases and NAT areas dirty until Apply, even if the entries are deleted again (lab, pfSense CE 2.9.2).
- Several source contexts are emitted with name prefixes into one config; use one pfSense per context or merge by hand (design).

## Source limitations
- Encrypted secrets (FortiOS `ENC`, PAN-OS `-AQ==`) are never decrypted; PSKs become placeholders.
- Panorama: device-group inheritance and template stacks are flattened to the first template.
- PAN-OS `set` input must be one leaf per line.

### Sophos Firewall (see docs/SOPHOS.md)
- Input: SFOS Entities.xml (Import export, or XML API `<Get>`). Rule order is rebuilt from Position; rule groups are display only.
- Rules for published servers name the translated server's zone on Sophos; FCT moves them to the zone of the pre-NAT destination.
- The implicit default drop becomes an explicit last deny.
- Policy-based IPsec -> one route-based tunnel per connection (zone VPN). Remote access, SSL VPN, RED, WAF rules, security profiles, user rules, MAC hosts, IPv6, SD-WAN and dynamic routing are not converted (rules disabled with FCT-REVIEW where they depend on them).

### Barracuda CloudGen Firewall (see docs/BARRACUDA.md)
- Input: FCT bundle from `tools/barracuda-export.sh` (REST objects / rules, `ip -j addr` / `ip -j route`); the vpn list is FCT-shaped and filled by hand.
- No zones on Barracuda: one zone per interface, rule zones from a route lookup; Internet -> any via the default-route interface.
- NAT from rule actions (Dynamic NAT, connection objects, Dst NAT first target); Map rules disabled for review; bidirectional rules mirrored; cascade lists inlined.
- Inspection policies, user rules, MAC / IPv6, dynamic routing, client-to-site VPN and HA are not converted.

### Forcepoint NGFW (see docs/FORCEPOINT.md)
- Input: SMC Export elements XML (exported_data.xml). The NAT and VPN element layout is inferred and the least certain part.
- Rules have no zone columns: zones come from zone elements in the cells or from a route lookup (pre-NAT destination).
- Jump rules are flattened (sub-policy inlined); Continue rules and policy template rules are not converted.
- Policy-based VPN -> one route-based tunnel per external gateway (zone VPN). Mobile VPN, inspection, user rules, IPv6 and dynamic routing are not converted (rules disabled with FCT-REVIEW where they depend on them).

### SonicWall SonicOS (see docs/SONICWALL.md)
- Input: E-CLI `show current-config` (SonicOS 6.5 / 7); the binary .exp export is not read.
- Rules for published servers name the server's zone on SonicOS; FCT moves them to the zone of the pre-NAT destination.
- Built-in objects and default services are rebuilt from the interface addresses and SonicOS defaults; reflexive NAT policies get an explicit mirrored rule.
- Site-to-site VPN -> one route-based tunnel per policy (zone VPN). Group VPN, security services, user rules, MAC / IPv6 objects and policy-based routing are not converted (rules disabled with FCT-REVIEW where they depend on them).

### Check Point (see docs/CHECKPOINT.md)
- Input is the FCT bundle (`tools/checkpoint-export.sh`: Management API access layers, NAT rulebase, gateway, communities) plus Gaia `show configuration`.
- Zones come from the gateway topology (security zones); rule zones come from a route lookup on the rule's addresses.
- Destinations behind static / destination NAT are rewritten to the pre-NAT address (client-side destination NAT).
- Inline layers are flattened; only the first ordered layer is converted. Automatic hide NAT is converted for egress to the external zone only.
- Not converted: App Control / URL Filtering, access roles, content, UserCheck, remote access, ClusterXL, OSPF. Shared secrets are not exported.

### Juniper SRX (see docs/SRX.md)
- Input is `display set` (or curly); apply-groups are not expanded unless exported with `display inheritance`.
- Zone address-book names clashing across zones get a `_<zone>` suffix.
- Destinations behind static/destination NAT are rewritten to the pre-NAT address and port (SRX matches post-DNAT).
- AppSecure, identity, URL-category and policy-based tunnel rules are disabled for review; policy-based VPNs are not converted.
- Not converted: irb, chassis cluster, screens, ALGs, UTM. `$9$` secrets are never decoded.

### Cisco FTD (see docs/FTD.md)
- Input is the LINA running-config; FMC zones, Snort L7 conditions (apps, URLs, users), intrusion/file policies are not in it.
- L7 rules are emitted disabled for review; prefilter trust rules become allow rules; built-in rule-id 9998 tunnel rules are skipped.
- Without `sysopt permit-vpn` (FMC default) rules sourced from crypto-map remote networks move to the vpn zone.

### Cisco ASA (see docs/ASA.md)
- ACLs match real addresses; destinations behind static NAT are rewritten to the mapped address/port.
- Interfaces without an inbound ACL get `seclevel-<nameif>` allow rules (security-level implicit permit).
- Crypto maps become route-based tunnels (tunnel per peer, routes, selectors as proxy IDs / phase2).
- Not converted: outbound ACLs and user matches (disabled for review), MPF, failover, AnyConnect/WebVPN, dynamic crypto maps.
- Multiple-context mode: one capture with the system config plus `changeto context X` + `show running-config` per context; each becomes a context (vsys / VDOM / device group). Shared interfaces and contexts missing from the capture are reported (v0.13, Panorama validate job 326).
- Pre-shared keys are masked in the config and become placeholders.

### MikroTik RouterOS (see docs/MIKROTIK.md)
- Input is a RouterOS 7 `/export` (terse or wrapped); `/export show-sensitive` is not needed and secrets are never read (design).
- Zones come from interface lists; interfaces in no list get a zone of their own; an interface matched on its own while its list has other members is split into its own zone (design).
- Jump chains are inlined into the forward chain; stateful helper rules (established/related accept, invalid drop, fasttrack) are dropped; chain=input rules become management notes (design).
- RouterOS forwards by default: without a final drop the chain gets an explicit accept-all rule (docs).
- RouterOS filters after destination NAT: policy destinations are rewritten to the pre-NAT address (docs).
- Matchers with no IR equivalent (layer7, tls-host, content, marks, time, limits) disable the rule for review; IPv6, mangle, raw and queues are not converted (design).
- Policy-based IPsec peers become a synthetic route-based tunnel per peer; PSKs are never read (design).
- A peer with no /ip ipsec identity, or a pre-shared-key identity, is treated as PSK (placeholder in the output); only certificate identities become signature auth (lab, FortiGate 61E target).

### VyOS (see docs/VYOS.md)
- Input is `show configuration commands` (set lines), VyOS 1.3 to 1.5 / rolling (docs).
- Zone-based firewalls give zone-pair policies; without zones the forward filter (1.4+) or interface-bound chains (1.3) are used with one zone per interface (design).
- VyOS filters after destination NAT: policy destinations are rewritten to the pre-NAT address (docs).
- NAT exclude rules are dropped with a finding; IPsec site-to-site peers become tunnels (VTI or synthetic); PSKs are never read (design).

### pfSense (see docs/PFSENSE.md)
- Input is config.xml (Diagnostics > Backup & Restore); interfaces keep their descriptions as zones (docs).
- Floating rules and IPv6 rules are skipped with findings; URL / URL-table aliases are unsupported; scheduled rules are disabled for review (design).
- pfSense filters after NAT: policy destinations are rewritten to the pre-NAT address; automatic / hybrid outbound NAT is expanded into per-subnet interface SNAT rules (docs).
- IPsec phase1 / phase2 become tunnels (VTI or policy-based); PSKs are never read (design).

### Ubiquiti EdgeOS (see docs/EDGEOS.md; all doc-inferred)
- Doc-inferred and simulated: no EdgeRouter in the lab (design).
- Built on the VyOS emitter and rewritten to EdgeOS 2.x syntax: firewall name rulesets, zone-policy zones, service nat rules (docs).
- No global state policy on EdgeOS: every ruleset gets rule 1 (accept established / related) and rule 2 (drop invalid) (docs).
- service nat: destination rules use 1-4999, source / masquerade rules 5000-9999; static 1:1 NAT has no EdgeOS form (commented out) (docs).
- No FQDN (domain) groups, VRFs or dummy interfaces: groups and VRFs are commented, dummy addresses move to loopback lo (docs).
- zone-policy zones need an interface: zones without one (tunnels not built yet) are commented out (docs).
- EdgeRouter ports are eth0..ethN with no dedicated management port; FCT maps from eth0 (docs).
- IPsec is not generated: build site-to-site peers by hand or with the EdgeOS VPN wizard (design).

### Ubiquiti UniFi (see docs/UNIFI.md; all doc-inferred)
- Doc-inferred and simulated: no UniFi gateway in the lab (design).
- Output is an import plan (JSON) for UniFi Network 9.x: objects to create in the controller UI or API, referenced by name; FCT does not push it (design).
- Zone-based firewall: WAN zones -> built-in External, tunnel zones -> built-in Vpn, the rest -> custom zones over their networks (docs).
- A policy has one zone pair, one protocol and one port spec or port group: zone any fans out over every zone, mixed protocols split into one policy per protocol (docs).
- A policy side is ANY, up to 8 specific IPs or one IP group; larger mixes become an FCT_ IP group. FQDN, users, App-ID and URL categories are emitted disabled (docs).
- UniFi filters after destination NAT and adds the allow rule for port forwards itself: pre-NAT destinations are rewritten to the real address (docs).
- Interfaces become networks (VLANs on the LAN); extra untagged source ports get VLAN 100+ assigned or need their own gateway port (design).
- Interface SNAT to the WAN is UniFi's automatic masquerade; pool SNAT, whole-address DNAT and 1:1 use the Network 9 custom NAT table (docs).
- IPsec is not generated: create site-to-site VPNs in the controller (design).
