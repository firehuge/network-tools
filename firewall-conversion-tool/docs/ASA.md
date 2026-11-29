# Cisco ASA as a source (v0.4)

Parser: `src/parsers/asa.js` (ASA 9.x `show running-config`). It reads the config into the vendor-neutral model (docs/IR.md), so every renderer (PAN-OS / Panorama, FortiOS) works from it without ASA-specific code.

## How ASA concepts map to the model

| ASA | Model | Notes |
|---|---|---|
| `nameif` | zone (one per interface) | security level kept in `vendorExt.asa` |
| physical / subinterface (`vlan`) / `Port-channel` / `Management` | interfaces | `management-only` interfaces are not used for egress lookup (ASA keeps them in a separate routing table) |
| `name`, `object network`, `object-group network` | addresses / groups | inline `host`/subnet/range in ACLs become `H-`/`N-`/`R-` objects |
| `object service`, `object-group service`, `object-group protocol` | services / service groups | `eq`/`range`/`gt`/`lt`, ICMP types |
| `time-range` | schedules | periodic and absolute |
| `access-list` + `access-group ... in interface X` | security policies, from = X, to = zone of the destination (connected + static route lookup) | `global` ACL becomes a from-any rule set; `out` ACLs are emitted disabled for review |
| no ACL on an interface | `seclevel-<nameif>` allow rules | the implicit permit to lower (or equal, with `same-security-traffic permit inter-interface`) security levels; only when no global ACL |
| object NAT (`nat (real,mapped) static/dynamic`) | canonical NAT rules | ASA order: manual (section 1), object NAT (static first, then by prefix size), manual `after-auto` |
| twice NAT (`nat (a,b) source ... destination ...`) | canonical NAT rules | identity NAT -> exemption |
| ACL destination = real address behind static NAT | policy destination rewritten to the mapped address (and port for static PAT) | ASA ACLs match real addresses (8.3+); PAN-OS and FortiOS match pre-NAT/VIP |
| `route` (incl. `Null0`, tunnel) | static routes | |
| `router bgp` | dynamic routing (BGP) | network statements -> redistribution |
| `crypto map` entries | route-based tunnel per peer: tunnel interface `vpn-<seq>-<peer>` in zone `vpn`, routes for the remote selectors, phase2 selectors per crypto ACL line, `<map>-<seq>-vpn-in` allow rule | `sysopt connection permit-vpn` (default) lets decrypted traffic bypass interface ACLs |
| `interface Tunnel` (VTI) + `tunnel protection ipsec profile` | IKE gateway bound to the tunnel interface, 0/0 phase2 | tunnel /30 kept; FortiOS remote-ip derived |
| `tunnel-group ... ipsec-attributes` | PSK placeholder `<<SET-PSK:...>>` | keys are masked (`*****`) and never carried |
| `logging host` | syslog server | |
| `username` | local users (manual) | passwords never carried |

## Multiple-context mode (v0.13)

In multiple-context mode the system context only defines the contexts. Each context's policy lives in its own running-config. FCT reads one capture file:

```
show running-config                  (in the system context)
changeto context TENANT-A
show running-config
changeto context TENANT-B
show running-config
```

A terminal log of exactly these commands works; prompt lines such as `asa/TENANT-A# show running-config` are ignored.

- Each `changeto context X` part becomes one IR context (kind `context`). Targets then produce:
  - PAN-OS: one vsys per context; on Panorama, one device group per context. Device-group names are cut to 31 characters.
  - FortiOS: one VDOM per context.
  - ASA: one section per context.
  - MikroTik, VyOS and pfSense: prefixed sections of one config, with a guide note.
- VLAN tags of allocated subinterfaces come from the system context.
- A context that is defined but not in the capture is reported and not converted.
- An interface allocated to several contexts (a shared interface) is reported: a target port belongs to one vsys or VDOM.
- Lab: the synthetic bundle `tests/fixtures/asa/synthetic-asa-multicontext.txt` (two contexts) converts to a Panorama template with two vsys and two device groups that passes `validate full`.

## Not converted (reported)
Outbound ACLs, user/identity matches (disabled for review), MPF / inspection policies, failover, multiple contexts, AnyConnect/WebVPN, dynamic crypto maps, certificates.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, dynamicRouting, addresses, addressGroups, services, serviceGroups, schedules, securityPolicies, natPolicies, vpn, logging.
- **Lab-tested** -> MikroTik: RouterOS 7.24 (CHR); sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> VyOS: VyOS rolling 2026.11; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Lab-tested** -> pfSense: pfSense CE 2.9.2; sections: addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, routes.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from Cisco documentation).

Fixture: `tests/fixtures/asa/synthetic-asa.cfg` (synthetic).
