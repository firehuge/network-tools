# Ubiquiti UniFi: source and target (v0.14, simulated)

These are UniFi gateways (UDM, UCG, UXG, Cloud Gateway) running the zone-based firewall in UniFi Network 9.x.

**Basis.** Every item is **doc-inferred** (UniFi Network API and help center). There is no UniFi gateway in the lab.

UniFi gateways are configured through the controller, not a device config file. A `.unf` backup is an encrypted dump of the controller database, so FCT does not read it. Instead, FCT reads and writes plain JSON that holds the controller's API lists.

## Input format (source): `unifi-network-export`

One JSON object, built from the controller's API lists (`/proxy/network/api/s/<site>/rest/...` or the v2 firewall endpoints):

```json
{ "_fct_format": "unifi-network-export", "meta": { "site": "default", "hostname": "..." },
  "networkconf": [...], "firewallgroup": [...], "firewall_zone": [...], "firewall_policy": [...],
  "portforward": [...], "nat": [...], "routing": [...] }
```

| UniFi | IR |
|---|---|
| networkconf (corporate / vlan-only / wan / site-vpn) | interfaces (a VLAN when `vlan_enabled`); WAN networks become `wan` / `wan2`; site-to-site VPN networks become a VPN zone with a tunnel placeholder |
| firewall_zone | zones over their networks. The Gateway zone (traffic to the gateway itself) is not converted. |
| firewallgroup | address-group becomes an address group. port-group becomes a service group per protocol. IPv6 groups are unsupported. |
| firewall_policy (by index) | security policies. ANY / IP / NETWORK targets convert. CLIENT, MAC, REGION, APP and WEB targets have no portable form, so the policy is kept but disabled, with a finding. Predefined policies are skipped. |
| portforward | DNAT from the WAN zone, plus an explicit allow policy (UniFi adds that allow itself) |
| nat (custom, Network 9) | MASQUERADE / SNAT / DNAT rules |
| routing | static routes (next hop, interface, blackhole) |

## Output format (target): `unifi-network-import-plan`

The same lists in the same shape, with objects referenced **by name**. Review it, then create the objects in the UniFi Network application, or through its API, in this order: networks, groups, zones, policies, port forwards, NAT, routes. FCT never pushes the plan. Entries with `_fct_review` need a decision and are disabled.

| IR | UniFi |
|---|---|
| interfaces | networks (VLANs on the LAN; the first untagged one stays untagged, extra untagged ports get VLAN 100+). WAN interfaces (default route, DHCP / PPPoE) become WAN settings. |
| zones | WAN zones go to the built-in External zone, tunnel zones to the built-in Vpn zone, and the rest to custom zones |
| policies | One zone pair per policy: "any" fans out over every zone. A side is ANY, a list of IPs, or one IP group (bigger mixes become an `FCT_` group). One protocol per policy: mixed services are split. FQDN, users and App-ID are disabled. Pre-NAT destinations are rewritten to the real address, because UniFi filters after DNAT. |
| NAT | Port-based DNAT from a WAN zone becomes a port forward. Interface SNAT to the WAN becomes UniFi's automatic masquerade (or a custom MASQUERADE rule when scoped). Pool SNAT becomes custom SNAT, whole-address DNAT becomes custom DNAT, and static 1:1 becomes DNAT + SNAT. |
| routes | `routing` static routes (blackhole kept) |
| IPsec | not generated: create site-to-site VPNs in the controller |

Fixture: `tests/fixtures/unifi/synthetic-unifi.json` (synthetic). Tests: `tests/ubiquiti.test.mjs` plus goldens `unifi.*` and `*.unifi.json`.
