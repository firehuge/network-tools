# Ubiquiti EdgeOS: source and target (v0.14, simulated)

**Source.** `src/parsers/edgeos.js` reads `show configuration commands` (set lines) from an EdgeRouter on EdgeOS 1.10 or 2.x.

**Target.** `src/emitters/edgeos.js` writes EdgeOS 2.x set commands for configure mode, followed by `commit` / `save`.

**Basis.** Every item is **doc-inferred** (EdgeOS CLI reference and Ubiquiti help-center configuration guides). There is no EdgeRouter in the lab.

EdgeOS comes from Vyatta, the same codebase VyOS 1.3 grew out of. So FCT shares code with VyOS:

- The parser rewrites the few lines that only exist on EdgeOS into their VyOS 1.3 form, then hands everything to the VyOS parser.
- The emitter runs the VyOS emitter, then rewrites the output into EdgeOS syntax.

## Mapping (source)

| EdgeOS | IR |
|---|---|
| `firewall name X` bound with `interfaces ... firewall in/out/local` | security policies per interface pair, in order (local rulesets are reported, not converted) |
| `zone-policy zone` | zones (otherwise each interface is a zone) |
| `firewall group address-group / network-group / port-group` | address groups, service groups |
| `service nat rule N type destination` (inside-address) | DNAT (address / port) |
| `service nat rule N type source` (outside-address) / `type masquerade` | pool / interface SNAT. Exclude rules are reported. |
| `interfaces switch switchN switch-port interface ethX` | a bridge with members |
| `ethernet ethN bond-group bondM`, `ethernet ethN pppoe M` | bonding members, pppoeM on ethN |
| `protocols static route` (incl. blackhole, interface-route) | static routes |
| `vpn ipsec site-to-site peer` | tunnel placeholders. PSKs are never read. |

## Mapping (target)

| IR | EdgeOS |
|---|---|
| zones | `zone-policy zone Z interface I`, `from F firewall name F-Z`, default-action drop. A zone with no interface (tunnels not built yet) is commented out. |
| policies | one `firewall name` ruleset per zone pair. EdgeOS has no global state policy, so every ruleset starts with rule 1 (accept established / related) and rule 2 (drop invalid). |
| addresses / services | network-group (ranges split into CIDRs), port-group. There are no FQDN groups: the group is commented out and rules that use it are disabled with FCT-REVIEW. |
| NAT | `service nat rule N`. Destination rules use 1-4999 (inside-address). Source rules use 5000+ (`type source` with outside-address, or `type masquerade`). Static 1:1 has no EdgeOS form and is commented out. |
| interfaces | eth0..ethN (no dedicated management port), vif VLANs, `bond-group`, dummy addresses moved to loopback `lo` |
| routes | `protocols static route` / `interface-route`. VRFs have no EdgeOS form and are commented out. |
| system | `system ntp`, `system syslog host` |
| IPsec | not generated: build peers by hand or with IPsec Tunnel Maker |

Fixture: `tests/fixtures/edgeos/synthetic-edgeos.set` (synthetic). Tests: `tests/ubiquiti.test.mjs` plus goldens `edgeos.*` and `*.edgeos.set`.
