# Vendor-neutral model (IR)

Every conversion is `source parser -> IR -> target renderer`. A new vendor needs one parser (`src/parsers/<vendor>.js`, exports `id`, `label`, `detect(text)`, `parse(text)`) and/or one renderer (`src/emitters/<vendor>.js`, exports `id`, `label`, `planInterfaces(ir, opts)`, `emit(ir, opts)`), registered in `src/core/registry.js` and listed in `tools/assemble.mjs`. No vendor-to-vendor converters.

Defined in `src/core/ir.js` (`newIR`, `newContext`, `validateIR`). Synthetic examples: `tests/fixtures/*/`.

## Shape

- `source`: vendor, version, hostname, model.
- `contexts[]`: one per VDOM / vsys / device group / ASA context. Each has `system`, `management`, `interfaces`, `zones`, `virtualRouters`, `routes` (with `vr`), `dynamicRouting`, `addresses`, `addressGroups`, `services`, `serviceGroups`, `applications`, `schedules`, `securityPolicies`, `natPolicies`, `vpn`, `users`, `profiles`, `ha`, `logging`, and `findings` (anything the parser could not model; never silently dropped).

## Conventions

- Names are the source names. Renderers rename for target limits and record the rename.
- Tokens: `"any"` for addresses, services and zones; `"application-default"` for the PAN-OS service mode. FortiOS-style source tokens (`all`, `ALL`) are kept by the FortiGate parser and understood by renderers.
- Addresses: `ipmask` (CIDR), `iprange`, `fqdn`, `wildcard` (address + inverse mask as the source wrote it), `geography`.
- Services: `protocol` is `ports` (`tcp` / `udp` / `sctp` lists of `{ dst, src }`), `icmp` (`icmpType`, `icmpCode`), `ip` (`ipProtocol`, a number; checked by `validateIR`) or `unsupported` (`reason`).
- Security policies: ordered, first match wins. `fromInterfaces` / `toInterfaces` hold zone or interface names. `action` is `accept` / `deny`; the source action is kept in `sourceAction` (PAN-OS `reset-*` -> renderer decides).
- IKE / ESP proposals use FortiOS-style words (`aes256-sha256`, `aes256gcm`); DH groups are numbers.

## NAT

Two forms:

1. **Canonical rule** (`kind: "rule"`), used by the PAN-OS parser and every new parser:
   `{ kind: "rule", name, enabled, description, from[], to[], toInterface, sources[], destinations[], service, snat, dnat }`
   - `snat`: `null` | `{ type: "interface", interface, ip }` | `{ type: "pool", addresses[], pat, fallback }` | `{ type: "static", address, bidirectional }`
   - `dnat`: `null` | `{ address, port, dynamic? }`
   - Semantics (PAN-OS style): `destinations` are pre-NAT addresses, `to` is the zone after the route lookup on the pre-NAT destination, rules are ordered and the first match wins.
2. **FortiOS native** (`kind: "vip" | "vipgrp" | "ippool" | "central-snat"` plus `nat` / `ippool` / `poolnames` on policies), produced by the FortiGate parser. Lowering it to canonical rules is open work (needed for FortiGate -> non-PAN targets).

## Report

`newReport(pair, limits)`; renderers call `record(report, section, ref, confidence, note)` once per IR item. Confidence: `exact`, `approximate`, `manual`, `unsupported`. Each item also gets a basis from `src/core/verification.js`: `lab-tested` (that section of that pair was loaded on a lab device of the target vendor), `doc-inferred`, or `unsupported`. Target limitations (`src/core/limits.js`) are shown with every report.
