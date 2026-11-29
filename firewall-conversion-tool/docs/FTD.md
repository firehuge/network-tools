# Cisco FTD as a source (v0.5)

Parser: `src/parsers/ftd.js`, which runs the ASA parser (`src/parsers/asa.js`) with the FTD flavor. FTD's data plane (LINA) is the ASA engine, and the CLI command `show running-config` prints the deployed FMC or FDM policy as ASA-style config. This works for both FMC- and FDM-managed devices.

## How to get the input
On the FTD CLI (SSH, `>` prompt): `show running-config`. Save the whole output. Encrypted values show as `*****` and are never carried over.

## What FTD adds on top of ASA (docs/ASA.md)

| FTD (LINA) | Model |
|---|---|
| `access-group CSM_FW_ACL_ global` with `advanced permit/deny/trust` lines | ordered security policies |
| `ifc <nameif>` before the source / destination | from / to zone (without it: from any; to from the route lookup) |
| `remark rule-id N: L4 RULE: <name>` | policy name (several ACEs of one rule: `<name>-2`, ...) |
| `remark rule-id N: L7 RULE: <name>` | policy emitted **disabled** with FCT-REVIEW: apps, URLs, users and SGTs are Snort-side and not in LINA |
| `remark rule-id N: PREFILTER POLICY` + `trust` | allow rule, noted "trust (fastpath)" |
| `rule-id 9998` (Default Tunnel and Priority Policy) | skipped (FTD sends tunnel protocols to Snort; not a real allow) |
| `DEFAULT ACTION RULE` | `default-action` rule at the end |
| `object-group service |acSvcg-N` | service group `acSvcg-N` (the `|` is dropped) |
| `no sysopt connection permit-vpn` (FMC default) | ACL rules whose source is a crypto-map remote network move from the crypto interface to the `vpn` zone |

## Not converted
FMC security zones and interface groups (zones come from nameif), intrusion / file / malware / DNS / identity / SSL policies, Snort application and URL conditions, FlexConfig, remote access VPN, HA. All are listed in the report.

## Verification

- **Lab-tested** -> FortiOS: FortiOS 7.4.9 (FortiGate 61E: CLI script load and read-back); sections: zones, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn.
- **Lab-tested** -> PAN-OS: PAN-OS (Panorama template / device group, `validate full`); sections: system, interfaces, zones, routes, addresses, addressGroups, services, serviceGroups, securityPolicies, natPolicies, vpn, logging.
- **Doc-inferred:** every other target and section, and the parser itself (inferred from Cisco documentation).

Fixture: `tests/fixtures/ftd/synthetic-ftd.cfg` (synthetic).
