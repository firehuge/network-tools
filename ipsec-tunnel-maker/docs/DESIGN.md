# IPSEC Tunnel Maker: design (phase 1) and build results (phase 2)

Design notes and build results. All addresses in this repository are RFC 1918 / RFC 5737 documentation or synthetic
values. No customer data, serials, keys or pre-shared keys appear in it. Lab validation: section 8.

## 1. Goals and non-goals

Goals

1. One offline HTML page that produces **CLI** and **GUI step-by-step** instructions for both
   ends of a site-to-site IPsec tunnel, from one shared description of the tunnel.
2. Line up vendor vocabulary (section 3) so an engineer who knows one vendor can read the other.
3. Ship two vetted crypto profiles: **Best practice** and **FIPS 140-3 aligned**, each
   traceable to published sources (section 5).
4. Static routing first, **BGP over the tunnel** modelled from day one (section 6).
5. Optional, in-browser-only import of one or both firewall backups to pre-fill the form (section 7).
6. Grow by adding vendor *renderers* (Cisco IOS-XE/ASA/FTD, Juniper, pfSense, strongSwan, Azure/AWS/GCP VPN
   gateways) without changing the form model.

Non-goals (for now)

- Pushing configuration to devices. The tool only prints text. (Lab changes were applied by hand.)
- Remote-access VPN (GlobalProtect, FortiClient, AnyConnect). Site-to-site only.
- Managing Panorama or FortiManager templates. We print per-device commands; a "Panorama template"
  output can follow.

## 2. Architecture

- **Single file** `index.html`, built from `src/`. Works from `file://`. No network calls.
- Strict CSP meta tag, same pattern as the other tools: inline script and style pinned by build-time hashes,
  `default-src 'none'; connect-src 'none'; img-src data:; style-src 'sha256-...'; script-src 'sha256-...'`
  (no `'unsafe-inline'`, no external origins).
- Header has **Help** (modal, no external links opened automatically) and **Dark** (persisted in
  `localStorage`, no cookies).
- **Data model** (JSON, round-trippable via a "Save/Load design" button that never includes the PSK):

  ```
  tunnel {
    name, mode: "route-based" | "policy-based",
    ikeVersion: 2 | 1,
    profile: "best-practice" | "fips" | "legacy",
    crypto: { ike: {enc, integrity/prf, dh[], lifetime}, esp: {enc, integrity, pfsDh, lifetime}, overrides },
    auth: { method: "psk" | "cert", psk: <never stored>, localId, peerId },
    underlay: { sideA: {iface, ip, nextHop}, sideB: {...}, natT: bool, dpd: {...}, mtu, mss },
    overlay:  { subnet: "/30", sideA: ip, sideB: ip },
    selectors: [ {local, remote} ],     // proxy-ID / phase-2 selectors; default 0.0.0.0/0 for route-based
    routing:  { type: "static" | "bgp", static: [..], bgp: {asA, asB, routerIdA, routerIdB, ...} },
    policy:   { zoneA, zoneB, services[] },
    sideA: { vendor, model?, osVersion?, vrf/vdom/vsys, names{...} }, sideB: {...}
  }
  ```
- **Renderers**: `render(vendor, side, tunnel) -> { cli[], gui[], verify[], rollback[], warnings[] }`.
  A **capability table** per `(vendor, model, OS)` filters or flags options, because real
  devices differ (see section 5.4: the lab 61E accepts only AES-256-CBC for the IKE SA).
- **Tests**: node tests render fixtures and diff against golden CLI; a "round trip" test parses
  the generated CLI back and checks it matches the model.

## 3. Terminology mapping

The full table for every vendor (one column per vendor, with GUI menu paths, BGP and NAT exemption rows) is generated into
[TERMINOLOGY.md](TERMINOLOGY.md) from `ITM.TERMS`; the table below is the original three-vendor design table.

| Concept | FortiGate (FortiOS 7.4) | Palo Alto (PAN-OS 11.1) | Cisco IOS-XE (planned) |
| --- | --- | --- | --- |
| IKE negotiation (Phase 1) | `vpn ipsec phase1-interface` | **IKE Gateway** (`network ike gateway`) + **IKE Crypto profile** | `crypto ikev2 proposal/policy/keyring/profile` |
| IPsec negotiation (Phase 2) | `vpn ipsec phase2-interface` | **IPsec Tunnel** (`network tunnel ipsec`) + **IPsec Crypto profile** | `crypto ipsec transform-set/profile` |
| IKE algorithms | `proposal` (enc-integrity pairs), `dhgrp`, `keylife` | IKE Crypto profile: DH group, Authentication (hash), Encryption, Key lifetime | ikev2 proposal: encryption, integrity, group; policy |
| IPsec algorithms | p2 `proposal`, `pfs`, `dhgrp`, `keylifeseconds` | IPsec Crypto profile: ESP/AH, encryption, authentication, DH group (PFS), lifetime | transform-set, `pfs group` |
| Peer address / local address | `remote-gw`, `local-gw`, `interface` | Gateway: Peer address, Local address (interface + IP) | `peer`, `local-address` / tunnel source |
| Authentication | `authmethod psk`/`signature`, `psksecret`, `peertype`, `localid` | Gateway: Authentication (Pre-shared key or Certificate), Local/Peer identification | keyring / ikev2 profile `authentication` |
| Tunnel interface | auto-created interface named after phase1 (route-based) | `tunnel.N` (zone, VR, optional IP) | `interface Tunnel N` |
| Traffic selectors | phase2 `src-subnet`/`dst-subnet` (selectors); `0.0.0.0/0` for route-based | **Proxy IDs** on the IPsec tunnel (needed for policy-based or non-Palo peers; optional route-based) | ACL / `tunnel mode ipsec ipv4` |
| Policy tie-in | firewall policy srcintf/dstintf = tunnel interface | security policy between **zones** (tunnel.N is in a zone) | ACL / zone-pair |
| Routes into tunnel | static route `device <tunnel>`; `add-route` on p1 | static route next hop = `tunnel.N`; or BGP over tunnel IPs | static route via Tunnel N |
| Dead-peer detection | `dpd on-demand | on-idle | disable`, `dpd-retrycount`, `dpd-retryinterval` | IKE Gateway Advanced: **Liveness check** (IKEv2) / Dead peer detection (IKEv1) | `dpd` |
| NAT traversal | `nattraversal enable|disable|forced` | Gateway: Enable NAT Traversal | automatic / `nat keepalive` |
| Tunnel monitor | `dpd` / link-monitor | **Tunnel Monitor** (destination IP + profile) | IP SLA / `keepalive` |
| FIPS mode | `config system fips-cc` (and FIPS-CC firmware) | `request fips-cc-mode` / maintenance-mode **FIPS-CC** | `fips mode` / platform specific |
| Admin UI path | VPN > IPsec Tunnels / IPsec Wizard; Network > Interfaces | Network > Network Profiles > IKE Crypto / IPsec Crypto; Network > IKE Gateways; Network > IPsec Tunnels | n/a (CLI first) |

### 3.1 Cisco Secure Firewall Threat Defense (FTD 7.4, FDM or FMC)

| Concept | FTD (FDM 7.4 local manager; FMC is similar) |
| --- | --- |
| IKE negotiation (Phase 1) | **IKEv2 Policy** (Objects > IKE Policies in FDM; Objects > VPN > IKEv2 Policy in FMC): encryption, integrity (hash), PRF, DH group, lifetime. Policies are global and tried by priority. |
| IPsec negotiation (Phase 2) | **IKEv2 IPsec Proposal** (encryption + integrity) referenced by the connection profile; PFS group; IPsec lifetime. |
| Peer / selectors | **Site-to-Site VPN connection profile**: Local VPN access interface, Remote IP, Local/Remote networks (selectors, **crypto-map style / policy-based**), or **Static VTI** (route-based, preferred to interoperate with Forti and Palo). |
| Tunnel interface | **Virtual Tunnel Interface** (VTI: `Tunnel<N>`, tunnel source = outside interface, IP e.g. 10.255.x.y/30). FDM 7.4 offers Static VTI; dynamic VTI is FMC only. |
| Authentication | Pre-shared key (local and remote keys may differ in IKEv2), or certificate. |
| Policy tie-in | Access Control rule between **security zones** (put the VTI in its own zone); NAT exemption for crypto-map style. |
| Routes into tunnel | Static route out the VTI (route-based), or BGP over the VTI. |
| Apply changes | FDM: **Pending changes > Deploy** (REST: `POST /operational/deploy`). FMC: Deploy to device. |
| FIPS | FTD FIPS/CC mode is a platform setting (`system support fips`/FMC Platform Settings > UCAPL/CC); supported suites are the AES-GCM / SHA-2 / DH 14+ set. |

**Licensing (found in the lab, FTDv 7.4.2 Build 172, Smart License type BASE, compliant=false).** A fresh,
unregistered FTDv still accepts AES / AES-GCM IKEv2 policy and IPsec proposal objects, but flags them
`cryptoRestricted: true`. A custom DES IKEv2 policy is rejected ("The following encryption algorithms are not
supported in IKEv2 policies when strong encryption is enabled: DES"); the built-in DES-SHA-SHA policy is
unrestricted. After deploy, a live route-based IKEv2 tunnel using AES-GCM-256 / SHA384 / DH20 IKE and ESP
AES-GCM-256 to a Catalyst 8000V came up and carried bidirectional ICMP; `cryptoRestricted` did not block this
eval deployment (diagnostic CLI `show vpn-sessiondb l2l` showed IKEv2 IPsec AES-GCM-256; device VPN capacity
250). FDM may report VTI `linkState` DOWN while the CLI shows the Tunnel interface up/up. Registering the
device with Smart Licensing and enabling *Export-Controlled Features* is still the supported production path;
the renderer prints the licence pre-check for every Cisco FTD output.

Live FDM 7.4 API notes baked into the renderer: VTI type is `virtualtunnelinterface` (`vtiinterface` is rejected);
VTI names must be lowercase; VTI IPv4 needs `type` `interfaceipv4` / `haipv4address` and a dotted netmask;
`ikev2AuthMethod` is `PRE_SHARED_KEY`; include `ikev2Policies` on the connection profile; GCM IPsec integrity is
`NULL`; static routes need `ipType` `IPv4`. Deploy is global and will also push any other pending changes on the
device.

Naming conventions the tool applies: FortiGate phase1 and phase2 names are identical and
interface-name-safe (15 characters or fewer, because the phase1 name becomes the tunnel interface name).
Palo objects share a stem (`<stem>-IKE-GW`, `<stem>-IKE-CP`, `<stem>-IPSEC-CP`, `<stem>-TUN`).

## 4. Field list for the form

Shared panel

- Tunnel name stem; description; ticket/change reference (free text, printed in comments only).
- Mode: route-based (default) or policy-based; IKE version (default IKEv2; IKEv1 only under Legacy).
- Crypto profile: Best practice / FIPS aligned / Legacy interop; per-field overrides (greyed out and
  explained when the profile or the device capability table forbids them).
- Authentication: PSK (generate in-browser, show once, copy button; never stored) or certificate
  (CA name, local cert name, peer ID matching).
- Lifetimes (defaults from the profile), DPD mode and interval, NAT-T (auto-on when either side is behind NAT), MTU/MSS clamp.
- Overlay: tunnel interface subnet (/30 default, RFC 1918 transit, checked against both sides' existing prefixes).
- Traffic selectors (route-based: `0.0.0.0/0` both ways with an explanation; policy-based: list of local/remote pairs).
- Routing: static (list of prefixes each side reaches through the tunnel) **or** BGP (section 6).
- Security policy: zones/interfaces, services (ICMP only / specific / any), logging on.

Per-side panels (A and B; same layout, relabelled by vendor)

- Vendor, model, OS version (drives the capability table and command syntax).
- Underlay: outside interface, outside IP (or "behind NAT" with public IP), next hop, VR/VDOM/vsys/VRF.
- Names: tunnel interface, zone (Palo), policy names, address objects.
- Local ID / peer ID type and value (IP, FQDN, email, DN).
- Local subnets behind this side (feeds the other side's routes/selectors).
- BGP: local AS, router ID, advertised networks, timers, BFD, MD5/TCP-AO key placeholder.
- FIPS-only: confirm "device is in FIPS/CC mode" (the tool warns that PSK length and algorithm sets differ).

Validation (all offline): CIDR parsing and overlap checks between sides and against imported
interfaces; reserved-range warnings; "management network guard" (user-defined prefixes the tool
refuses to use or route, e.g. the in-band management subnet); name length and character checks;
PSK length (at least 14 characters in FIPS profile; the tool generates 32+).

## 5. Crypto profiles

### 5.1 Best practice (default)

| Item | FortiGate value | Palo Alto value | Rationale |
| --- | --- | --- | --- |
| IKE version | `ike-version 2` | IKEv2 only | IKEv2 is required for the strongest suites and for modern interop; RFC 8247. |
| IKE SA encryption / integrity | `aes256gcm-prfsha384` where available, else `aes256-sha384` | `aes-256-gcm` with `non-auth` (hash is auto-selected), else `aes-256-cbc` + `sha384` | AEAD where both ends support it. |
| IKE DH | `dhgrp 20` (ECP-384); 19 as fallback; `14`/`15`/`16` for FFC-only peers | `group20`; `group19`, `group14`+ fallbacks | Groups 1, 2, 5 are SHOULD NOT / MUST NOT (RFC 8247). Curve25519/448 (groups 31/32) are not offered by PAN-OS and are not FIPS-approved key agreement in SP 800-56A r3. |
| ESP encryption / integrity | `aes256gcm` (integrity implicit) | `aes-256-gcm`, authentication `none` | AEAD, hardware offload friendly. |
| PFS | enable, same group as IKE (`dhgrp 20`) | IPsec Crypto profile DH group `group20` | NIST SP 800-77r1: PFS group same or stronger. |
| Lifetimes | IKE `keylife 28800`, ESP `keylifeseconds 3600` | IKE 8 h, IPsec 1 h | Matches PAN defaults and keeps rekey frequent. |
| DPD | `on-idle` (route-based), 10 s interval, 3 retries | Liveness check enabled | Fast failover without constant chatter. |
| Anti-replay | `replay enable` | on (default) | |
| Auth | PSK of 32+ random characters, or ECDSA P-384 certificates | same | |
| NAT-T | off on a direct link, on if either side is behind NAT | same | |

### 5.2 FIPS 140-3 aligned

This profile limits the tunnel to algorithms that are approved for use in FIPS 140-3 validated modules
(SP 800-77r1 Table 1 "Recommended", SP 800-56A r3 key establishment, FIPS 180-4/198-1, SP 800-38).
It does **not** make a device FIPS compliant; each device must also run in its validated FIPS/CC mode
(section 5.3). The tool prints that warning at the top of the output.

| Item | Value | Notes |
| --- | --- | --- |
| IKE version | IKEv2 only | |
| IKE SA encryption | AES-256-GCM (AEAD) or AES-256-CBC (AES-128 allowed by FIPS but removed from FortiOS 7.4.4+ FIPS mode) | |
| IKE integrity / PRF | HMAC-SHA-384 (SHA-256 / SHA-512 permitted); **no SHA-1, no MD5** | |
| DH groups | 14 (2048-bit MODP), 15, 16, 19 (P-256), 20 (P-384), 21 (P-521 on FortiGate; not on the PAN-OS FIPS-CC list). FortiGate also allows 27-32 in FIPS mode. **Never 1, 2, 5, 22-24**. | Default to 20. |
| ESP | AES-256-GCM, or AES-256-CBC with HMAC-SHA-384/512 | FortiOS FIPS-CC enforces "IKE SA strength >= child SA strength" (NDcPP FCS_IPSEC_EXT.1.12), so never mix AES-128 and AES-256 across phases. |
| PFS | required, group >= IKE group strength | |
| Lifetimes | IKE <= 24 h (default 8 h), ESP <= 8 h (default 1 h) | SP 800-77r1. |
| Authentication | ECDSA P-384 / RSA >= 3072 certificates preferred; PSK allowed with >= 14 characters (FortiOS 7.6.1+ FIPS requires it) | The tool generates 32+ characters. |
| Validation warnings | Print: "enable FIPS-CC mode on both devices first", "FortiGate must have VPNs removed before enabling FIPS-CC mode", "PAN-OS FIPS-CC mode is entered in maintenance mode and resets the configuration" | See 5.3. |

### 5.3 What each vendor needs in FIPS mode

- **PAN-OS 11.1 FIPS-CC mode**: IKE/IPsec limited to AES-CBC/CTR 128/192/256, AES-GCM 128/256, AES-CCM 128,
  HMAC-SHA-1/256/384/512 (SHA-1 listed but not recommended), FFC and ECC key establishment per
  SP 800-56A r3 (DH 14/15/16, 19/20 on the FIPS-CC list); IKE certs ECDSA P-256/P-384, RSA >= 2048.
  FIPS-CC mode is entered from maintenance mode and factory-resets the device, so it is a deliberate
  deployment step, never a toggle the tool can print as "just run this".
- **FortiOS 7.4 FIPS-CC mode**: phase 1 proposals AES-256 only (CBC or GCM with PRF-SHA256/384/512), phase 2
  `aes256-sha256/384/512` or `aes256gcm` from 7.4.4 on; DH 14-21 and 27-32 (1, 2, 5 removed in the 140-3 firmware);
  default DH 19. Enabling FIPS-CC requires removing existing VPN configuration first on some platforms.
  Phase 1 and phase 2 strengths must not be mixed (child must not exceed IKE SA).
- **Cisco IOS-XE** (planned): `fips mode` platform behaviour differs by train; the capability table carries it.

### 5.4 Capability tables (why the model needs them)

The lab FortiGate 61E (FortiOS 7.4.9, "Security Level: High", `strong-crypto enable`) exposes only these
IKE SA proposals in its REST schema: `aes256-sha256`, `aes256-sha384`, `aes256-sha512`; the CLI refuses
`aes256gcm-prfsha384` for phase 1. Phase 2 does offer `aes256gcm`. DH groups offered: 1, 2, 5, 14-21, 27-32.
So "AES-256-GCM everywhere" is impossible on that unit and the Best practice profile must degrade to
`aes256-sha384` for the IKE SA while keeping `aes256gcm` for ESP. The renderer reads the capability table
and prints a warning that explains the downgrade rather than printing a command the box rejects.

### 5.5 Sources

- NIST SP 800-77 Rev. 1, *Guide to IPsec VPNs* (Table 1: approved IKE/IPsec algorithms, DH 14-21, lifetimes): https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-77r1.pdf
- NIST SP 800-56A Rev. 3 (FFC/ECC key establishment) and FIPS 140-3: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.140-3.pdf
- RFC 8247, *Algorithm Implementation Requirements and Usage Guidance for IKEv2*: https://www.rfc-editor.org/rfc/rfc8247.html
- Palo Alto Networks, PAN-OS 11.1 cipher suites in FIPS-CC mode: https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-fips-cc
- Palo Alto Networks, PAN-OS 11.1 IKE and IPsec cipher suites (normal mode): https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-ike-web-certs and `.../cipher-suites-supported-in-pan-os-11-1-ipsec`
- Palo Alto Networks, Define IKE / IPsec Crypto Profiles (GCM needs hash `non-auth`; GCM-256 pairs with group20, GCM-128 with group19): https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles/define-ike-crypto-profiles
- Fortinet Community, IPsec phase 1/2 strength rules in FIPS-CC mode (NDcPP FCS_IPSEC_EXT.1.12; AES-128 removed from 7.4.4 FIPS): https://community.fortinet.com/fortigate-3/technical-tip-ipsec-phase1-and-phase2-encryption-strength-requirements-when-fortigate-is-in-fips-cc-mode-224884
- Fortinet Community, DH groups 1, 2, 5 removed in FIPS 140-3 firmware; PSK >= 14 characters from 7.6.1: https://community.fortinet.com/fortigate-3/technical-tip-fortigate-fips-cc-mode-no-longer-supports-dh-groups-1-2-or-5-for-ipsec-causes-iked-signal-6-crashes-after-upgrade-expected-behavior-for-fortios-v7-2-and-later-222016
- Fortinet FortiOS 7.4 admin guide, FIPS cipher mode lists (DH 14-21 and 27-32; default 19): https://docs.fortinet.com/document/fortigate/7.4.10/administration-guide/195210

Open item for review: confirm the exact CMVP certificate numbers per model before the tool names
any device "validated"; the tool will only say "algorithm set aligned with FIPS 140-3".

## 6. Routing model

### 6.1 Static (first)

- Route-based tunnels only for the first release. Each side gets a `/30` overlay (e.g. `10.255.1.0/30`:
  A `.1`, B `.2`). Overlay addressing is optional for pure static routing but we always allocate it
  so BGP and monitoring can be switched on later without re-keying.
- Per side, the tool prints: tunnel interface IP, static routes for the other side's prefixes (next hop = the
  other side's overlay IP, or the tunnel interface alone on FortiGate), security policies in both directions,
  and a **blackhole/floating route** option for fail-closed behaviour.
- Guard rails: never emit a default route through the tunnel unless the user ticks "full tunnel"; disable
  FortiGate `add-route` on phase 1 when selectors are `0.0.0.0/0` (otherwise a `0.0.0.0/0` selector can
  install a default route via the tunnel); refuse any prefix inside the user's "protected management prefixes".

### 6.2 BGP over the tunnel (designed in now, rendered in release 2)

Model fields: `asA`, `asB` (private 64512-65534 or 4-byte 4200000000+), `routerIdA/B` (default: loopback or overlay IP),
`peer = overlay IP of the other side`, `update-source = tunnel interface IP`, advertised networks (explicit list,
no redistribution by default), inbound/outbound prefix filters (default: accept only the declared remote prefixes),
timers (keepalive 10 / hold 30 default for tunnels), BFD (optional), `ebgp-multihop` not required because peers are
on the same overlay /30, authentication (TCP MD5 or TCP-AO key placeholder, never stored), max-prefix limit.

| Item | FortiGate | Palo Alto |
| --- | --- | --- |
| Enable | `config router bgp` `set as` `set router-id` | Network > Virtual Routers > BGP > Enable, Router ID, AS |
| Peer | `config neighbor` `edit <overlay ip>` `set remote-as` `set update-source <tunnel>` | BGP > Peer Group > Peer: address = overlay IP, remote AS, local address = tunnel interface IP |
| Networks | `config network` `set prefix` | Redistribution profile or export rule (network statements via redistribution rule from a static/connected source) |
| Filters | `prefix-list` + `route-map-in/out` | Import/Export rules with address-prefix match |
| Policy | firewall policy allowing BGP (tcp/179) tunnel <-> self; local-in policy if the tunnel zone is restricted | security rule allowing `bgp` application between tunnel zone and tunnel zone/self |
| Verify | `get router info bgp summary`, `get router info routing-table bgp` | `show routing protocol bgp summary`, `show routing route type bgp` |

The same model is used to render static routes or BGP, so switching the "Routing" radio button re-renders both
sides without retyping.

## 7. Backup import plan (optional, offline)

Behaviour

- A drop zone for **one or two** files: FortiGate `show full-configuration` text / GUI backup (`.conf`, text) and
  PAN-OS running-config XML (`.xml`, or a Panorama export / TSF-derived `running-config.xml`).
- Parsing is done with `FileReader` and a hand-written parser inside the page. No upload, no `fetch`, no
  persistence (nothing in `localStorage`, nothing in the URL). A visible banner states this, plus a
  "Clear loaded data" button that drops references and rebuilds the form.
- The parser keeps **only** structural facts and discards everything else, in particular it never reads or keeps:
  password hashes, `psksecret`/`pre-shared-key`, private keys, certificates, SNMP strings, admin accounts.
- Size cap (e.g. 50 MB) and a time-sliced parse so the page stays responsive.

Extracted fields

| From FortiGate | From PAN-OS |
| --- | --- |
| `system interface` (name, ip/mask, type, vdom, role, status, alias, allowaccess) | `network interface ethernet/loopback/vlan/tunnel` (ip, vsys/zone binding, layer3 units) |
| `system zone`, VDOM list, `vdom-mode` | `vsys` list, `zone` membership |
| `router static`, `router bgp` (AS, router-id, neighbors) | `virtual-router` static routes, BGP/OSPF on/off, router-id, AS |
| `vpn ipsec phase1-interface`/`phase2-interface` (names, remote-gw, proposals, DH, lifetimes, selectors; PSK excluded) | `network ike gateway`, `crypto-profiles`, `tunnel ipsec` (names, peers, profiles; keys excluded) |
| `firewall policy` rows that reference a tunnel interface | security rules that reference a tunnel zone |
| `system global` hostname, firmware (from the first line header) | `deviceconfig system` hostname, `sw-version` from header |

What the import changes in the form

1. Dropdowns for outside interface, tunnel interface name, zone, VR/VDOM/vsys become real choices.
2. **Overlap detector** against every imported prefix (and warns about management-subnet conflicts).
3. **Existing-tunnel detector**: warns if a tunnel to the same peer exists and offers "replace" (prints delete commands first) or "add new".
4. **Capability inference**: firmware string selects the capability table.
5. Name-collision check for every object the tool would create.

Test data: synthetic backups only (`docs/examples/`, generated by script). Real configs are used only on the lab
server or a local PC, never committed.

## 8. Lab validation summary

The tool's output was applied, from the tool's own CLI, GUI or API tabs, to real devices on 28-29 Nov 2026 (one
non-production lab; test networks only; PSKs substituted at apply time and never stored). This section is the published
summary; the private build log (discovery, addressing, rollback notes) is not part of the repository. Fixture names
(`tests/fixtures/lab-*.json`) still name each design; their addresses are documentation / RFC 1918 values. Sections 9-15 of
the build log are condensed here; later sections keep their numbers.

### 8.1 Lab-validated against

| Vendor | Platform and version |
| --- | --- |
| FortiGate | FortiGate 61E, FortiOS 7.4.9 |
| PAN-OS (standalone) | PA-440, PAN-OS 11.1.6-h40 |
| PAN-OS via Panorama | PA-VM managed by Panorama (template stack + device group push) |
| Cisco IOS XE | Catalyst 8000V, IOS XE 17.18.05 |
| MikroTik RouterOS | MikroTik CHR, RouterOS 7.24.7 |
| VyOS | VyOS rolling |
| pfSense | pfSense CE 2.9.2 |
| F5 BIG-IP | BIG-IP VE 17.1.2.2 (LTM + Routing Bundle) |
| Cisco FTD | FTDv 7.4.2 Build 172 under FDM, unregistered BASE (compliant=false): AES-GCM IKEv2/ESP tunnel to a C8000V came up after deploy despite cryptoRestricted=true |

### 8.2 Results per vendor pair

"ok" = both test networks ping across the tunnel (static) or the eBGP session is Established and the test networks ping with
the static routes removed (BGP). Generated from the same data as [TESTING.md](TESTING.md) (`docs/testing/lab-results.json`).

| Pair | Date | Static | BGP |
| --- | --- | --- | --- |
| FortiGate <-> PAN-OS (standalone) | 2026-11-28 | ok | ok |
| PAN-OS (standalone) <-> PAN-OS via Panorama | 2026-11-28 | ok | ok (session Established, routes learned; no ping via XML API) |
| PAN-OS (standalone) <-> Cisco IOS XE | 2026-11-28 | ok | ok |
| FortiGate <-> Cisco IOS XE | 2026-11-28 | ok | ok |
| FortiGate <-> PAN-OS via Panorama | 2026-11-28 | ok | ok |
| PAN-OS via Panorama <-> Cisco IOS XE | 2026-11-28 | ok | ok |
| FortiGate <-> MikroTik RouterOS | 2026-11-28 | ok | ok |
| PAN-OS (standalone) <-> MikroTik RouterOS | 2026-11-28 | ok | ok |
| PAN-OS via Panorama <-> MikroTik RouterOS | 2026-11-28 | ok | ok |
| Cisco IOS XE <-> MikroTik RouterOS | 2026-11-28 | ok | ok |
| FortiGate <-> VyOS | 2026-11-28 | ok | ok |
| PAN-OS (standalone) <-> VyOS | 2026-11-28 | ok | ok |
| PAN-OS via Panorama <-> VyOS | 2026-11-28 | ok | ok |
| Cisco IOS XE <-> VyOS | 2026-11-28 | ok | ok |
| MikroTik RouterOS <-> VyOS | 2026-11-28 | ok | ok |
| FortiGate <-> pfSense | 2026-11-28 | ok | ok (FRR needs a permit-all route map In/Out) |
| PAN-OS (standalone) <-> pfSense | 2026-11-28 | ok | ok (FRR needs a permit-all route map In/Out) |
| PAN-OS via Panorama <-> pfSense | 2026-11-28 | ok | ok (FRR needs a permit-all route map In/Out) |
| Cisco IOS XE <-> pfSense | 2026-11-28 | ok | ok (FRR needs a permit-all route map In/Out) |
| MikroTik RouterOS <-> pfSense | 2026-11-29 | ok (four tunnel-mode Phase 2s; pings both ways including CHR-originated) | ok (eBGP on the tunnel addresses) |
| VyOS <-> pfSense | 2026-11-28 | ok | ok (FRR needs a permit-all route map In/Out) |
| F5 BIG-IP <-> FortiGate | 2026-11-29 | ok | ok |
| F5 BIG-IP <-> PAN-OS (standalone) | 2026-11-29 | ok | ok |
| F5 BIG-IP <-> PAN-OS via Panorama | 2026-11-29 | ok (Panorama push) | ok (Panorama push) |
| F5 BIG-IP <-> Cisco IOS XE | 2026-11-29 | ok | ok |
| F5 BIG-IP <-> MikroTik RouterOS | 2026-11-29 | FAIL (NAT-T off, BIG-IP passive: IKE and four child SAs install, but IKE still lands on UDP 4500 and data-plane pings fail both ways) | not verified (static failed) |
| F5 BIG-IP <-> VyOS | 2026-11-29 | ok | ok |
| F5 BIG-IP <-> pfSense | 2026-11-29 | ok | ok (FRR neighbor) |
| Cisco IOS XE <-> Cisco FTD | 2026-11-29 | ok (eval BASE: AES-GCM-256 IKEv2/ESP came up and carried bidirectional ICMP despite cryptoRestricted=true; objects deleted and cleanup deploy completed) | not verified (FDM eval accepted BGP objects and a deploy; IKE/session did not come up on the BGP test tunnel) |

### 8.3 Generated output vs what the devices needed (first live run)

| Item | Tool output before the live run | What the device needed | Fix in the tool |
| --- | --- | --- | --- |
| PAN-OS XML API static route | one `set` call per leaf (destination, interface, next hop) | the first call (destination only) passed the API but failed the commit validation (`static-route ... is missing 'destination'` / need interface or next hop); the whole commit failed | `panApiCalls` groups every object into one `set` call (FIPS side: 13 calls instead of 54) |
| FortiOS `set psksecret` over SSH | `set psksecret <PSK>` | FortiOS 7.4.9 asks `Please enter psksecret again:`; a scripted/pasted session cannot answer it and the phase 1 is never saved | FortiOS REST bodies added to the API tab (phase 1 is created with the PSK in one POST, which is how the lab tunnel was built); note in the output and Help |
| PSK placeholder in XML | `<PSK>` appears as `&lt;PSK&gt;` inside the XML element | substitution scripts must replace the escaped form | documented; the in-page opt-in PSK is XML-escaped by the renderer |
| Strong-crypto FortiGate | best practice asks for AES-256-GCM IKE | 61E refuses GCM in phase 1 | capability `fortigate-74-strong` degrades IKE to AES-256-CBC/SHA-384 on both ends (worked as generated) |
| Panorama | template objects, DG rules, vsys import, commit-all | as generated; Panorama commit was done as a *partial* commit (admin + template + DG) because Panorama showed an unrelated pending flag | no change needed in config; USAGE recommends partial commits on shared Panoramas |
| Everything else (loopbacks, ping-only management profiles, zones, crypto profiles, gateways, tunnels, Forti policies enabled, blackhole routes) | | worked exactly as generated | - |

Also found on the first run: FortiOS ignores IKE for a route-based tunnel until an *enabled* firewall policy uses the tunnel
interface (the peer logs "peer SA proposal not match local policy"); PAN-OS loopback and tunnel interfaces drop pings to themselves
without an interface management profile; PAN-OS loopbacks take a /32; PAN-OS IKEv2 with a GCM IKE crypto profile needs hash
`non-auth`; Catalyst 8000V has no `crypto ikev2` / `crypto ipsec` commands until `license boot level network-essentials addon
dna-essentials`, `write memory` and a reload; Cisco FTD in evaluation mode flags AES/AES-GCM policies cryptoRestricted=true (a live AES-GCM tunnel still came up in the lab). Each is a pre-check.

### 8.4 Generated output vs what the devices needed (full mesh, BGP)

| Item | Tool output before the live run | What the device needed | Fix in the tool |
| --- | --- | --- | --- |
| IOS XE second tunnel from one address | a new IKEv2 policy per tunnel | IOS XE matches ONE IKEv2 policy per local address (first match wins); the second tunnel stayed in negotiation | `ikePolicy` option adds the proposal to the existing policy; pre-check info `ios-policy` |
| FortiOS REST loopback | POST with `status up` | the loopback came up admin-down | POST without status, then PUT `status up` |
| FortiOS second phase 1 to the same peer | new phase 1 | refused: "remote gateway is a duplicate of another IPsec gateway entry" | `existingTunnel` flag (routing only) and pre-checks `forti-dup-gw`, `forti-dup-gw-import` |
| FortiOS REST BGP | one `PUT router/bgp` with neighbor and network arrays | the arrays replace earlier entries (a second BGP tunnel would drop the first) | `PUT` only sets AS and router-id; `POST router/bgp/neighbor` and `router/bgp/network` add entries one by one; `bgpRouterId` override |
| FortiOS `diagnose vpn ike gateway list` | not used by the tool | prints IKE session keys | never run it in logs; use the Verify tab commands |
| RouterOS GCM proposal | `auth-algorithms=null` | "AEAD already provides authentication"; an empty list is needed | `auth-algorithms=""` for GCM |
| RouterOS initiating IKE | route via the peer's tunnel address on an empty bridge | a router cannot ARP there, so the policy never fires and RouterOS never starts IKE (only peers that start themselves came up) | tunnel address as /32 on the bridge, routes use the peer's underlay address as gateway |
| VyOS static route | `next-hop X description ...` | not a valid node | removed |
| PAN-OS gateway for a RouterOS peer | NAT-T off, no passive mode, no proxy IDs | NAT-T on, passive mode on, one proxy ID per RouterOS policy pair | `rosPeer` in the PAN renderer, `effPids`, pre-check `ros-pan` |
| pfSense FRR BGP | neighbor and networks only | permit-all route map In/Out, Null routes for the networks, static routes removed | FRR GUI step text, pre-check `pf-ros` |
| Peers narrowing selectors | RouterOS sends source-specific selectors against 0.0.0.0/0 peers | IOS XE VTI, PAN-OS (where IKE worked) and VyOS VTI accept the narrower proposal; see 15.6 for the FortiGate/`level` case | documented in `ros-selectors` |

| Finding | Detail | Tool change |
| --- | --- | --- |
| RouterOS 7.20+ BGP | `router-id` is not a parameter of a BGP template or connection ("bad parameter router-id"); the AS and router ID live in `/routing bgp instance`. A connection added before its instance is recreated is left without a listener | instance `ITM-BGP` (added only when missing), connection with `instance=ITM-BGP` |
| RouterOS eBGP over /32 tunnel addresses | "EBGP peer is not on a shared network and multihop is not configured" | `multihop=yes` |
| RouterOS IPsec policy level | with `level=require` all policies of a peer share one child SA; a FortiGate then drops source 10.255.x.2 traffic that arrives on the SA negotiated for another selector ("anti-spoof check failed") | `level=unique` and explicit destination selectors (peer tunnel address and peer networks), never 0.0.0.0/0 |
| 4-byte AS | PAN-OS commit rejects AS 65602 | all AS numbers 16-bit, pre-check `bgp-as-2byte` |
| pfSense CE 2.9.2 | the lab account had no root shell, so `pfSsh.php` and config.xml writes were refused; the live tunnels were built through the web GUI (form posts) following the generated GUI steps. The CLI tab's pfSsh.php script has therefore not been run live | GUI steps are the primary output; the CLI tab says so |
| pfSense GCM | ESP and IKE GCM key length is the ICV length (128), "aes256gcm256" is not recognised and the connection is not loaded | key length 128 for GCM |
| pfSense IDs | the P2 `ikeid` must equal the actual P1 ikeid (sequential); the VTI is named `ipsec<reqid>` and the name changes if Phase 2 is edited and saved; the OPT interface needs a static IPv4 (the VTI address) before a gateway can be created | GUI steps tell the order and to match the VTI by its description |
| pfSense packages | root cause of "package servers unreachable": the wizard left `/usr/local/etc/pkg/repos/pfSense.conf` as a dangling symlink to a repo file that was never generated, so `pkg update` reported "No repositories are enabled". DNS, the default route and the netgate mirrors (SRV records) were fine | fix without root shell: System > Update > Update Settings > Save (regenerates the repo files), then Package Manager > install `pfSense-pkg-frr` |
| pfSense FRR | FRR 10 shows `(Policy)` for every eBGP neighbor until a policy exists: add a permit-all route map and select it In and Out on each neighbor. The package's Raw Config tab replaces the whole generated `frr.conf` (a one-line raw config removed all neighbors); advertised networks need a local route (Global Settings > Null routes); kernel static routes win over BGP and were deleted | GUI steps updated |
| CHR <-> PAN-OS (root causes) | (a) the PAN gateway had NAT-T off, so the CHR floated IKE_AUTH to UDP/4500 and the PAN silently ignored it; (b) two initiators raced (INITIAL_CONTACT deletes SAs) until the PAN gateway was set to passive mode; (c) the CHR creates one child SA per policy and a route-based PAN tunnel without proxy IDs keeps one SA, replaces the others and tears the IKE SA down in a loop | PAN gateway: NAT-T on + passive mode; one proxy ID per CHR policy pair (`effPids`); pre-check `ros-pan` |
| CHR <-> pfSense (VTI) | a pfSense VTI sends every packet on its most recently installed child SA; a `level=unique` RouterOS policy drops replies that arrive on the SA of another policy | the pfSense renderer emits one tunnel-mode Phase 2 per selector pair (no VTI), places the tunnel address as a /32 localhost IP alias, and uses eBGP on the tunnel addresses with `ebgp-multihop` / `disable-connected-check`. Live: four child SAs, pings both ways including CHR-originated, BGP Established. Pre-check `pf-ros` is info. |
| VyOS VTI after DPD/IKE restart | IKE/ESP can be up while the VTI stays administratively down, black-holing tunnel traffic | generated VyOS output includes a 1-minute `system task-scheduler` job `ITM-up-<vti>` that runs `/bin/ip link set dev <vti> up`. Live: an admin-down VTI was brought back within one cron interval and pings recovered. |

PAN-OS refuses 4-byte AS numbers in this setup ("Peer-AS number does not fit in 2-byte AS format"); pre-check `bgp-as-2byte`.

### 8.5 Security notes

- The app never stores pre-shared keys; generated commands use a placeholder or a key held in memory only.
- Backups uploaded to the app are parsed in the browser and never leave it (strict CSP: no network).
- No customer data and no real device configs in this repository (`.gitignore` blocks `*.conf`, keys and backups).
- CI (GitHub Actions) blocks secret-like files and patterns, runs the tests and checks the built page is current.

### 8.6 Generated output vs what the devices needed (IKEv1, CIS, FTD BGP follow-on)

Live-tested on 29 Nov 2026 on temporary tunnels that were torn down afterward. Pair results are in 8.2 and [TESTING.md](TESTING.md).

| Item | Tool output / assumption | What the device needed | Fix or note |
| --- | --- | --- | --- |
| IKEv1 IKE cipher | Best practice IKE AES-GCM | IKEv1 cannot use AES-GCM for IKE (RFC 5282); the tool already degrades IKE to AES-256-CBC | Live: FortiGate, PAN-OS standalone, PAN-OS via Panorama, pfSense and VyOS brought up IKEv1 AES-256-CBC/SHA-384/DH20 IKE with ESP AES-GCM/PFS20 and passed pings both ways |
| CIS on FortiGate | Generated CIS L2 includes global password-policy / strong-crypto | Those globals must not be applied on a shared lab/production box | Live CIS L2 was policy-scoped only (existing Forti UTM profiles on the test policies). Do not apply the global CIS items |
| CIS on PAN-OS | CIS L2 includes PPK | PPK is IKEv2-only | The IKEv1 test used CIS L1. CIS L2 PPK was not applied |
| CIS on pfSense | A CIS tab is rendered | Items are unmapped | Recorded; no CIS commands were applied |
| PAN-OS zones, VR, management profile | Renderer defaults: zone `trust`, virtual router `default`, management profile `ITM-PING` | A given device may use different zone / VR / management-profile names. A standalone PAN `trust` zone may be virtual-wire | Substitute the device's zone, VR and management-profile names at apply time |
| PAN-OS XML members | A `set` of a virtual-router, zone or vsys-import interface list | Replacing the whole member list would drop existing interfaces | Use additive member xpaths (one member at a time). The renderer still emits a full list; apply only the new members |
| pfSense IKE interface | Sample/output may name an OPT / VTI interface | IKE and ESP rules belong on the actual IKE-facing underlay interface; an existing VTI OPT is the wrong place | Substitute the underlay interface at apply time. Interface descriptions must not contain a dash |
| IOS XE BGP | Generated BGP may include `router bgp` / `bgp router-id` for a local AS | An existing IOS XE BGP process must not be replaced; `no router bgp` in rollback would destroy it | Add only the new neighbor and network. Never change the process AS or router-id, and never emit `no router bgp` for an existing process |
| FTD FDM BGP schema | `bgpipv4addressfamily` / `bgpipv4neighbor` / `ipAddress` | FDM 7.4 eval: `afipv4`, `neighboripv4`, `ipv4Address` | Renderer updated. FDM accepted the corrected body and auto-created `BGPGeneralSettings`. Deploy succeeded. IKE/session on that test tunnel did not come up, so the BGP session was not verified |
| VyOS VTI immediately after commit | VTI may stay admin-down until the generated 1-minute `ITM-up-<vti>` job | Same as 8.4; bringing the VTI up with `ip link set dev <vti> up` recovers traffic immediately | Already documented; confirmed again on the pfSense IKEv1 test |

## 16. Phase 4: more on-prem vendors, Palo Alto management modes, testing matrix (28-29 Nov 2026)

Simulated only; no lab device was changed in this phase.

### 16.1 Structure

- `src/vendors.js` adds Juniper SRX, Cisco ASA / ASAv, the full Cisco FTD renderer (FDM + FMC), Check Point, Sophos, SonicWall,
  Forcepoint and Barracuda. `src/panmgmt.js` adds the Palo Alto management modes (standalone / Panorama / Strata Cloud Manager).
  Both register through `ITM.registerVendor({ renderers, caps, defaultCaps, terms, vendors, placeholders, check, policyBased })`, so
  core.js only gained the registry, a render dispatch, a pre-check hook and a few exports. The UI reads vendors, placeholders and
  terms from the registry.
- Capability tables carry `interop` data (lifetime ranges, selector style, BGP support) for the pairwise model.
- Every new GUI step is tagged with its section (`[Interface] [IKE] [IPsec] [Static routes] [BGP] [Security policy] [NAT exemption] [Verify]`).
- Details, limits and sources per vendor: [VENDORS.md](VENDORS.md).

### 16.2 Testing

- [TESTING.md](TESTING.md) lists every on-prem and cloud pair as Lab-tested (from section 8, with date and versions), Simulated only, or
  Not supported. It is generated by `tools/testing-matrix.mjs` from `docs/testing/lab-results.json` and `docs/testing/sim-results.json`;
  CI fails if it is stale.
- `tools/interop.mjs` negotiates each pair (encryption, PRF/integrity, DH, lifetimes, ID type, selectors, static/BGP);
  `tests/interop.test.mjs` renders every on-prem pair in both profiles and both routing modes and checks the pre-checks and the
  effective crypto against the model, and parses the JSON/XML API bodies and the smc-python script.
- `tools/sim/run-sim.mjs` brings up every distinct parameter set with two strongSwan 6.0.1 instances in network namespaces
  (XFRM interfaces for route-based ends, narrowed selectors for crypto-map ASA pairs) and eBGP between two FRR 10.3 instances;
  all 13 runs passed on 29 Nov 2026.

### 16.3 Findings while building

| Finding | Tool change |
| --- | --- |
| Check Point, Sophos, SonicWall, Oracle Cloud, IBM Cloud, Zscaler and Prisma Access have no AES-GCM in IKE (phase 1) | capability tables say so; best practice steps down to AES-256-CBC + SHA-384 and notes it |
| A crypto-map ASA has no tunnel address, so no BGP; its peer must mirror the selectors | `asa-bgp-policy` error; selector mirror check extended to every policy-based vendor; TESTING.md marks route-only peers Not supported |
| Panorama may manage a later patch of the same release train from PAN-OS 10.2.7 | `pano-version` is a warning in that case, an error otherwise |
| Zscaler: SHA-384/512 in phase 1 only with DH 14 | interop model uses SHA-256 PRF with DH 20 for Zscaler |
| Sophos XML API body carried a raw `<PSK>` inside an element | value is XML-escaped (CI now parses every XML body) |

## 17. Cloud and SASE peers (29 Nov 2026)

Side B can be a managed cloud or SASE IPsec endpoint instead of a device: AWS Site-to-Site VPN (virtual private gateway or
transit gateway), Azure VPN Gateway (active-standby or active-active), Google Cloud HA VPN (Classic VPN as a static note),
Oracle Cloud Site-to-Site VPN v2, IBM Cloud VPC VPN (route- and policy-based), Zscaler ZIA (internet forwarding, static only)
and Palo Alto Prisma Access (Remote Network or Service Connection; Strata Cloud Manager, legacy Panorama plugin notes).
Provider facts, profile compatibility, sources and the verification approach are in [CLOUD.md](CLOUD.md) (generated).

### 17.1 Design

- `src/cloud.js` registers after the vendor modules. A cloud design is expanded into one two-sided model per cloud tunnel; the
  on-prem vendor's own renderer runs for each, and the redundancy pieces are added once: floating static routes (distance 20)
  for active-standby static, BGP multipath for ECMP, one loopback BGP source for Azure active-active, ZIA steering (ZEN host
  routes via the WAN, 0.0.0.0/1 + 128.0.0.0/1 into the primary tunnel), MTU/MSS. FortiGate, PAN-OS/Panorama, IOS XE, VyOS,
  pfSense, RouterOS and FTD get vendor syntax for these; Junos, ASA, Check Point, Sophos, SonicWall, Forcepoint, Barracuda and SCM
  get the same design as vendor-neutral steps (their tunnel/IKE/IPsec/BGP/policy output is still their own renderer's).
- The cloud side has Native CLI (aws, az, gcloud, oci, ibmcloud; ZIA and SCM API calls), Console GUI steps and Terraform
  (aws, azurerm, google, oci, ibm, zia, scm providers). Terraform encodes the selected profile's crypto; the PSK is a
  sensitive variable.
- Each side has a vendor-based name and an optional site name; site names drive the object-name stem (the `ITM-` prefix is
  optional). Switching a side's vendor clears that vendor's fields and restores them if you switch back. FIPS notes list only
  the vendors in the design.
- AWS configuration downloads (Generic, FortiGate, PAN-OS, Cisco IOS) import in the browser; PSKs stay in memory, masked, and
  reach the output only after the opt-in. The AWS CLI tab adds `aws ec2 modify-vpn-tunnel-options` to move AWS off its download
  defaults (AES-128/SHA-1/DH 2). Other providers' downloads are documented, not parsed.

### 17.2 Not supported / not present

- **DigitalOcean**: not supported. It has no managed site-to-site IPsec gateway; run a VPN appliance on a Droplet (VyOS,
  pfSense, a strongSwan host) and use that vendor here.
- **CIS benchmark profiles (L1/L2)**: added in section 18.
- **Excel export**: added in section 18.
- **Live cloud testing**: none (no accounts, no spending). Verification is golden/coverage/UI tests, `terraform validate`
  and a namespace simulation (CLOUD.md, "How it was verified").

### 17.3 Findings while building

| Finding | Tool change |
| --- | --- |
| Azure APIPA BGP addresses must sit in 169.254.21.0-169.254.22.255, which is not a single CIDR | inside-range checks accept `a-b` ranges |
| azurerm v4 renamed `enable_bgp` to `bgp_enabled`; the zia provider's VPN credential argument is `vpn_id` | Terraform fixed; `npm run tf:check` runs fmt/validate on 42 cases |
| AWS Generic downloads use two spaces before ASNs and hex connection IDs | importer regexes tolerate both; a FortiGate backup is no longer mistaken for an AWS file |
| GCP HA VPN is BGP-only, Classic VPN static | routing pre-check depends on the variant |
| ZIA's 0.0.0.0/1 + 128.0.0.0/1 routes tripped the overlap checks | those checks skip the split default for internet-forwarding peers |
| Side tab titles repeated the vendor ("Palo Alto PAN-OS (PAN-OS)") when a side had no name | title tidied when the name is the vendor label |

## 18. CIS alignment, per-side backup upload, Excel export, Zscaler PFS (29 Nov 2026)

- **CIS Level 1 / Level 2** is an option of the Best practice profile (FIPS 140-3 aligned stays its own standard). The CIS FortiGate
  7.4.x, Palo Alto Firewall 11 and Cisco IOS XE 17.x benchmarks have no IPsec algorithm items, so the crypto does not change; a
  CIS tab per side maps the items that touch the tunnel, with level, status, commands and a citation. Details and sources:
  [CIS.md](CIS.md) (generated).
- **AES-GCM vs AES-CBC + SHA-2**: GCM for ESP (RFC 8221 MUST, SP 800-77r1 AEAD); for IKE, GCM when both ends support it, else
  AES-256-CBC + SHA-384 (RFC 8247: AES-CBC MUST, AES-GCM SHOULD). This is what the tool already did; it is now stated and cited in
  the UI, the CIS tab, the workbook and CIS.md.
- **Backup upload per side**: the single drop zone is now one box per side. Each box shows what file to export from that side's vendor
  and how, and whether the tool parses it (FortiGate .conf, PAN-OS / Panorama XML, AWS VPN downloads); a file that does not match the
  side's vendor is flagged.
- **Excel export**: `src/xlsx.js` writes an .xlsx (stored ZIP + SpreadsheetML, inline strings, no library): Summary with version,
  build and generation date, parameters and effective crypto; Pre-checks; per side CLI, GUI, Terraform and CIS. PSK only with its own
  opt-in; known secrets are replaced otherwise.
- **Zscaler PFS**: kept on. Zscaler supports PFS on or off and recommends off without a stated security reason; the tool keeps PFS
  (both profiles call for it, ESP rekeys every 8 h) and says so in a pre-check and CLOUD.md.

## 19. Ubiquiti: UniFi Gateway and EdgeRouter (29 Nov 2026)

Simulated only. No UniFi gateway or EdgeRouter was tested live.

### 19.1 Structure

- `src/ubiquiti.js` registers two vendors through `ITM.registerVendor`: `unifi` (UniFi Gateway: UDM / UDM-Pro / UDM-SE, UXG, UCG,
  UniFi Network 8.x / 9.x) and `edgerouter` (EdgeOS). Cloud-peer extras for both are the existing vendor-neutral written steps
  (they are not in the hand-written `CORE_ONPREM` list).
- UniFi output is GUI-first (Settings > VPN > Site-to-Site VPN, Manual IPsec, route-based VTI or policy-based). Static routes are
  entered as Remote Networks or under Settings > Policy Table / Routing. BGP is an FRR `.conf` uploaded at Settings > Routing > BGP.
  The CLI tab holds the values and the FRR file; there is no IPsec configuration CLI.
- EdgeRouter output is `set vpn ipsec ike-group / esp-group / site-to-site peer`, `interfaces vti vtiN`, static `interface-route`s
  and classic `set protocols bgp <asn>` BGP, plus Config Tree / GUI steps.
- UniFi Network backups (`.unf`) are encrypted: the upload box gives export guidance only and does not parse them. EdgeOS
  `show configuration commands` is also guidance only.
- CIS: no official CIS benchmark (cisecurity.org, 29 Nov 2026); both vendors are in `CIS_NONE`. FIPS: no FIPS mode; `fips-no-mode`
  when the FIPS profile is selected.

### 19.2 Findings

| Finding | Tool change |
| --- | --- |
| The UniFi Site-to-Site VPN UI offers AES-128 and AES-256 (CBC), not AES-GCM. Community workarounds edit `/etc/ipsec.d` and are overwritten by the controller | `unifi-network` capability table is AES-CBC only for IKE and ESP; best practice and FIPS step down and say so |
| UniFi BGP is an FRR upload, not a GUI neighbor form, and only on listed models with UniFi OS 4.1.13+ | FRR file in the CLI tab; `unifi-bgp` pre-check; Remote Networks = None |
| Policy-based UniFi or EdgeRouter has no VTI, so no BGP; the peer must mirror selectors | `unifi-bgp-policy` / `er-bgp-policy`; interop ends `unifi-policy` and `edgerouter-policy` |
| EdgeOS still uses `set protocols bgp <asn>` (not VyOS 1.4 `system-as`) and can do AES-GCM (`aes256gcm128`) | EdgeRouter renderer uses classic syntax and the full ENC table |

## 20. F5 BIG-IP (29 Nov 2026)

Lab-validated on BIG-IP VE 17.1.2.2 (LTM, Routing Bundle; AFM not provisioned), standalone. Results per pair are in section 8.2.

### 20.1 Structure

- `src/bigip.js` registers `bigip` through `ITM.registerVendor` (capabilities `bigip-17` and `bigip-fips`, terms, pre-checks
  `f5-name`, `f5-lockdown`, `f5-bgp`, `f5-pfs`, `f5-ros`).
- Route-based = `net ipsec ipsec-policy ... mode interface`, a 0.0.0.0/0 `net ipsec traffic-selector`, a `net tunnels ipsec` profile,
  a `net tunnels tunnel` (local = underlay self IP, remote = peer), an IKEv2 `net ipsec ike-peer` and a self IP on the tunnel.
  The underlay self IP needs Port Lockdown UDP 500/4500 + protocol 50.
- Static routes are interface routes (`create net route X network N interface <tunnel>`); a gateway route does not resolve over an
  interface-mode tunnel. BGP is ZebOS `imish` (heredoc in the CLI so it runs from bash) after `routing-protocol add { BGP }` on the
  route domain; switching an existing tunnel to BGP also opens TCP 179 on the tunnel self IP.
- Transit traffic needs forwarding virtual servers (fastL4, ip-forward, no translation) because BIG-IP without AFM forwards only
  through virtual servers.

### 20.2 Lab pairs

BIG-IP was paired with every lab device (AS 65108 for BGP); results are in section 8.2. BIG-IP <-> RouterOS failed (20.3).

### 20.3 Findings (lab)

| Finding | Tool change |
| --- | --- |
| The VE was in failover state `forced_offline`: IKE packets reached the listener and were dropped silently (`pfkey_ike_msg_stat drop_packets_in`, no log at debug2) | `tmsh run sys failover online`; noted in the BIG-IP verify output |
| AES-GCM IKE SA: BIG-IP answered strongSwan (VyOS) with NO_PROPOSAL_CHOSEN | `bigip-17` / `bigip-fips` IKE: AES-CBC + SHA-2 |
| AES-GCM ESP from BIG-IP arrived at FortiOS with the right SPI but was never decrypted (VyOS accepted it) | ESP also AES-CBC + SHA-2 on any tunnel with a BIG-IP end |
| IKEv2 child-SA PFS comes from the IKE peer DH group; the IPsec policy PFS field takes MODP only | IPsec policy PFS = MODP group or none; `f5-pfs` warning when PFS differs from the IKE group |
| RouterOS floats IKE to UDP 4500 even with NAT-T off and no NAT. A NAT-T-on, BIG-IP-initiated attempt UDP-encapsulated ESP and got `in-state-mismatches` / AUTH_FAILED on 0/0 selectors. A retry with NAT-T off and BIG-IP passive still installed IKE plus four child SAs on UDP 4500, and data-plane pings failed both ways (100% loss). BIG-IP initiating on UDP 500 logs "identity not found" on RouterOS | Not solved: BIG-IP <-> RouterOS is lab FAIL; `f5-ros` pre-check records the precise retry result; NAT-T stays off and BIG-IP stays passive in the generated output |
| pfSense: phase 2 `encryption-algorithm-option` / `hash-algorithm-option` must be lists; `vpn_ipsec_configure()` no longer exists (2.9 uses `ipsec_configure()`); an interface description with a dash breaks the pf macro and the whole ruleset fails to load; a new IP alias needs `interface_ipalias_configure()` | pfSense renderer fixed for every pair (goldens updated) |
| pfSense VTI names come from the phase 2 reqid; ipsec7 was already taken | BIG-IP <-> pfSense uses ipsec8 / opt8 |

