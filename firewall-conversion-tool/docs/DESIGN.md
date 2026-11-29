# Firewall Conversion Tool: design

Status: phase 2 in progress (v0.3.0: PAN-OS -> FortiGate landed). Last updated 2026-11-29.

## 1. Goal and honest scope

Take a backup from firewall vendor A, choose vendor B and a form factor (virtual, cloud or a current physical model), and produce configuration for B that can be pasted or imported with minimal hand work. Anything that cannot be converted exactly is listed in the report with the source line. Nothing is dropped silently.

"Paste and go" is the target for the core data plane: interfaces, zones, routing, objects, rules, NAT and site-to-site VPN. Some parts cannot be converted automatically, for any tool:

- **Layer-7 identity.** App-ID, FortiGuard application signatures, Check Point applications, Firepower applications and Sophos application filters are separate signature databases with no 1:1 mapping. We ship a curated mapping table for common apps. Everything else becomes a port-based rule flagged `manual`.
- **Security profile content.** AV, IPS, URL categories, file blocking and DLP are vendor-specific. Categories map through a table. Thresholds and custom signatures are reported as `manual`.
- **Secrets.** Most backups store PSKs, RADIUS keys and admin passwords encrypted with a device-specific key, for example `ENC` on FortiOS or `-AQ==` on PAN-OS. We never decrypt them. The output carries a clear `<<SET-PSK:tunnel-name>>` placeholder, and the report lists every placeholder.
- **Certificates and private keys.** These aren't in most backups, or are encrypted. They're listed for manual re-import.
- **Licensed features** on the target, for example multi-vsys or VDOM count, or SD-WAN. The report checks these against the catalog where known.

## 2. Feasibility verdict: a single offline HTML file is viable

- Every source format is text or text inside an archive: FortiOS CLI, PAN-OS XML, ASA CLI, Junos curly/set, SonicOS 7 JSON/CLI, Sophos XML (Entities.xml inside the backup), Check Point JSON from the Management API `show-package` export, FTD JSON from the FDM export zip, pfSense XML, VyOS/RouterOS CLI, Forcepoint SMC XML export, Barracuda `.par`/`.pca` (tar of text conf). Browsers can read all of these locally with FileReader. Zip and tar need a small inline unzip/untar, about 300 lines and dependency-free, which is fine.
- Parsing and emitting are pure string and tree work, so no server is needed. A 10 MB PAN-OS XML parses in well under a second with a hand-written streaming XML tokenizer. We avoid DOMParser so the same code runs in Node tests.
- It uses the same build approach as IPsec Tunnel Maker. `tools/assemble.mjs` bundles the ES modules into one inline script with a strict CSP (`connect-src 'none'`, script/style pinned by hash). It also refuses network APIs at build time, so customer configs can't leave the browser.
- Expected size is 1.5 to 3 MB for all 15 vendors plus the app-mapping tables, which is fine for one HTML file. If it grows past that, we split per-vendor packs that still load offline from the same folder.
- Formats that can't be read: Cisco FMC `.sfo` (encrypted, same-UUID only) and binary encrypted backups (SonicWall `.exp` is base64 of the settings and is readable; encrypted Sophos/Barracuda backups are not). For those, the tool tells the user which export to use instead: FMC REST export or `show running-config` from the FTD CLI, FDM config export, Sophos unencrypted backup, and so on.

Prior art: Palo Alto Expedition reached end of life in January 2025 and its downloads were pulled. FortiConverter is a paid service. The Cisco Secure Firewall Migration Tool only targets FTD. Nothing free converts any vendor to any other vendor, which is the gap this tool fills.

## 3. Architecture

```
 backup file(s)
     |  detect()           per-vendor sniffers (header lines, XML root, JSON keys)
     v
 parser (vendor A)  ---->  IR document (vendor-neutral, versioned schema)  ---->  emitter (vendor B)
     |                         |   ^                                                |
     | findings                |   | interface map + target model (UI step)        | text/files + report
     v                         v   |                                                v
                       normalizer passes                                      conversion report
                       (dedupe objects, expand nested groups when target      (per item: exact / approximate /
                        lacks nesting, split mixed-family groups, rename       manual / unsupported, with
                        to target name rules, resolve zone<->interface)        source line and reason)
```

Code layout:

| Path | Role |
|---|---|
| `src/core/ir.js` | IR schema, sections, confidence levels, validator |
| `src/core/report.js` | Report model. Emitters must `record()` every item they touch |
| `src/core/registry.js` | Parser and emitter registry, plus `convert()` |
| `src/core/normalize/*.js` | Shared IR passes: name sanitizer, group flattening, service canonicalization, zone inference (planned) |
| `src/parsers/<vendor>.js` | `detect(text)`, `parse(text or files) -> IR` |
| `src/emitters/<vendor>.js` | `emit(IR, opts) -> { text, files, report }` |
| `src/maps/*.json` | App-ID / FortiGuard / ... application mapping, URL categories, well-known services (planned) |
| `catalog/models.json` | Static target catalog: virtual/cloud platforms and non-EOL physical models with port layouts |
| `src/ui/*` | Upload, interface-mapping grid, report view |
| `tests/fixtures/<vendor>/` | Synthetic configs only (first lines must say SYNTHETIC) |

### 3.1 IR (intermediate representation)

One IR document holds `source`, `shared` (objects visible to every context) and `contexts[]`. Each context has the same sections:

`system, management, interfaces, zones, virtualRouters, routes, dynamicRouting, addresses, addressGroups, services, serviceGroups, applications, schedules, securityPolicies, natPolicies, vpn, users, profiles, ha, logging`

Key IR decisions:

- **Zones are first-class, and an interface may have no zone.** Interface-based vendors (ASA, pfSense, MikroTik) get synthesized zones during normalization: one zone per interface, or per `nameif`/security level on ASA. Zone-based targets need them, and interface-based targets collapse them back.
- **Policies keep their original order and reference objects by name.** Rule match fields are `fromZones, toZones, sources, destinations, sourceUsers, applications, services, schedule, action, logging, profiles, negate flags`. "Any" is explicit.
- **NAT is stored as one ordered list with an explicit `stage`** (`pre-policy` vs `post-policy` semantics) plus `matchOn: original|translated`. That lets emitters reorder: PAN-OS matches pre-NAT addresses with post-NAT zones, FortiOS uses central SNAT or policy NAT plus VIPs, ASA uses manual/auto/after-auto sections, and SRX uses separate static/destination/source rule-sets.
- **Each IR object keeps a `vendorExt.<vendor>` bag.** It holds source-only detail, like the line number, for the report and same-vendor round trips.
- **Multi-tenancy:** `contexts[].kind` is one of `single | vsys | vdom | context | device-group | logical-system | domain | virtual-system`. Panorama is modeled as device-group contexts (policy and objects) plus a template layer folded into interfaces/zones/routes. Inheritance (`shared` -> parent DG -> child DG) is resolved into effective sets with a per-object `origin`.

### 3.2 Interface mapping (the step that makes or breaks paste-and-go)

1. The parser lists the source interfaces: physical, aggregate, VLAN subinterface, loopback, tunnel, and the management port with its style (dedicated or in-band).
2. The target model's port list comes from `catalog/models.json` (`ports`, `mgmt.dedicated` or `mgmt.inband`). Virtual and cloud targets get `vNIC N -> name` rules. VM-Series, for example, uses NIC1 for management and NIC2+ as `ethernet1/1..`. AWS/Azure/GCP NIC count limits per instance size are recorded as warnings.
3. The UI shows a grid with source on the left and a target dropdown on the right. It is auto-filled by role (WAN, LAN, DMZ, HA, MGMT), speed and order. The grid also:
   - blocks two sources mapped to one target unless they become VLANs on a trunk;
   - flags a source with more physical ports than the target has, and offers to aggregate or VLAN-collapse;
   - handles management:
     - source in-band, target dedicated: offers to move management to the dedicated port, and keeps the in-band management profile (`set system interface ... allowaccess` -> PAN-OS management profile) on the data port if the user wants it;
     - source dedicated, target in-band: the user must choose a data port and admin access list, and the report warns about lock-out risk.
4. The map is saved as a small JSON file. It holds interface names only, never addresses, so it's safe to keep with a project. Re-runs reuse it.

### 3.3 Conversion report and confidence

Every source item ends up exactly once at one of these levels:

- `exact`: same behavior.
- `approximate`: same intent, with different syntax or a rename. For example, the name was truncated to 63 characters, a nested group was flattened, or an application was mapped by table.
- `manual`: an engineer must decide. Examples are an unmapped application, a geo object used differently, and a PSK placeholder.
- `unsupported`: the target has no equivalent. Examples are PAN-OS `negate-destination` going to SonicWall, or FortiOS `set match-vip` semantics.

The section score is the worst level present. The UI shows a table per section plus a filterable list with source line numbers. A test enforces that the number of parsed items equals the number of recorded items for each section.

### 3.4 Output

- PAN-OS: `set` commands (firewall or Panorama device-group/template), plus an optional XML snippet for `load config partial`.
- FortiOS: CLI script, with VDOM blocks when the target is multi-VDOM.
- ASA / SRX (`set` style) / VyOS / RouterOS: CLI.
- Check Point: Management API batch (`mgmt_cli` commands or JSON for `add-objects-batch`) and a package layer list. CLI isn't the import path.
- FTD: FMC REST payload JSON with an ordered import script, or FDM config-import JSON. There's no paste-able CLI, because FTD isn't CLI-configured.
- SonicWall: SonicOS 7 CLI. Sophos: API XML (`<Request><Set>`). Forcepoint: SMC import XML. Barracuda: a step guide plus `.par` fragments where documented. pfSense: `config.xml` sections to restore per area.
- Every output starts with a header comment containing the tool version, source vendor and version, target and model, timestamp and "review the report before applying". The output contains no source secrets.

### 3.5 Lowering for targets without zone-pair policies or VIP objects (v0.13)

The MikroTik, VyOS and pfSense renderers share `src/core/lower.js`. It reshapes the IR before rendering:

- **Implicit zones (`withImplicitZones`).** FortiGate policies name interfaces, not zones. An interface used in a policy or NAT rule resolves to the zone that contains it, or becomes an implicit zone of its own. Implicit zones are not listed in the report.
- **FortiOS NAT (`lowerFortiNat`).** VIPs become an address object plus a DNAT rule. Its from-zone is the VIP's extintf, else the policies' from-zones, else the default-route interface. A static VIP with `nat-source-vip` adds a `-snat` rule. IP pools become address objects. Each policy with `nat enable` becomes a `<policy>-nat` SNAT rule (interface or pool). Central SNAT is left MANUAL. The ASA renderer uses it too (v0.14).
- **Post-DNAT filtering (`dnatRewrites`).** RouterOS, VyOS and pfSense filter after destination NAT. Pre-NAT destinations (the IR convention) are therefore rewritten to the real address, and to the real port when the policy uses the NAT's service.
- **Per-interface copies (pfSense).** pfSense filters inbound per interface. Floating and interface-group rules run before interface rules, so using them would change rule order. Each policy is therefore copied onto each interface of its from-zone.

## 4. Per-vendor research summary

| Vendor | Source export to ask for | Structure | Multi-tenant | Notable semantics |
|---|---|---|---|---|
| Palo Alto PAN-OS / Panorama | `running-config.xml` (Device > Setup > Operations > Save/Export), Panorama `running-config.xml` | XML | vsys, Panorama DG/template stacks | Zone-based. App-ID first. Policy matches **pre-NAT IP, post-NAT zone**. Rules hold multiple zones. Rulebase pre/post on Panorama. Address object types: netmask/range/FQDN/wildcard. Mgmt dedicated |
| Fortinet FortiOS | `.conf` full backup (unencrypted) | `config/edit/set/next/end` | VDOMs (`config global` + `config vdom`) | Interface-pair policies (zones optional). VIPs used as destination objects for DNAT. Central SNAT optional. Policy-based vs route-based IPsec (`phase1-interface`). In-band mgmt on most desktop models. `ENC` secrets |
| Check Point | Management API export via `show-package` / `show-access-rulebase` JSON (the community "Show Package" tool format). Gaia `show configuration` for interfaces/routes | JSON + Gaia clish | VSX/VSNext virtual systems, MDS domains | Policy is on the management server, not the gateway. Ordered layers and inline layers. Install-On targets. Implicit rules. Automatic vs manual NAT (object-level NAT). Groups-with-exclusion. Negated cells |
| Cisco FTD | FDM: config export zip (JSON). FMC: REST API pulls (`.sfo` is not usable). Fallback: `show running-config` from FTD CLI (LINA view, partial) | JSON / LINA CLI | Multi-instance, FMC domains | Security zones and interface groups. Prefilter vs ACP. Snort apps. NAT: manual before auto before after-auto. Platform settings |
| Cisco ASA | `show running-config` (`more system:running-config` for each context with `changeto context`) | CLI | Security contexts (system + per-context configs) | `nameif` plus security levels (implicit permit high to low). ACLs bound per interface and direction (`access-group`). Real-IP ACLs since 8.3. Object NAT vs twice NAT, sections 1/2/3. Crypto maps vs VTI |
| Juniper SRX | `show configuration \| display set` (preferred) or curly | set / hierarchical | Logical systems, tenant systems | Zone pairs (`from-zone X to-zone Y`), global policies. Routing instances. NAT in three rule-sets (static before destination, source after). Applications = services. `junos-` predefined apps |
| Sophos Firewall (SFOS) | Backup without encryption; import/export XML (`Entities.xml`) | XML | None | Zones (LAN/WAN/DMZ/VPN + custom). Firewall rules plus separate NAT rules (v18+). Linked NAT. Web/app filter policies per rule. In-band management. Device access per zone |
| SonicWall SonicOS 7 | Settings export `.exp` (base64 key=value) or CLI `show current-config` | KV / CLI | Tenants (NSsp) | Zones with security types. Access rules per zone pair. NAT policies with original/translated tuples (separate table). Address objects need a zone. Built-in "X0/X1" naming |
| Forcepoint NGFW | SMC Export (XML) of elements + policy | XML | Virtual engines, admin domains | Policy is on SMC. Sub-policies (jumps). Situations (IPS). Interface IDs are numeric. NAT rules inside the firewall policy |
| Barracuda CloudGen | Box backup `.par` (tar of text conf) or CC range export `.pca` | Tar of key/value text | CC ranges/clusters | Forwarding vs host firewall rulesets. Connection objects (SNAT) are separate from the rule. Network objects with exclusions. App rules |
| MikroTik RouterOS | `/export terse` (7.x) | CLI | VRFs only | Chains (input/forward/output), jump chains, address-lists (not objects), connection-state rules, srcnat/dstnat chains. Interface lists act as zones |
| VyOS | `show configuration commands` | set | VRFs | 1.4+ zone-based or interface firewall (`firewall ipv4 forward filter`). Groups. NAT source/destination rules numbered |
| pfSense | `config.xml` | XML | None | Interface-tab rules evaluated on **ingress**, first match. Floating rules. Aliases. Outbound NAT auto/hybrid/manual. Port forwards create linked rules |
| Ubiquiti EdgeOS / UniFi (phase 8) | EdgeOS: `show configuration commands`. UniFi: controller settings JSON (API) | set / JSON | None | EdgeOS: Vyatta firewall rulesets bound per interface and direction, address/port/network groups, NAT rules numbered. UniFi: controller-managed objects; newer releases use zone-based policies, older ones LAN_IN/WAN_IN rule sets |

### 4.1 Hardest semantic gaps (ranked)

1. **Application identification.** App-ID, FortiGuard, Check Point, Snort/OpenAppID, Sophos and SonicWall each use their own signature set. Plan: a curated `maps/apps.json` covering the top ~300 apps with port fallback. Unmapped apps become `manual`, and the tool can optionally emit a port-based rule tagged `FCT-REVIEW`.
2. **NAT semantics and ordering.** There are four models: PAN pre-NAT IP with post-NAT zone; Forti VIP and IP-pool on the policy, or central NAT; ASA object/twice NAT with three sections; SRX static/destination/source. Policy addresses have to be rewritten when moving between models, for example PAN rules use public IPs for DNAT targets while Forti rules reference the VIP. This needs the most golden tests.
3. **Interface-based vs zone-based policy.** Converting ASA, pfSense or MikroTik into zone-based policy means synthesizing zones and expanding implicit behavior: ASA security-level implicit permits become explicit rules, and pfSense ingress-only rules become from-zone/to-any. Converting the other way may multiply rules (zones x interfaces).
4. **Policy lives off-box** (Check Point, FMC, Forcepoint, Panorama). The user needs both the management export and the gateway networking. The UI accepts several files per source.
5. **Mixed objects and feature mismatches.** Examples: groups with exclusions (CP/Barracuda), negated fields (PAN, CP; SonicWall has none), wildcard masks (PAN, ASA ACL; Forti partial), mixed IPv4/IPv6 groups, FQDN in NAT, schedules, per-rule users/groups (needs a matching identity source on the target), and nested-group depth limits.
6. **Multi-tenant mapping.** Possible cases: VDOMs -> vsys (count and license limits), ASA contexts -> VDOMs, Panorama DG hierarchy -> FortiManager-less FortiGates (flattened), CP domains -> separate outputs. When the target can't be multi-tenant (Sophos, pfSense), we emit one output per context.
7. **VPN.** We reuse IPsec Tunnel Maker's knowledge of proposals, proxy IDs vs traffic selectors and policy- vs route-based tunnels. Its findings (for example the PAN-MikroTik NAT-T, passive and proxy-ID fixes) apply here too.
8. **HA, management and system.** HA modes differ (A/P, A/A, clustering, FGCP vs PAN HA1/HA2). Management access lists, SNMP, syslog, NTP, DNS, admin roles. These convert as `approximate` or `manual` with steps, and HA is never auto-enabled in the output.

### 4.2 Model catalog

The model catalog lives in `catalog/models.json`. It is static and editable, and carries a `lastReviewed` date that the UI shows. The tool never fetches it live. Sources are each vendor's EOL/EOS lifecycle page, linked in the file. Every entry has `verified: true|false`. Port layouts (`ports`, `mgmt`) are filled in only for checked models. Phase 0 checked the PA-440 and FortiGate-61E lab units. Unverified models fall back to a free-form interface list that the user types in or pastes from `show interface`. A review pass should run every quarter: compare against each vendor's lifecycle page, remove EOS models, and bump `lastReviewed`.

Virtual targets: VMware ESXi, Proxmox/KVM, Hyper-V, Nutanix AHV, OpenShift Virtualization (KubeVirt), and Xen/Citrix where the vendor supports it. Cloud targets (the same vendor's virtual firewall in a public cloud; cloud-native firewall services such as AWS Network Firewall, Azure Firewall, GCP Cloud NGFW and OCI Network Firewall are not supported): AWS, Azure, GCP, OCI and IBM Cloud marketplace images. Support differs per vendor, as listed in the catalog. For virtual and cloud targets the emitter knows the NIC-to-interface naming and cloud quirks. Examples: source/dest check on AWS; Azure UDRs and ILB HA instead of floating IPs; GCP's one-NIC-per-VPC rule; no gratuitous ARP in clouds, so HA must use cloud-native methods. Those become report items with steps.

### 4.3 Cloud targets

A **cloud target** is the **same vendor's virtual firewall deployed in a public cloud** from its marketplace image. Examples: on-prem Palo Alto to VM-Series (PA-VM) in AWS, or FortiGate to FortiGate-VM in Azure.

- **The conversion is the same as for a virtual target.** Only two things are added:
  - **The cloud model's interface layout:** the management / data NIC order of that vendor's image in that cloud.
  - **Cloud notes** in the guide and the report: one NIC per subnet, with source/destination checks or IP forwarding set. Cloud route tables (VPC route tables, Azure UDRs, GCP VPC routes, OCI route rules) replace local routes for traffic through the firewall. VIPs and NAT addresses become the NIC's secondary private IPs, with Elastic / public IPs mapped to them. VLAN subinterfaces and L2 / ARP features don't carry over, and HA follows the vendor's cloud design.
- **Not supported:** converting to a **cloud-native firewall service**, such as AWS Network Firewall, Azure Firewall, GCP Cloud NGFW or OCI Network Firewall. Those are different products with their own rule models.

The cloud notes are doc-inferred: no cloud deployment is lab-tested.

Implementation: `cloudNotes()` in `src/core/catalog.js` builds the notes from the catalog's virtual model, its NIC layout and the cloud provider. It also counts the config's static routes, destination / static NAT rules and VLAN interfaces. `emitTarget(..., { cloud })` puts the notes first in the guide and in the report's limitations.

## 5. Roadmap

Each phase ships as its own PR with tests. The lab-tested vs simulated matrix lives in `docs/TESTING.md`.

| Phase | Scope | Validation |
|---|---|---|
| 0 (done, v0.1.0) | Design, IR skeleton, FortiOS tokenizer, FortiGate address objects -> PAN-OS set, report, catalog skeleton, single-file build, version stamp | Unit, golden, headless bundle smoke |
| 1 (done, v0.2.1) | **FortiGate -> PAN-OS full** (interfaces, zones, VR/static routes, objects, groups, services, policies, VIP/SNAT -> PAN NAT, IPsec, mgmt/system basics, VDOM -> vsys) + interface-mapping UI | Synthetic goldens, then lab: FortiGate output loaded into a PA-440 candidate and a Panorama template / device group, `validate full` passes, reverted (see TESTING.md) |
| 2 (v0.3.0: PAN-OS -> FortiGate done) | **PAN-OS/Panorama -> FortiGate full** (incl. DG/template flattening, multi-vsys -> VDOM) on the vendor-neutral IR (one parser + one renderer per vendor, see IR.md) | Lab: synthetic PAN-OS fixture converted and loaded on a FortiGate as test objects (script accepted, objects read back, deleted). Not loaded: system, routing, physical interfaces, multi-VDOM |
| 3 | Cisco ASA (contexts) and FTD (FDM JSON / FMC REST) as sources and targets | Simulated (synthetic goldens; ASAv/FTDv lab later if available) |
| 4 | Juniper SRX, Check Point (API JSON) | Simulated. vSRX eval if it can be lab-tested |
| 5 | Sophos, SonicWall, Forcepoint, Barracuda | Simulated |
| 6 (done, v0.13.0; v0.14.0 closed the NAT / route gaps) | MikroTik, VyOS, pfSense as sources and targets (lab-tested on CHR, VyOS and pfSense VMs with test objects only). ASA multiple-context bundles as a source. Cisco IOS XE is out of scope: it is a router, and its IPsec and routing side is IPsec Tunnel Maker's job; for Cisco, FCT covers ASA and FTD only | Lab: 61E + Panorama for the new sources; CHR / VyOS / pfSense for the new targets (see TESTING.md) |
| 7 | App-ID/URL category mapping tables, cloud/virtual NIC rules, HA conversion guide, catalog verification pass | Table tests, doc review |
| 8 (done, v0.14.0, simulated) | **Ubiquiti**: EdgeOS (EdgeRouter, `show configuration commands`, Vyatta-derived, so it can share most of the VyOS parser) and UniFi (UniFi Network on UDM/UXG/Cloud Gateway: zone-based firewall in recent Network releases; source is the controller's settings JSON from its API, since `.unf` backups are an encrypted controller dump). EdgeOS and UniFi are both source and target since v0.14.0 (simulated, doc-inferred; docs/EDGEOS.md, docs/UNIFI.md). | Simulated first; lab if a UniFi gateway or EdgeRouter is available |

Order rationale: FortiGate and PAN are the two lab-backed platforms with the most real-world migration demand, and they cover the zone-based vs interface-pair and VIP vs pre-NAT problems early. That shakes out the IR before more vendors land on it.

## 6. Testing strategy

- **Synthetic fixtures only.** Each vendor has one or more invented configs (RFC 5737/1918 addresses, made-up names) whose first lines say `SYNTHETIC`. A build test enforces the marker. Real configs are only ever tested locally by their owner and are never committed.
- **Golden tests:** fixture -> emitter output, byte-for-byte compared (`npm run golden:update` to accept intentional changes).
- **Accounting test:** for every section, parsed count = recorded count in the report (proves nothing is silently dropped).
- **Round-trip tests:** A -> IR -> A should be semantically equal (normalized IR diff). A -> B -> A must have no loss beyond items recorded as approximate or manual.
- **Target syntax checks:** PAN-OS set output is converted to XML (`src/core/panos-xml.js`) and loaded into a PAN-OS candidate with the XML API, then `validate full`, then reverted. Never committed. FortiOS script checked with `execute batch` dry-run style on the 61E or a FortiGate-VM eval. Others rely on syntax linters we write from vendor grammars.
- **Bundle smoke:** the built HTML runs headless (Node vm) and converts the fixture. A browser smoke test (Playwright) drives the page: `tools/ui-smoke.mjs`.
- **Matrix:** `docs/TESTING.md` lists each source->target pair as `lab-tested`, `simulated` or `not started`, with the commit it was last verified at.

## 7. Security and data rules

- No customer data in git or uploaded anywhere: only synthetic fixtures, and `.gitignore` blocks `real-configs/`, `uploads/` and `mapping.csv`.
- The built page cannot make network requests (CSP `connect-src 'none'`, build-time ban on fetch/XHR/WebSocket/beacon).
- Secrets are never decrypted or copied into output. Placeholders are listed in the report.
- The "Get the latest version" link points to the tool's folder in the public `network-tools` repository.

## 8. Open decisions

1. **First pair and direction.** The proposal is FortiGate -> PAN-OS first, then the reverse. Change this if the first real migration job goes another way.
2. **Panorama as a target.** Phase 1 default (in use): output both, standalone `set` commands and Panorama template/device-group commands, each on its own tab.
3. **Lab images for simulated vendors.** Are any eval VMs available (FortiGate-VM, ASAv, FTDv, vSRX, CloudGuard, Sophos/SonicWall/Barracuda virtual)? Each one moves a vendor from simulated to lab-tested.
4. **Application mapping policy.** When an app has no mapping: (a) emit a port-based rule flagged FCT-REVIEW, or (b) emit the rule disabled. Phase 1 default (in use): (b), the rule is emitted disabled with an `FCT-REVIEW:` description.
5. **Catalog upkeep.** Is a quarterly manual review of `catalog/models.json` OK, given that live fetch is ruled out for an offline tool?
