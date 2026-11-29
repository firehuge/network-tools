# Firewall Conversion Tool

> **Read [../LEGAL.md](../LEGAL.md) first.** Provided AS IS, without warranty; use at your own risk. Review any generated
> configuration or report and test in a lab before production. Not affiliated with, endorsed, sponsored or supported by any
> vendor. All trademarks belong to their owners ([LEGAL.md section 7](../LEGAL.md#7-not-affiliated-trademarks)).
> "Lab-tested" means tested on specific versions in a personal lab, not vendor-certified; doc-inferred items are flagged.
> This is a personal project and does not represent any employer.

Offline, single-file HTML tool for converting firewall configurations between vendors: Palo Alto (incl. Panorama, multi-vsys), Fortinet (VDOMs), Check Point, Cisco FTD and ASA (contexts), Juniper SRX, Sophos, SonicWall, Forcepoint, Barracuda, MikroTik, VyOS, pfSense and Ubiquiti (EdgeOS, UniFi; simulated). For Cisco, FCT covers ASA and FTD only; IOS XE routers are IPsec Tunnel Maker's job.

You upload a backup, pick the target vendor and form factor (virtual, cloud = the same vendor's virtual firewall in a public cloud, or a current physical model), map the interfaces, and get target configuration plus a report. The report rates every item as exact, approximate, manual or unsupported, with the source line. Nothing is dropped silently.

**Status: v0.14.2.** Every conversion goes through one vendor-neutral model ([docs/IR.md](docs/IR.md)), so each vendor needs one parser and one renderer. Every report item is rated exact / approximate / manual / unsupported and labelled **lab-tested**, **doc-inferred** or **unsupported** (`src/core/verification.js`). Vendor limits are in [docs/VENDORS.md](docs/VENDORS.md) and `src/core/limits.js`. Lab runs are in [docs/TESTING.md](docs/TESTING.md). The design and roadmap are in [docs/DESIGN.md](docs/DESIGN.md).

## Tested / inferred matrix

Sources are rows and targets are columns.

- **lab (N)**: the converted output was loaded on a lab device of the target vendor and accepted. N is the number of report sections the run covered; the rest of that pair is doc-inferred. Lab devices: PAN-OS (Panorama `validate full`), FortiGate 61E (FortiOS 7.4.9), MikroTik CHR (RouterOS 7.24), VyOS rolling 2026.11, pfSense CE 2.9.2; test objects only, nothing committed to production. See [docs/TESTING.md](docs/TESTING.md).
- **inferred**: built from vendor documentation and synthetic golden tests only.

Every source parser is itself inferred from vendor documentation unless the lab has that vendor (FortiGate, PAN-OS, FTDv, CHR, VyOS, pfSense). EdgeOS and UniFi are always inferred.

| Source \ Target | PAN-OS / Panorama | FortiOS | Cisco ASA | MikroTik | VyOS | pfSense | EdgeOS | UniFi |
|---|---|---|---|---|---|---|---|---|
| ASA | **lab** (14) | **lab** (9) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| Barracuda | **lab** (11) | **lab** (8) | inferred | inferred | inferred | inferred | inferred | inferred |
| Check Point | **lab** (14) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| EdgeOS | inferred | inferred | inferred | inferred | inferred | inferred | inferred | inferred |
| Forcepoint | **lab** (11) | **lab** (8) | inferred | inferred | inferred | inferred | inferred | inferred |
| FortiGate | **lab** (15) | **lab** (9) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| FTD | **lab** (12) | **lab** (8) | inferred | inferred | inferred | inferred | inferred | inferred |
| Junos SRX | **lab** (14) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| MikroTik | **lab** (12) | **lab** (7) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| PAN-OS | **lab** (14) | **lab** (9) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| pfSense | **lab** (12) | **lab** (8) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |
| SonicWall | **lab** (13) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| Sophos | **lab** (13) | **lab** (9) | inferred | inferred | inferred | inferred | inferred | inferred |
| UniFi | inferred | inferred | inferred | inferred | inferred | inferred | inferred | inferred |
| VyOS | **lab** (12) | **lab** (8) | inferred | **lab** (7) | **lab** (7) | **lab** (7) | inferred | inferred |

Not lab-tested, and why:

- **Cisco ASA target.** There is no ASA in the lab. Output is round-trip tested through the ASA parser.
- **FTD target.** Planned. FDM REST object loads were tested on an FTDv (FDM 7.4.2, evaluation licence).
- **FortiGate -> FortiOS** (v0.14) is lab-tested on the 61E: VIPs, VIP groups, IP pools and policy NAT are carried over natively; only same-vendor-only items (UTM profiles, central SNAT) stay manual.
- **pfSense target.** Interfaces are doc-inferred (not loaded on the lab VM). Outbound NAT, 1:1 NAT, gateways and static routes are lab-tested as disabled FCT_* entries (v0.14).
- **Ubiquiti EdgeOS / UniFi** (v0.14, roadmap phase 8) are simulated, doc-inferred sources and targets. There is no Ubiquiti gear in the lab. See [docs/EDGEOS.md](docs/EDGEOS.md) and [docs/UNIFI.md](docs/UNIFI.md).
- **Not supported at all:** F5 (out of scope), Cisco IOS XE (IPsec Tunnel Maker's job).

## Target platforms (virtual, cloud, physical)

The target picker reads `catalog/models.json` (static, hand-reviewed, `lastReviewed` date):

- **Form factor.** Virtual (VMware ESXi, Proxmox/KVM, Hyper-V, Nutanix AHV, OpenShift KubeVirt, Xen, per vendor), cloud (the same vendor's virtual firewall in AWS, Azure, GCP, OCI or IBM Cloud, per vendor; see below), or a current physical model.
- **Physical models.** Those marked verified carry a checked port layout: PA-440, FortiGate-61E (source only), MikroTik RB5009UG+S+IN and Netgate 4200 (whose port labels run opposite to igc3..igc0). The others are listed as unverified; the grid then asks for a port count.
- **VyOS** has no hardware of its own: physical means a generic appliance with a port count.
- **Management.** Each vendor's style (dedicated port or in-band) is shown under the grid.

### What "cloud" means

A **cloud target** is the **same vendor's virtual firewall deployed in a public cloud** from its marketplace image. Examples: on-prem Palo Alto to VM-Series (PA-VM) in AWS, or FortiGate to FortiGate-VM in Azure.

- **The conversion is the same as for a virtual target.** Only two things are added:
  - **The cloud model's interface layout:** the management / data NIC order of that vendor's image in that cloud.
  - **Cloud notes** in the guide and the report: one NIC per subnet, with source/destination checks or IP forwarding set. Cloud route tables (VPC route tables, Azure UDRs, GCP VPC routes, OCI route rules) replace local routes for traffic through the firewall. VIPs and NAT addresses become the NIC's secondary private IPs, with Elastic / public IPs mapped to them. VLAN subinterfaces and L2 / ARP features don't carry over, and HA follows the vendor's cloud design.
- **Not supported:** converting to a **cloud-native firewall service**, such as AWS Network Firewall, Azure Firewall, GCP Cloud NGFW or OCI Network Firewall. Those are different products with their own rule models.

The cloud notes are doc-inferred: no cloud deployment is lab-tested.

## Interface mapping

After upload, the grid lists every source interface per context (VDOM / vsys / ASA context), each with a target-port dropdown that is auto-filled by role and order:

- VLANs follow their parent port.
- Two explicit picks of the same port raise a warning.
- Management is kept apart.

The map can be saved as JSON (interface names only) and loaded again. Target port names come from the model's layout or the vendor's virtual NIC naming (PAN-OS `ethernet1/N`, FortiOS `portN`, ASA `GigabitEthernet0/N`, MikroTik `etherN`, VyOS `ethN`, pfSense `vtnetN`, EdgeOS `ethN` from eth0, UniFi `portN`).

## Multi-vsys, contexts and VDOMs

| Source | Read as |
|---|---|
| FortiGate multi-VDOM | one context per VDOM |
| PAN-OS multi-vsys / Panorama device groups | one context per vsys / device group |
| Cisco ASA multiple-context | one capture with the system config, then `changeto context X` + `show running-config` per context ([docs/ASA.md](docs/ASA.md)) |
| Others | single context |

| Target | Several contexts become |
|---|---|
| PAN-OS | vsys1..N; on Panorama, one template with N vsys plus one device group per context (names at most 31 characters) |
| FortiOS | one VDOM per context (enable multi-VDOM first) |
| ASA | one section per context (`mode multiple`) |
| MikroTik / VyOS / pfSense / EdgeOS / UniFi | prefixed sections of one config, with a guide note to use one device per context; these platforms have no equivalent |

Lab: FortiGate two-VDOM -> Panorama multi-vsys + per-VDOM device groups, and ASA two-context bundle -> Panorama, both `validate full` OK.

## Use

Open `firewall-conversion-tool.html` in a browser. It works fully offline. The page cannot make network requests, so your config never leaves your machine.

## Develop

```
npm test            # build the HTML, run unit + golden + bundle smoke tests
npm run build       # just rebuild firewall-conversion-tool.html
npm run golden:update
```

Source modules live in `src/`. `tools/assemble.mjs` bundles them into the single HTML file and blocks network APIs. The target model catalog is `catalog/models.json`: static, hand-reviewed, with a `lastReviewed` date.

## Data rules

Only synthetic test configs go in this repo, and their first lines must say `SYNTHETIC`. Never commit real or customer configs, secrets or mapping files.

## License

Apache License 2.0. See [LICENSE](LICENSE). Additional terms and the vendor trademark list are in [../LEGAL.md](../LEGAL.md).
