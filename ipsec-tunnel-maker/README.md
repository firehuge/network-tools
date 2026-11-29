# IPSEC Tunnel Maker

An offline, single-page HTML tool. You describe one site-to-site IPsec tunnel once. It prints matching configuration for both ends:

- CLI
- GUI step-by-step
- API calls
- verification commands
- rollback

Each vendor's own terms are shown next to every field.

Open [`ipsec-tunnel-maker.html`](ipsec-tunnel-maker.html) in a browser. It is one self-contained file and makes no network calls.

> **Read [../LEGAL.md](../LEGAL.md) first.** Provided AS IS, without warranty; use at your own risk. Review any generated
> configuration and test in a lab before production. Not affiliated with, endorsed, sponsored or supported by any vendor.
> All trademarks belong to their owners ([LEGAL.md section 7](../LEGAL.md#7-not-affiliated-trademarks)). "Lab-tested" means
> tested on specific versions in a personal lab, not vendor-certified; simulated items are flagged. This is a personal
> project and does not represent any employer.

## Supported ends

| Vendor | Output |
| --- | --- |
| FortiGate (FortiOS 7.4) | CLI, GUI steps, FortiOS REST v2 bodies, verify, rollback |
| Palo Alto firewall (PAN-OS 10.2/11.x) | `set` CLI, GUI steps, XML API calls (one per object), verify, rollback |
| Palo Alto via Panorama | Template + template stack + device group CLI and XML API, template-stack variables and override notes, commit to Panorama then push (CLI, API, GUI), version and membership pre-checks |
| Palo Alto via Strata Cloud Manager | Folder / snippet GUI steps, SCM config API bodies, push config. Simulated only |
| Cisco FTD (FDM and FMC 7.x) | FDM and FMC GUI steps, FDM and FMC REST bodies, reference running-config. Simulated only |
| Cisco IOS XE 17.x (Catalyst 8000V, ISR, ASR) | IKEv2 proposal/policy/keyring/profile, transform-set, IPsec profile, VTI, static routes, BGP |
| MikroTik RouterOS 7 (CHR, RB, CCR) | CLI and WinBox/WebFig steps: IPsec profile, peer, identity, proposal, policies (level unique, source = own tunnel address and networks, destination = peer tunnel address and networks), routes, BGP (instance + connection, multihop), firewall filter, NAT exemption |
| VyOS 1.4+ / rolling | `set` CLI: ike-group, esp-group, site-to-site peer with VTI, static routes, BGP, firewall, NAT exclude |
| pfSense CE 2.x | VPN > IPsec Phase 1 / Phase 2 (VTI) GUI steps first, interface assignment and gateway, static routes or FRR BGP, firewall rules on the IPsec tab, NAT exemption; the CLI tab is a pfSsh.php script (root only) |
| Juniper SRX (Junos 21.4+) | `set` CLI (st0, IKEv2 proposal/policy/gateway, IPsec VPN, zones, policies, NAT off, static or BGP), J-Web steps, NETCONF. Simulated only |
| Cisco ASA / ASAv 9.x | CLI (VTI or crypto map), ASDM steps; BGP on VTI only. Simulated only |
| Check Point (Gaia R81.10+) | `mgmt_cli` (interoperable device, star community, rules, NAT) + Gaia clish (VTI, routes, BGP), SmartConsole steps. Simulated only |
| Sophos Firewall (SFOS 19.5+) | GUI steps (route-based xfrm), XML API bodies, console BGP. Simulated only |
| SonicWall (SonicOS 7) | CLI and GUI steps (tunnel interface VPN, routes, ARS BGP, rules, NAT). Simulated only |
| Forcepoint NGFW (SMC 7.x) | SMC GUI steps, smc-python script, SMC REST notes. Simulated only |
| Barracuda CloudGen Firewall | Firewall Admin steps (IKEv2, vpnrN next hop, BGP), REST notes. Simulated only |
| UniFi Gateway (UDM / UXG / UCG, UniFi Network 8.x / 9.x) | GUI steps (manual IPsec, route-based VTI or policy-based), static routes in the GUI, BGP as an FRR file upload. Simulated only |
| Ubiquiti EdgeRouter (EdgeOS) | `set vpn ipsec` CLI (VTI or policy-based), Config Tree / GUI steps, static routes, BGP. Simulated only |
| F5 BIG-IP (TMOS 15.1+, interface-mode IPsec) | `tmsh` CLI (IPsec policy, traffic selector, tunnel, IKE peer, self IPs, interface routes, forwarding virtual servers), ZebOS `imish` BGP, GUI steps, iControl REST bodies. Lab-tested against FortiGate, PA-440, PA-VM (Panorama), Catalyst 8000V, VyOS and pfSense; RouterOS fails (see docs/DESIGN.md section 20) |

| Cloud / SASE peer: AWS (VGW/TGW), Azure VPN Gateway (incl. active-active), Google Cloud HA VPN, Oracle Cloud, IBM Cloud VPC, Zscaler ZIA, Prisma Access | On-prem output for any vendor above (one block per cloud tunnel plus failover/ECMP, steering, MTU/MSS) and, for the cloud side, Native CLI, Console GUI steps and Terraform. AWS config downloads import (PSKs masked, memory only). Simulated and `terraform validate`d only; see [docs/CLOUD.md](docs/CLOUD.md) |

Status of every vendor and cloud pair (lab-tested, simulated only, not supported): [docs/TESTING.md](docs/TESTING.md).
Per-vendor limits and sources: [docs/VENDORS.md](docs/VENDORS.md). All terms side by side: [docs/TERMINOLOGY.md](docs/TERMINOLOGY.md).

## Features

- **Crypto profiles:**
  - *Best practice*: IKEv2, AES-256-GCM, SHA-384 PRF, DH 20, PFS.
  - *FIPS 140-3 aligned*: AES-256-CBC/SHA-384 IKE, AES-256-GCM ESP, DH 20.
  - *Custom*.

  Where one end cannot do an algorithm, the tool steps it down to the nearest supported one, using per-device capability tables.
- **Routing:** static routes plus blackhole/Null0 routes for the remote networks, or eBGP over the tunnel (FortiGate, PAN-OS, IOS XE, RouterOS, VyOS live-tested; pfSense live-tested through the GUI for static and FRR BGP (FRR needs a permit-all route map; a pfSense VTI and a multi-policy RouterOS peer need the single-policy workaround, see DESIGN 8.4); FTD rendered from the schema only). The "NAT exemption" option adds the no-NAT rule or note for every vendor. Every vendor output covers interface, IKE, IPsec, routing, firewall, NAT, verify and rollback as CLI and GUI steps (checked by `tests/coverage.test.mjs`). "Tunnel already exists" prints only the routing part, to add BGP to a tunnel you already built.
- **Pre-checks:**
  - licence crypto gates (FTD evaluation mode; Catalyst 8000V with no licence boot level)
  - the FortiGate rule that a tunnel needs an *enabled* firewall policy
  - overlap with management networks
  - per-device crypto support
  - phase 2 selector / proxy-ID mirroring
  - tunnel subnet and name rules
  - Panorama scope
  - FIPS rules
  - PSK length
- **CIS Level 1 / Level 2 (Best practice):** a CIS tab per side maps the CIS FortiGate, Palo Alto and IOS XE benchmark items that touch the tunnel, with commands and citations ([docs/CIS.md](docs/CIS.md)). FIPS stays a separate profile.
- **Excel export:** one .xlsx per design for records (parameters, pre-checks, both sides' CLI and GUI, version and date), written offline by a built-in writer; the PSK only with its own opt-in.
- **Backup import (optional), one upload box per side** with that vendor's export steps: drop a FortiGate `.conf` or a PAN-OS / Panorama XML export on its side. It fills in interfaces, zones, virtual routers, VDOMs, templates and device groups. Parsing happens in the browser. Nothing is stored, and secrets in the file are skipped.
- **PSK handling:** the pre-shared key is kept in memory only. Output shows `<PSK>` unless you opt in. The key can be generated in the browser (40 characters).
- Save and load the design as JSON. The PSK is never included.
- **Site names:** an optional site / customer name per side names the side and drives object names (the `ITM-` prefix is optional). Changing a side's vendor resets that vendor's fields (and restores them if you switch back).
- **Version:** the footer and About show the version and build date, with a "Get the latest version" link and a Legal link. The page never checks for updates itself.
- Help and Dark mode are the last two header buttons. A strict Content-Security-Policy (hash-pinned, `connect-src 'none'`) blocks network access.

## Lab-verified

Generated output was applied to real lab devices on 28-29 Nov 2026: FortiGate (FortiOS 7.4.9), PA-440 (PAN-OS 11.1.6-h40),
a Panorama-managed PA-VM, Catalyst 8000V (IOS XE 17.18.05), MikroTik CHR (RouterOS 7.24.7), VyOS, pfSense CE 2.9.2 and
BIG-IP VE 17.1.2.2, in a full mesh with static routes and eBGP.

See [`docs/DESIGN.md`](docs/DESIGN.md) section 8 for the pass/fail result per vendor pair and the comparison of generated output
against what worked, and [`docs/TESTING.md`](docs/TESTING.md) for the full pair matrix (lab-tested pairs, the rest simulated).

## Docs

- [INSTALL.md](INSTALL.md): use, build and test.
- [USAGE.md](USAGE.md): step by step.
- [docs/DESIGN.md](docs/DESIGN.md): design, terminology, profiles and lab results.
- [docs/TESTING.md](docs/TESTING.md): testing matrix for every vendor and cloud pair (generated; `npm run docs:testing`).
- [docs/VENDORS.md](docs/VENDORS.md): phase 4 vendors, Palo Alto management modes, limits and sources.
- [docs/CIS.md](docs/CIS.md): CIS Level 1/2 mapping, the AES-GCM choice, per-vendor backup export steps, the Excel export (generated; `npm run docs:cis`).
- [docs/CLOUD.md](docs/CLOUD.md): cloud and SASE providers, profile compatibility, sources, import, Terraform and simulation (generated; `npm run docs:cloud`).
- [docs/TERMINOLOGY.md](docs/TERMINOLOGY.md): every vendor's term and GUI menu path per concept (generated; `npm run docs:terms`).

## Security

- Never commit real configs, backups, keys or PSKs. `.gitignore` blocks the common types.
- Click **Examples** in the header for a searchable gallery of every supported vendor pair and common scenarios. The same generated output (both sides) lives in [`examples/`](examples/), indexed by [`examples/README.md`](examples/README.md). Everything under `examples/`, `docs/examples/` and `src/samples.js` is synthetic and uses documentation addresses.
- CI workflow files are added through the GitHub web UI.
