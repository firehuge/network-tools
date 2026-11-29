# Vendors added in phase 4 (simulated only)

Every renderer below was built from the vendor's public documentation and checked by the tool's own tests and by the
strongSwan/FRR simulation (see [TESTING.md](TESTING.md)). None of these devices exists in the lab, so none of the output has been applied to a real device yet. Each side gives **CLI**, **GUI steps** (tagged `[Interface] [IKE] [IPsec] [Static routes] [BGP]
[Security policy] [NAT exemption] [Verify]`), an **API** tab where the vendor has one, **Verify** (state plus troubleshooting) and
**Rollback**. The PSK is always the `<PSK>` placeholder unless the user opts in inside the browser.

Profiles: *Best practice* (IKEv2, AES-256-GCM, SHA-384 PRF, DH 20, PFS 20, 28800 s / 3600 s) and *FIPS 140-3 aligned* (IKE AES-256-CBC).
When an end cannot do an algorithm the tool steps down and says so in the output and the pre-checks. All terms side by side:
[TERMINOLOGY.md](TERMINOLOGY.md).

| Vendor | Versions targeted | Tunnel | Static | BGP | Algorithm limits in the tool | Output |
| --- | --- | --- | --- | --- | --- | --- |
| Juniper SRX | Junos 21.4+ (`junos-srx`), FIPS mode (`junos-fips`) | route-based `st0.N`, IKEv2 only | yes | yes (export policy + discard anchors) | FIPS mode: AES-CBC/GCM, DH 14-21; the CC evaluated config wants SHA-256 + DH 14/15/16 with PSK | `set` CLI, J-Web steps, NETCONF `load-configuration` |
| Cisco ASA / ASAv | 9.16+ (`asa-9`), `fips enable` (`asa-fips`) | VTI `TunnelN` (9.7(1)+) or crypto map | yes | VTI only, 9.8(1)+ | needs the Strong Encryption entitlement | CLI, ASDM steps |
| Cisco FTD | FDM 7.x and FMC 7.x | VTI (route-based) or policy-based | yes | yes | evaluation licence refuses strong crypto | FDM + FMC GUI steps, FDM and FMC REST bodies, reference running-config (no config CLI) |
| Check Point | Gaia R81.10+ with SmartConsole | numbered VTI `vpntN` (1-99), empty VPN domain, star community | yes | yes (inbound route filter needed) | **IKE: AES-CBC only, no DH 21** | `mgmt_cli` + Gaia clish, SmartConsole / Gaia Portal steps |
| Sophos Firewall | SFOS 19.5+ | route-based `xfrmN`, Any/Any | yes | yes (GUI or console BGP shell) | IKE kept on AES-CBC in the tool | GUI steps first; XML API bodies; console BGP |
| SonicWall | SonicOS 7.x (Gen 7) | VPN policy type Tunnel Interface + numbered VPN tunnel interface | yes | yes, Advanced Routing mode only | **IKE: AES-CBC; DH 14/19/20/21**; names without hyphens | SonicOS 7 CLI, GUI steps |
| Forcepoint NGFW | NGFW / SMC 7.x | Route-Based VPN Tunnel, tunnel interface 1000+ | yes | yes (BGP peering) | none | SMC GUI steps, smc-python script, SMC REST notes |
| Barracuda CloudGen | 8.x / 9.x | IKEv2 tunnel, Universal Traffic Selectors, `vpnrN` next-hop interface | yes | yes (OSPF-RIP-BGP-Service) | none | Firewall Admin steps (no config CLI), REST notes |
| PAN-OS via Strata Cloud Manager | NGFW PAN-OS 10.2.3+ | `tunnel.N` in an SCM folder or snippet | yes (logical router) | yes (logical router BGP) | as PAN-OS | SCM GUI steps, SCM config API bodies + `candidate:push`, reference `set` commands |
| UniFi Gateway | UniFi Network 8.x / 9.x (`unifi-network`) on UDM / UDM-Pro / UDM-SE, UXG, UCG | route-based VTI (default; manual VTI starts at `vti64`) or policy-based | yes (Remote Networks, or Policy Table / Routing static routes) | yes, FRR file upload (UniFi OS 4.1.13+ on supported models; Remote Networks = None; Tunnel IP required) | **IKE and ESP: AES-CBC only in the UI (no AES-GCM)**; DH 14-21. No FIPS mode. No official CIS benchmark | GUI steps first; FRR `.conf` for BGP; no IPsec configuration CLI |
| Ubiquiti EdgeRouter | current EdgeOS (`edgeos`) | route-based `vtiN` or policy-based `tunnel N` prefixes | yes (`interface-route` via the VTI) | yes, VTI only (`set protocols bgp <asn>`) | AES-CBC and AES-GCM (`aes256gcm128`). No FIPS mode. No official CIS benchmark | `set vpn ipsec` CLI, Config Tree / GUI steps |
| F5 BIG-IP (lab-tested, see DESIGN section 20) | TMOS 15.1 / 16.1 / 17.1 (`bigip-17`), FIPS platform or FIPS-licensed VE (`bigip-fips`) | interface-mode IPsec: IPsec policy `mode interface`, 0.0.0.0/0 traffic selector, `net tunnels tunnel` + self IP | yes (TMOS interface routes to the tunnel) | yes (ZebOS `imish`, Routing Bundle licence, route domain dynamic routing) | **AES-CBC + SHA-2 for IKE and ESP** (lab: AES-GCM failed against strongSwan and FortiOS); IKEv2 child PFS = IKE DH group | `tmsh` + `imish` CLI, GUI steps, iControl REST bodies |

## Palo Alto management modes

The Palo Alto side has a **Management mode** selector: *Standalone firewall*, *Panorama-managed* and *Strata Cloud Manager-managed*.

- **Standalone**: unchanged lab-tested output (`set` CLI on the firewall, XML API, `commit`).
- **Panorama**: network objects in the template (`set template <T> config ...`), rules in the device group pre-rulebase
  (`set device-group <DG> pre-rulebase ...`), then `commit` on Panorama and `commit-all template-stack` / `commit-all shared-policy device-group`
  (CLI, XML API and GUI "Commit to Panorama" then "Push to Devices"). Optional template-stack variables (`$name-tun-ip`, `$name-local-ip`,
  `$name-peer-ip`) and firewall-specific overrides. Pre-checks: Panorama version >= firewall version (a later patch of the same train is a
  warning from 10.2.7), template in the template stack, firewall serial in the stack and the device group, virtual router / zone / interface
  present in the template (when the Panorama XML is imported).
- **Strata Cloud Manager**: the candidate lives in an SCM folder or snippet; GUI steps under Manage > Configuration > NGFW and Prisma Access,
  config API bodies (`/config/network/v1/...`, `/config/security/v1/security-rules`) and `POST /config/operations/v1/config-versions/candidate:push`.
  Routing goes on logical routers (Advanced Routing Engine). Pre-checks: folder or snippet given, PAN-OS 10.2.3+.

## Pre-checks added

`junos-st0`, `junos-commit`, `asa-tunnel`, `asa-bgp-policy` (BGP on a crypto map is an error), `asa-policy-based`, `asa-licence`, `cp-vti`,
`cp-route-based`, `sophos-xfrm`, `sophos-gui`, `sw-name`, `sw-bgp`, `fp-tunnel-id`, `fp-smc`, `cgf-vpnr`, `cgf-gui`, `unifi-vti`, `unifi-bgp-policy`, `unifi-policy-based`, `unifi-bgp`, `unifi-gui`, `er-vti`, `er-bgp-policy`, `er-policy-based`, `fips-no-mode`
(Sophos, Barracuda, UniFi, EdgeRouter), `sim-only`, `pano-version`, `pano-membership`, `pano-stack-missing`, `pano-template-not-in-stack`, `pano-dg-missing`,
`pano-device-not-in-stack`, `pano-device-not-in-dg`, `pano-vr-missing`, `pano-zone-missing`, `pano-if-missing`, `pano-push`, `scm-scope`,
`scm-version`, `scm-routing`, `scm-push`.

## Known gaps

- No offline syntax checker exists for these CLIs; syntax follows the documents below. JSON and XML API bodies are parsed in CI and
  the smc-python script is parsed by Python's `ast`.
- Field names in the FMC, SCM, Sophos and Barracuda API bodies differ between releases; the output tells you to GET an existing object first.
- Check Point: the Gaia VTI must match the peer object name exactly, and "Get Interfaces" is needed after adding it.
- SonicWall: the `tunnel-interface vpn` CLI form should be confirmed on the target firmware (the GUI steps are the primary path).
- Policy-based (crypto map) ASA pairs only with ends that can narrow selectors (PAN-OS proxy IDs, FTD policy-based, another crypto-map
  ASA, and the clouds that allow it); see TESTING.md. The same applies to policy-based UniFi and EdgeRouter tunnels.
- UniFi Site-to-Site VPN does not expose AES-GCM in the UI; the underlying strongSwan stack can do it only if the file under
  `/etc/ipsec.d` is edited, and the controller overwrites that. This tool does not generate that workaround.
- UniFi BGP is unsupported on the original UDM and on some UXG models; confirm the gateway is on the official supported list and UniFi OS 4.1.13+.


## Sources

- Juniper, route-based VPN with IKEv2: https://www.juniper.net/documentation/us/en/software/junos/vpn-ipsec/topics/topic-map/security-vpns-for-ikev2.html
- Juniper, Junos 24.4 Common Criteria guide, VPN combination matrix (FIPS mode algorithms): https://www.juniper.net/documentation/us/en/software/ccfips24.4/cc_security/cc-security/topics/concept/configuring-vpn-on-an-srx-concept.html
- Cisco ASA 9.20 VPN configuration guide, Virtual Tunnel Interface: https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-vti.html
- Cisco Secure Firewall Management Center REST API quick start 7.7: https://www.cisco.com/c/en/us/td/docs/security/firepower/770/API/REST/secure_firewall_management_center_rest_api_quick_start_guide_770.pdf
- Terraform provider for FMC, `fmc_vpn_s2s` (object model reference): https://registry.terraform.io/providers/CiscoDevNet/fmc/latest/docs/resources/vpn_s2s
- Check Point sk123602 (VTI / route-based VPN): https://support.checkpoint.com/results/sk/sk123602
- Check Point, VPN Tunnel Interface and BGP: https://sc1.checkpoint.com/documents/Infinity_Portal/WebAdminGuides/EN/SASE-Admin-Guide/SASE_Security/Topics/configuringcheckpointredundantipsectunnel/configuring_vpn_tunnel_interface_and_bgp.html
- Check Point management API, `vpn-community-star` fields (via the Ansible module docs): https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_vpn_community_star_module.html
- Sophos Firewall 20.0, route-based IPsec VPN: https://docs.sophos.com/nsg/sophos-firewall/20.0/help/en-us/webhelp/onlinehelp/administratorhelp/SiteToSiteVPN/IPsec/S2sVPNIPsecRouteBased/index.html
- Sophos Firewall 20.0, IPsec + BGP to AWS: https://docs.sophos.com/nsg/sophos-firewall/20.0/help/en-us/webhelp/onlinehelp/VirtualAndSoftwareAppliancesHelp/AWS/AWSVPNGatewayIPsecBGP/index.html
- Sophos Firewall 20.0, console BGP configuration: https://docs.sophos.com/nsg/sophos-firewall/20.0/help/en-us/webhelp/onlinehelp/CommandLineHelp/RouteConfiguration/BGPConfiguration/BGPConfigure/index.html
- Sophos Firewall 23.0 API, IPsec connection: https://docs.sophos.com/nsg/sophos-firewall/23.0/api/configure/vpn/ipsecconnection/
- SonicWall SonicOS 7 BGP / network routing: https://help.sonicwall.com/help/sw/eng/9300/26/2/3/content/Network_Routing.037.7.htm
- Forcepoint NGFW 7.0, route-based VPN: https://help.forcepoint.com/ngfw/en-us/7.0.1/GUID-F0647576-A0AE-4537-BE4F-CE11A957F68C.html
- Forcepoint NGFW 7.0, VPN to AWS how-to: https://help.forcepoint.com/ngfw/en-us/7.0.0/howto_deploy_aws/GUID-35B15F2B-E4A9-4597-945B-4DF08886B739.html
- Forcepoint, BGP peering: https://help.forcepoint.com/smcaas/onlinehelp/guid-7dc98aae-a7d9-4dcb-821a-1a5160e54b02.html
- smc-python, route-based VPN module: https://fp-ngfw-smc-python.readthedocs.io/en/stable/_modules/smc/vpn/route.html
- Barracuda CloudGen Firewall, BGP over IKEv2 to Azure: https://campus.barracuda.com/product/cloudgenfirewall/doc/170820111/
- Barracuda CloudGen Firewall, routed (next-hop) VPN: https://campus.barracuda.com/product/cloudgenfirewall/doc/98210165/
- Palo Alto, Panorama management compatibility (Panorama same or later; same-train patch rule from 10.2.7): https://docs.paloaltonetworks.com/compatibility-matrix/reference/panorama/panorama-management-compatibility
- Palo Alto, template and template-stack variables: https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-templates-and-template-stacks/configure-template-or-template-stack-variables
- Palo Alto, firewall-specific variable overrides: https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-templates-and-template-stacks/override-a-template-setting/override-a-template-stack-setting-using-variables
- Strata Cloud Manager config API release notes (folder / snippet / device in the body, base paths): https://pan.dev/scm/docs/release-notes/
- Strata Cloud Manager, push candidate configuration: https://pan.dev/scm/api/config/ngfw/operations/push-candidate-config-versions/
- Strata Cloud Manager, folders: https://pan.dev/scm/api/config/ngfw/setup/list-folders/
- Zscaler ZIA supported IPsec parameters (used by the interop model): https://help.zscaler.com/zia/understanding-ipsec-vpns
- UniFi Gateway, site-to-site IPsec with third-party gateways (route- vs policy-based, IKEv2, DH, PFS, NAT identity): https://help.ui.com/hc/en-us/articles/7983431932439-UniFi-Gateway-Site-to-Site-IPsec-VPN-with-Third-Party-Gateways-Advanced
- UniFi Gateway, site-to-site IPsec (overview, Settings > VPN): https://help.ui.com/hc/en-us/articles/360002426234-UniFi-Gateway-Site-to-Site-IPsec-VPN
- UniFi BGP (FRR file upload, supported models, UniFi OS 4.1.13+, route-maps after the router bgp block): https://help.ui.com/hc/en-us/articles/16271338193559-UniFi-Border-Gateway-Protocol-BGP
- EdgeRouter, route-based site-to-site IPsec (VTI, ike-group / esp-group, encryption including AES-GCM): https://help.uisp.com/hc/en-us/articles/22591201033751-EdgeRouter-Route-Based-Site-to-Site-IPsec-VPN
- EdgeRouter, route-based VPN to AWS VPC (VTI + BGP over IPsec): https://help.uisp.com/hc/en-us/articles/22591185486743-EdgeRouter-Route-Based-Site-to-Site-VPN-to-AWS-VPC-BGP-over-IKEv1-IPsec
- CIS benchmark catalog (no UniFi or EdgeRouter benchmark listed, 29 Nov 2026): https://www.cisecurity.org/cis-benchmarks
