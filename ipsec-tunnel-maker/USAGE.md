# Usage

1. **Open** `ipsec-tunnel-maker.html`. Click **Examples** in the header to search and filter a gallery of every supported vendor pair and common scenarios (static/BGP, route- vs policy-based, IKEv1/IKEv2, each cloud and Zscaler, CIS L1/L2, PAN management modes, Ubiquiti, BIG-IP). Each preset shows whether it was lab-tested or simulated, and any vendor limitations; clicking **Load** fills the form. The same designs are also on disk in [`examples/`](examples/), with an index in [`examples/README.md`](examples/README.md).
2. **Shared values:**
   - a tunnel name (the stem for every object name)
   - a crypto profile (*Best practice*, *FIPS 140-3 aligned* or *Custom*)
   - routing (static for now)
   - the management networks that must never be overlapped (for example `172.16.1.0/24`)
   - NAT-T and DPD
3. **Pre-shared key:** type one, or click **Generate 40-character PSK**. It stays in memory. Output shows `<PSK>` unless you tick *Put the PSK into the output*.
4. **Side A / Side B:**
   - Choose the vendor and the **capability**, which is what that device actually accepts. For example, pick *FortiGate 7.4 strong-crypto* for a unit with `strong-crypto` on, or *Catalyst 8000V with no licence boot level*.
   - Fill in the underlay interface and address, the tunnel interface and its /30, the protected networks, and an optional test loopback.
   - Vendor fields:
     - FortiGate: VDOM, LAN interface.
     - PAN-OS: virtual router, vsys, zones, management profile.
     - Panorama: template, template stack, device group.
     - FTD: zones.
     - IOS XE: VRF.
   - The small grey labels show each vendor's word for the same thing.
5. **Optional backup import:** each side has its own upload box that says what to export from that vendor and how. Drop a FortiGate `.conf` or a PAN-OS / Panorama XML export on its side (an AWS VPN download on the cloud side). Interfaces, zones, VRs, templates and device groups then appear as suggestions. **Clear loaded data** forgets them. Nothing is stored.
6. **Pre-checks:** fix every red error. Yellow warnings and blue notes explain lab-proven pitfalls. For example, FortiOS ignores IKE until the tunnel's firewall policy is enabled.
7. **Output:** pick a side, then a tab:
   - **CLI:** paste in configuration mode. On PAN-OS, run `commit` afterwards. On Panorama, commit and then push the template stack and the device group. On IOS XE, run `write memory` once it works.
   - **GUI steps:** click-by-click.
   - **API:**
     - FortiOS REST v2 bodies. Use these to set the phase 1 PSK without the SSH "enter psksecret again" prompt.
     - PAN-OS XML API calls, one per object.
     - Cisco FDM REST bodies.
   - **Verify:** show commands and a sourced ping.
   - **Rollback:** deletes the new objects in reverse order. Keep a full backup as the real restore point.

   Use **Copy** or **Download .txt** to take the output away.
8. **Save design** downloads JSON without the PSK. **Load design** restores it.
9. **Cloud / SASE peer:** set side B's vendor to *Cloud / SASE provider*, then pick the provider and gateway type (for example AWS
   transit gateway, Azure active-active, Prisma Access Remote Network). Edit each tunnel's cloud public IP and inside /30 (from the
   provider console once the gateway exists), add or remove tunnels within what the provider allows, and set the cloud networks.
   Side A's output then has one block per tunnel plus failover/ECMP, steering and MTU/MSS. Side B has **Native CLI**, **Console
   GUI** and **Terraform** tabs. For AWS, drop the downloaded configuration file (Generic, Fortinet, Palo Alto or Cisco format) on
   the drop zone to fill the tunnels; its PSKs stay in memory and show masked. See [docs/CLOUD.md](docs/CLOUD.md).
10. **Site names (optional):** a site / customer name per side replaces the vendor name in headers and file names and drives the
    object-name stem, for example `ITM-Chicago-Dallas`. Untick the `ITM-` prefix if you do not want it.
11. **CIS (optional):** with *Best practice*, set *CIS benchmark alignment* to Level 1 or Level 2. A **CIS** tab appears per side with the benchmark items, what this output already does, and the commands for the rest (for example narrowing the tunnel rules' services after testing). See [docs/CIS.md](docs/CIS.md).
12. **Export .xlsx** saves the whole design as an Excel workbook for records. The PSK stays `<PSK>` unless you tick *Include the PSK in the workbook*.
13. The footer shows the version and build date; **Get the latest version** opens the download page.

## Tips from the lab
- FortiGate with `strong-crypto`: phase 1 accepts only AES-256-CBC with SHA-2. With *Best practice*, the tool drops IKE to AES-256-CBC/SHA-384 for both ends and keeps AES-256-GCM for ESP.
- PAN-OS tunnel and loopback interfaces need a ping-only management profile, or pings to them are dropped. The tool always adds one.
- PAN-OS XML API: send the static route as one call with its destination, interface and next hop. A destination on its own is rejected at commit.
- Catalyst 8000V: with no `license boot level`, there are no `crypto ikev2` or `crypto ipsec` commands. Set `license boot level network-essentials` (or higher), `write memory` and `reload` first.
