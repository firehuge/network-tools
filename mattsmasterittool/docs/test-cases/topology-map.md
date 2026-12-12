# Topology map from every source, with a dark-mode canvas (MMIT 0.29.0)

**What it proves:** the topology map (/topology) is useful on a lab that has no SNMPv3 credentials. "Collect now" reads every source MMIT already has, read-only, and draws what it finds:

- **SNMPv3** where an asset has credentials (LLDP, CDP, ARP, MAC tables).
- **Device API** through the asset's saved read-only connection (never the write credential): PAN-OS firewalls, FortiGate, F5 BIG-IP, Cisco FTD. Panorama is skipped.
- **SSH** read-only show commands with short timeouts: Cisco IOS-XE, VyOS, MikroTik, pfSense.
- **Stored configuration backups**, parsed offline (latest per asset; Panorama templates skipped): interface addresses and static-route next hops.
- **IPAM subnets** and shared networks inferred from interface addresses, drawn as LAN hub nodes.
- **IPsec tunnels** (managed to managed is one link; a partner MMIT does not manage becomes an external-partner node; no keys), **DCIM cables** and the neighbor API.

Collection is never automatic unless "Collect automatically" is ticked (off by default, never at startup).

Live run: 2026-12-11, about 7:45-8:15 PM CT, on the MMIT test server (0.29.0, non-root mmit user). No lab device was changed: every read was a show command or a read-only API call.

## Setup

- The lab already had saved read-only connections: six API devices (two PA-VMs, PA-440, FortiGate, F5 BIG-IP, Cisco FTDv) and four SSH devices (Cisco C8000V, VyOS, MikroTik CHR, pfSense). Panorama has an API connection too and must be skipped.
- No asset had SNMPv3 credentials. This is the situation that used to give "Collected 0 device(s), 0 failed, 0 links".
- Ten stored configuration backups. IPAM held two real subnets.
- All 3 built-in scan schedules and the certificate schedule were **off**. topo_enabled was off.

## Steps and results

1. **Collect now.** The banner lists what ran: "SNMPv3: 0 (no asset has SNMPv3 credentials) · Device API: 6 ok · SSH: 4 ok · Config backups: 10 parsed · IPAM subnets: 2 · DCIM cables: 0 · IPsec tunnels: 0 · Links: 86". The run took about 7 seconds. 0 failures, 0 tracebacks.
2. **Per-source rows.** Every asset has one row per source (device-api, ssh, config); one source never overwrote another. Panorama has a config row with no interfaces or routes and no links of its own (its template objects are not the managed firewalls').
3. **Map content.** 45 nodes (41 devices and hosts, 4 subnet hubs) and 86 links: 17 shared point-to-point (/30) links between the lab firewalls, routers and the F5, 17 static-route next-hop links (including the unmanaged default gateways), and 52 LAN-subnet memberships on four subnet hubs (the two IPAM subnets, the shared lab management network inferred from interface addresses, and one more inferred network). Each point-to-point link is labelled with every source that saw it (for example "Device API+SSH+Config backup").
4. **Cisco C8000V.** The first SSH attempt over exec channels was dropped by the router (EOFError), so MMIT retries once as a single interactive read-only session and splits the output per command. After that: 11 ARP entries, 16 interfaces, 48 routes.
5. **LLDP and CDP.** The lab devices do not run LLDP or CDP neighbor discovery, so those tables were empty (0 neighbors). The map therefore comes from interface addresses, ARP, routes and IPAM. Nothing was enabled on any device to change that. ARP-only links are hidden when both devices share a hub or already have a stronger link.
6. **Dark mode.** The canvas, nodes, labels, legend and tooltip use the theme variables, so the white box is gone. 9 legend entries; each link type has its own colour and style; hover shows the source and interface/IP details; drag, zoom, pan, Re-layout, the site filter and JSON export still work.
7. **Page and JSON.** /topology renders the embedded graph (45 nodes, 86 edges) and /topology.json returns the same numbers. The header shows how many assets each source can use.
8. **Safety checks.** Only api (never api_write) and ssh connections are candidates; the tenant and CMDB-host guards refuse a connection whose host is not the asset's address; Panorama and demo assets are skipped; demo subnets are not drawn. Tests prove each of these.

## Bugs found and fixed during the live run

1. An IOS-XE router that refuses exec channels returned nothing. Fix: one interactive-session retry (test: tests/test_topo_multisource.py).
2. A page-template typo escaped the end of the embedded-graph script tag. Fix, plus a test that the script tags are balanced.
3. Link labels repeated a source ("Config backup+Config backup"). Fix: each source once, in a fixed order.

## Tests

- tests/test_topo_multisource.py covers every parser (live and stored-config), link inference, per-source storage, the old-table migration, IPsec, the banner, the safety guards, the theme-variable template and "off by default".
- E2E: e2e_nav, e2e_topo, e2e_dcim, e2e_ipsec, e2e_tenancy_foundation, e2e_authz_matrix and the page crawl pass.

## Not tested live

SNMPv3 against a real device (no credentials in the lab), a live IPsec tunnel between managed devices (no tunnel records in the lab, covered by tests), and LLDP/CDP/MNDP tables on a real device (not running in the lab; the parsers are covered by recorded-shape tests).


# 0.29.1: view filters, tiered layout, per-source toggles and exports

**What it proves:** the topology map is clean enough to present, and what is on screen can be taken away as a picture, a Visio file or a Lucidchart import.

Live run: 2026-12-11, about 8:05-8:30 PM CT, on the MMIT test server (0.29.1, non-root mmit user). Same lab data as above (45 nodes, 86 links). Nothing on any device was changed; no scan or collection schedule was turned on.

## Steps and results

1. **Link-type pills.** The legend is a row of nine check-box pills with counts, in alphabetical order (ARP / MAC, CDP, DCIM cable, IPsec tunnel, LLDP, MikroTik MNDP, On LAN subnet, Route next hop, Shared /30 or /31). Switching LAN subnet off left 34 links; the choice is stored in the browser's local storage. Turning Route next hop off as well left 17 links.
2. **Node filters.** "Network core only" showed 8 nodes and 29 links (firewalls, routers, load balancer; hubs, hosts and isolated nodes hidden). Hide isolated nodes after switching the LAN layer off dropped 45 nodes to 10, so no loose host dots remain. Show servers / hosts and Show subnet hubs each toggle their own layer (15 and 41 nodes left). The preset box switches to "Custom" when the check boxes no longer match a preset.
3. **Tiered (Clean) layout.** Rows: firewalls and partners (6), routers / switches / load balancers (5), subnet hubs (4), servers / hosts (30, wrapped into three lines). 0 overlapping labels. Force (Spread) also finished with 0 overlapping labels, and Re-layout gives the same result every time. Fit to view and Reset layout (forgets dragged positions) work in both modes.
4. **Collection sources.** With only Config backups and IPAM ticked, Collect now took about 1 second: "SNMPv3: off · Device API: off · SSH: off · Config backups: 10 parsed · IPAM subnets: 2 · DCIM cables: off · IPsec tunnels: off · Links: 76". The stored device-API and SSH rows kept their old timestamps, so no device was contacted. With only SSH ticked the banner read "SSH: 4 ok" and the map showed 33 links. With every source back on: 6 API + 4 SSH ok, 10 config parsed, 86 links, about 7 seconds. Unticking every source is refused.
5. **Visio export.** /topology/export.vsdx returned a 9-part package that is valid XML throughout. The full map has 131 shapes (45 devices + 86 connectors) and 86 glued connectors; "Network core only" has 37 shapes and 29 connectors; hiding route links removes exactly those connectors. LibreOffice (Visio import) rendered all of them: red rectangles for firewalls, blue ellipses for routers, a purple hexagon for the load balancer, grey dashed boxes for subnets, green boxes for hosts, link colours matching the legend, readable two-line labels (name and address).
6. **Lucidchart CSV.** /topology/export/lucid.csv has the standard header (Id, Name, Shape Library, Page ID, Contained By, Group, Line Source, Line Destination, Source Arrow, Destination Arrow, Status, Text Area 1), one Page row, 45 shape rows and 86 Line rows for the full map (8 and 29 for core only).
7. **Image exports.** In Edge (dark and light themes): SVG is standalone (no CSS variables or classes, theme background filled), PNG and JPEG are 2x with the theme background (the JPEG is not black), the optional title and legend can be switched off, and the file names carry the date. The Export menu lists JPEG, JSON, Lucidchart CSV, PNG, SVG, Visio (.vsdx).

## Tests

tests/test_topo_multisource.py now also covers: every per-source toggle (Config backups, SSH, IPAM / DCIM / IPsec off; nothing off the list is touched), the saved-source behaviour of Collect now / Save only / a per-asset re-collect, the node filters and presets, the tiered layout (row order and no label overlap with a 40-host row), the .vsdx package (required parts, valid XML, a shape per device, a glued connector per link, distinct styling, positions and filters honoured, empty map) and the Lucidchart CSV (header, Page row, shape and Line rows, Ids), plus the page controls. tests/e2e_topo.py downloads both exports while logged in and exercises the sources panel.
