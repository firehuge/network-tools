/* IPSEC Tunnel Maker core: model, crypto profiles, capability tables, renderers, pre-checks, importers.
 * Pure functions only. Runs in the browser (inlined into the page) and in Node (tests).
 * No network APIs, no storage. Secrets: the PSK is never stored; output uses the placeholder <PSK>
 * unless the caller passes the key explicitly for a one-off render. */
(function (root, factory) {
  const ITM = factory();
  if (typeof module === "object" && module.exports) { module.exports = ITM; require("./vendors.js")(ITM); require("./bigip.js")(ITM); require("./panmgmt.js")(ITM); require("./ubiquiti.js")(ITM); require("./cloud.js")(ITM); require("./cis.js")(ITM); require("./xlsx.js")(ITM); require("./importguide.js")(ITM); }
  else root.ITM = ITM; // the browser build loads vendors.js, panmgmt.js and cloud.js after this file; each installs itself on window.ITM
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  const VERSION = "0.5.7";
  const BUILD_DATE = "2026-12-05"; // bump with VERSION when cutting a build
  // The one place the "Get the latest version" link lives (placeholder until the public mirror is approved).
  const LATEST_URL = "https://github.com/firehuge/network-tools/tree/main/ipsec-tunnel-maker";
  const PSK_PLACEHOLDER = "<PSK>";

  // ---------------------------------------------------------------- IP helpers
  function ipToInt(s) {
    const p = String(s).trim().split(".");
    if (p.length !== 4) return null;
    let n = 0;
    for (const x of p) {
      if (!/^\d{1,3}$/.test(x)) return null;
      const v = +x;
      if (v > 255) return null;
      n = n * 256 + v;
    }
    return n;
  }
  function intToIp(n) {
    return [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
  }
  function maskInt(len) { return len === 0 ? 0 : (2 ** 32 - 2 ** (32 - len)); }
  function parseCidr(s) {
    if (!s) return null;
    const m = String(s).trim().match(/^(\d+\.\d+\.\d+\.\d+)(?:\/(\d{1,2}))?$/);
    if (!m) return null;
    const ip = ipToInt(m[1]);
    const len = m[2] === undefined ? 32 : +m[2];
    if (ip === null || len > 32) return null;
    const mk = maskInt(len);
    const net = len === 0 ? 0 : ip - (ip % 2 ** (32 - len));
    return { addr: m[1], ip, len, mask: intToIp(mk), net, netAddr: intToIp(net), cidr: intToIp(net) + "/" + len,
      last: net + 2 ** (32 - len) - 1 };
  }
  function overlaps(a, b) {
    const x = typeof a === "string" ? parseCidr(a) : a;
    const y = typeof b === "string" ? parseCidr(b) : b;
    if (!x || !y) return false;
    return x.net <= y.last && y.net <= x.last;
  }
  function ipOnly(s) { const c = parseCidr(s); return c ? c.addr : ""; }

  // ---------------------------------------------------------------- crypto vocabulary
  // Vendor-neutral names used by the model.
  const ENC = ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"];
  const INTEG = ["sha512", "sha384", "sha256"];
  const DH = [21, 20, 19, 16, 15, 14];

  const PROFILES = {
    "best-practice": {
      label: "Best practice",
      ike: { enc: "aes-256-gcm", integ: "sha384", dh: 20, life: 28800 },
      esp: { enc: "aes-256-gcm", integ: "none", pfs: 20, life: 3600 },
      fallback: { "aes-256-gcm": "aes-256-cbc", "aes-128-gcm": "aes-128-cbc" },
      notes: ["IKEv2 only; AEAD where both ends support it; PFS with the IKE group (RFC 8247, NIST SP 800-77r1)."],
    },
    fips: {
      label: "FIPS 140-3 aligned",
      ike: { enc: "aes-256-cbc", integ: "sha384", dh: 20, life: 28800 },
      esp: { enc: "aes-256-gcm", integ: "none", pfs: 20, life: 3600 },
      fallback: { "aes-256-gcm": "aes-256-cbc" },
      notes: [
        "Algorithm set aligned with FIPS 140-3 (SP 800-77r1, SP 800-56A r3). It does not make a device FIPS compliant:",
        "each device must also run in its validated FIPS-CC mode (FortiOS: config system fips-cc; PAN-OS: FIPS-CC from maintenance mode, which resets the device).",
        "Use a PSK of 32+ random characters (FortiOS 7.6.1+ FIPS requires at least 14) or ECDSA P-384 certificates.",
      ],
    },
    custom: { label: "Custom", ike: null, esp: null, fallback: {}, notes: ["Custom algorithms: check them against the pre-checks below."] },
  };

  // Capability tables: what each device class accepts. Keys are model vocabulary.
  const CAPS = {
    "fortigate-74": {
      label: "FortiGate, FortiOS 7.4 (normal crypto)", vendor: "fortigate",
      ikeEnc: ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"], espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
    },
    "fortigate-74-strong": {
      label: "FortiGate 7.4 strong-crypto / Security Level High (lab 61E)", vendor: "fortigate",
      ikeEnc: ["aes-256-cbc"], espEnc: ["aes-256-gcm", "aes-256-cbc"], dh: [14, 15, 16, 19, 20, 21],
      note: "Lab FortiGate 61E (7.4.9, strong-crypto) offers only aes256-sha256/384/512 for the IKE SA; aes256gcm is refused in phase 1.",
    },
    "fortigate-fipscc": {
      label: "FortiGate 7.4.4+ in FIPS-CC mode", vendor: "fortigate",
      ikeEnc: ["aes-256-gcm", "aes-256-cbc"], espEnc: ["aes-256-gcm", "aes-256-cbc"], dh: [14, 15, 16, 19, 20, 21],
    },
    "panos-11": {
      label: "PAN-OS 10.2/11.x (normal mode)", vendor: "panos",
      ikeEnc: ENC, espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
    },
    "panos-fipscc": {
      label: "PAN-OS 11.1 FIPS-CC mode", vendor: "panos",
      ikeEnc: ENC, espEnc: ENC, dh: [14, 15, 16, 19, 20],
      note: "DH group 21 is not on the PAN-OS 11.1 FIPS-CC list.",
    },
    "ftd-licensed": {
      label: "Cisco FTD 7.x, registered with Export-Controlled Features", vendor: "ftd",
      ikeEnc: ENC, espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
    },
    "ftd-eval": {
      label: "Cisco FTD 7.x, evaluation / no export-controlled licence", vendor: "ftd",
      ikeEnc: [], espEnc: [], dh: [14], restricted: true,
      note: "Lab finding (FTDv 7.4.2, Smart License type BASE, compliant=false): FDM accepts AES / AES-GCM IKEv2 policies and IPsec proposals but flags them cryptoRestricted=true (built-in AES-GCM-NULL-SHA and AES-SHA-SHA are also restricted). Only the built-in DES-SHA-SHA policy is unrestricted. A custom DES IKEv2 policy is rejected: \"The following encryption algorithms are not supported in IKEv2 policies when strong encryption is enabled: DES.\" Register in Smart Licensing and enable Export-Controlled Features before relying on AES VPN. A live tunnel was not deployed (pre-existing non-ITM pending changes; FTD deploys are global).",
    },
    "iosxe-17": {
      label: "Cisco IOS XE 17.x (Catalyst 8000V / ISR / ASR)", vendor: "iosxe",
      ikeEnc: ENC, espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
      note: "Catalyst 8000V needs a licence boot level (network-essentials or higher) before any crypto command exists; throughput is limited by the throughput level (lab: 20000 kb/s), and above 250 Mbps aggregate it needs HSECK9.",
    },
  };
  CAPS["routeros-7"] = {
    label: "MikroTik RouterOS 7.x (CHR / RB / CCR)", vendor: "routeros",
    ikeEnc: ["aes-256-cbc", "aes-128-cbc"], espEnc: ENC, espInteg: ["sha256", "sha512"], dh: [14, 15, 16, 19, 20, 21],
    note: "RouterOS IKE (phase 1) offers AES-CBC only, not AES-GCM; ESP supports AES-GCM. ESP integrity for CBC is sha1/sha256/sha512 (no sha384). There is no route-based VTI: the tunnel is a policy whose source is this side's own addresses, so each tunnel to a different peer needs its own source networks.",
  };
  CAPS["pfsense-2"] = {
    label: "pfSense CE 2.7+ / Plus (strongSwan 6)", vendor: "pfsense",
    ikeEnc: ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"], espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
    note: "pfSense IPsec uses a Routed (VTI) Phase 2, which becomes an ipsecN interface you assign and route over (gateway + static routes). BGP needs the FRR package. A non-root admin cannot write the config from the shell: use the GUI (or root + pfSsh.php).",
  };
  CAPS["vyos-rolling"] = {
    label: "VyOS 1.4 / 1.5 / rolling (strongSwan + FRR)", vendor: "vyos",
    ikeEnc: ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"], espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
    note: "VyOS route-based IPsec uses a VTI (interface vtiN) with 0.0.0.0/0 selectors, like the other route-based devices. Routing is FRR (static and BGP).",
  };
  CAPS["iosxe-c8kv-nolicence"] = {
    label: "Catalyst 8000V with no licence boot level (lab default)", vendor: "iosxe",
    ikeEnc: [], espEnc: [], dh: [], restricted: true,
    note: "Lab finding (17.18.05): with no 'license boot level' the router has no crypto ikev2 / crypto ipsec commands at all (show crypto offers only ha, key, pki). Set 'license boot level network-essentials addon dna-essentials' (the command is incomplete without the addon keyword), write memory and reload first.",
  };
  const DEFAULT_CAPS = { fortigate: "fortigate-74", panos: "panos-11", panorama: "panos-11", ftd: "ftd-licensed", iosxe: "iosxe-17", routeros: "routeros-7", vyos: "vyos-rolling", pfsense: "pfsense-2" };

  // ---------------------------------------------------------------- terminology (shown inline in the form)
  const TERMS = {
    ike: { fortigate: "Phase 1 (vpn ipsec phase1-interface)", panos: "IKE Gateway + IKE Crypto profile", ftd: "IKEv2 Policy (+ connection profile)", iosxe: "crypto ikev2 proposal + policy + profile", routeros: "IPsec profile + peer + identity (ike2)", vyos: "vpn ipsec ike-group (+ site-to-site peer)", pfsense: "VPN > IPsec > Phase 1 (IKEv2)" },
    esp: { fortigate: "Phase 2 (vpn ipsec phase2-interface)", panos: "IPSec Tunnel + IPSec Crypto profile", ftd: "IKEv2 IPsec Proposal", iosxe: "crypto ipsec transform-set + ipsec profile", routeros: "IPsec proposal", vyos: "vpn ipsec esp-group", pfsense: "VPN > IPsec > Phase 2, mode Routed (VTI)" },
    pfs: { fortigate: "phase2 pfs + dhgrp", panos: "IPSec Crypto profile DH group", ftd: "Connection profile: Diffie-Hellman group (PFS)", iosxe: "ipsec profile: set pfs groupN", routeros: "proposal pfs-group", vyos: "esp-group pfs dh-groupN", pfsense: "Phase 2 PFS Key Group" },
    selectors: { fortigate: "Phase 2 selectors (src/dst subnet)", panos: "Proxy IDs", ftd: "Local/Remote networks (crypto map) or none (VTI)", iosxe: "Traffic selectors (any/any for a VTI)", routeros: "IPsec policy src/dst address (source = own networks, destination 0.0.0.0/0)", vyos: "None (route-based VTI, 0.0.0.0/0)", pfsense: "None (VTI: local/remote tunnel address)" },
    tunnelIf: { fortigate: "Tunnel interface (named after phase 1)", panos: "tunnel.N interface", ftd: "Virtual Tunnel Interface (VTI)", iosxe: "interface TunnelN (tunnel mode ipsec ipv4)", routeros: "Empty bridge that carries the /30 tunnel address", vyos: "interfaces vti vtiN", pfsense: "ipsecN VTI interface (assigned as OPTn)" },
    underlay: { fortigate: "Phase 1 interface + local-gw", panos: "IKE Gateway local address (interface + IP)", ftd: "Outside / VPN access interface", iosxe: "tunnel source interface + IKEv2 policy match address local", routeros: "IPsec peer local-address + ether interface", vyos: "site-to-site peer local-address (+ vpn ipsec interface)", pfsense: "Phase 1 Interface (e.g. LAN/WAN)" },
    zone: { fortigate: "Interface (or zone) in firewall policy", panos: "Security zone", ftd: "Security zone", iosxe: "Zone-based firewall zone (optional)", routeros: "Firewall filter / interface list (optional)", vyos: "Firewall zone / rule set (optional)", pfsense: "Firewall rules on the IPsec tab / OPTn" },
    dpd: { fortigate: "Dead peer detection", panos: "Liveness check (IKEv2)", ftd: "DPD (default on)", iosxe: "IKEv2 profile dpd", routeros: "IPsec profile dpd-interval", vyos: "ike-group dead-peer-detection", pfsense: "Phase 1 Dead Peer Detection" },
    vr: { fortigate: "VDOM routing table", panos: "Virtual router", ftd: "Virtual router (Global)", iosxe: "VRF (global table by default)", routeros: "Routing table (main)", vyos: "VRF (default table)", pfsense: "Default gateway table (System > Routing)" },
  };
  const VENDOR_KEY = (v) => (v === "panorama" || v === "scm" ? "panos" : v);

  // ---------------------------------------------------------------- model
  function defaultModel() {
    return {
      version: 1,
      name: "ITM-TUN",
      profile: "best-practice",
      ikeVersion: "ikev2",
      custom: { ike: { enc: "aes-256-cbc", integ: "sha256", dh: 20, life: 28800 }, esp: { enc: "aes-256-cbc", integ: "sha256", pfs: 20, life: 3600 } },
      natT: false,
      dpd: true,
      existingTunnel: false,
      natExempt: false,
      mgmtNets: ["172.16.1.0/24"],
      routing: { type: "static", bgp: { asA: 65001, asB: 65002, advertise: true } },
      sides: [
        { vendor: "fortigate", label: "", caps: "fortigate-74", underlayIf: "wan1", underlayIp: "198.51.100.1/30",
          tunnelIf: "ITM-TUN", tunnelIp: "169.254.10.1/30", localNets: ["10.1.0.0/24"], lanIf: "internal", vdom: "root",
          testLoopback: null, blackhole: true },
        { vendor: "panos", label: "", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: "198.51.100.2/30",
          tunnelIf: "tunnel.10", tunnelIp: "169.254.10.2/30", localNets: ["10.2.0.0/24"], zoneLan: "trust", zoneVpn: "",
          vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", testLoopback: null },
      ],
    };
  }
  const clone = (o) => JSON.parse(JSON.stringify(o));
  // JSON for "Save design": never includes a PSK.
  function exportModel(m) { const c = clone(m); delete c.psk; return JSON.stringify(c, null, 2); }
  function importModel(text) {
    const m = JSON.parse(text);
    if (!m || !Array.isArray(m.sides) || m.sides.length !== 2) throw new Error("Not an IPSEC Tunnel Maker design file");
    delete m.psk;
    return Object.assign(defaultModel(), m);
  }

  // ---------------------------------------------------------------- side display names and site names
  // Each side is shown by its vendor / landing device. An optional per-side siteName (customer or site, e.g. "Acme HQ")
  // replaces the label in section headers and, unless siteNaming is false, drives the generated object names:
  // [ITM-]<siteA>-<siteB>, sanitized to letters, digits, dot, dash and underscore, at most 31 characters.
  const VENDOR_LABELS = { fortigate: "FortiGate", panos: "Palo Alto PAN-OS", panorama: "Palo Alto PAN-OS (Panorama)", ftd: "Cisco FTD", iosxe: "Cisco IOS XE",
    routeros: "MikroTik RouterOS", vyos: "VyOS", pfsense: "pfSense", cloud: "Cloud",
    junos: "Juniper SRX (Junos)", asa: "Cisco ASA", checkpoint: "Check Point", sophos: "Sophos Firewall", sonicwall: "SonicWall", forcepoint: "Forcepoint NGFW",
    barracuda: "Barracuda CloudGen", bigip: "F5 BIG-IP", scm: "Palo Alto PAN-OS (Strata Cloud Manager)", unifi: "UniFi Gateway (UDM / UXG / UCG)", edgerouter: "Ubiquiti EdgeRouter (EdgeOS)" };
  // Vendor-specific side fields and their defaults. Switching a side's vendor resets exactly these (vendor-neutral fields
  // such as addresses, protected networks, site name and test loopback address are kept).
  const VENDOR_DEFAULTS = {
    fortigate: { underlayIf: "wan1", tunnelIf: "", lanIf: "internal", vdom: "root", bgpRouterId: "", blackhole: true },
    panos: { underlayIf: "ethernet1/1", tunnelIf: "tunnel.10", zoneLan: "trust", zoneVpn: "", vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "" },
    panorama: { underlayIf: "ethernet1/1", tunnelIf: "tunnel.10", zoneLan: "trust", zoneVpn: "", vr: "default", vsys: "vsys1", multiVsys: false, mgmtProfile: "", template: "ITM-TPL", templateStack: "ITM-STACK", deviceGroup: "ITM-DG" },
    ftd: { underlayIf: "outside", tunnelIf: "1", zoneLan: "inside_zone", zoneVpn: "VPN" },
    iosxe: { underlayIf: "GigabitEthernet2", tunnelIf: "Tunnel10", vrf: "", ikePolicy: "", blackhole: true },
    routeros: { underlayIf: "ether1", tunnelIf: "ITM-T10", blackhole: true },
    vyos: { underlayIf: "eth1", tunnelIf: "vti10", blackhole: true },
    pfsense: { underlayIf: "wan", tunnelIf: "ipsec1", blackhole: true },
    scm: { underlayIf: "ethernet1/1", tunnelIf: "tunnel.10", zoneLan: "trust", zoneVpn: "", vr: "default", mgmtProfile: "", folder: "All Firewalls" },
    junos: { underlayIf: "ge-0/0/0.0", tunnelIf: "st0.10", zoneLan: "trust" },
    asa: { underlayIf: "outside", tunnelIf: "Tunnel10", zoneLan: "inside" },
    checkpoint: { underlayIf: "eth1", tunnelIf: "vpnt10" },
    sophos: { underlayIf: "PortB", tunnelIf: "xfrm1" },
    sonicwall: { underlayIf: "X1", tunnelIf: "ITM_TI" },
    forcepoint: { underlayIf: "Interface 0", tunnelIf: "1000" },
    barracuda: { underlayIf: "port1", tunnelIf: "vpnr10" },
    unifi: { underlayIf: "WAN1", tunnelIf: "vti64" },
    edgerouter: { underlayIf: "eth0", tunnelIf: "vti0", blackhole: true },
    bigip: { underlayIf: "external", underlaySelf: "", tunnelIf: "ITM-TUN", lanIf: "internal", routeDomain: 0 },
  };
  const VENDOR_FIELDS = [...new Set(Object.values(VENDOR_DEFAULTS).flatMap(Object.keys))];
  const LOOPBACK_NAMES = { fortigate: "ITM-LB", panos: "loopback.10", panorama: "loopback.10", ftd: "", iosxe: "Loopback10", routeros: "ITM-LB", vyos: "dum10", pfsense: "lo0", unifi: "", edgerouter: "lo", bigip: "ITM-LO" };
  // Returns a new side for vendor `to`. `memory` (optional, UI-held) maps vendor -> fields the user edited while that
  // vendor was selected; those come back when the user returns to the vendor. A label equal to a vendor label is cleared
  // so the new vendor's label is shown.
  function switchVendor(side, to, memory) {
    const from = side.vendor, n = clone(side);
    if (memory && from) memory[from] = Object.assign({}, memory[from] || {}, Object.fromEntries(VENDOR_FIELDS.filter((k) => k in side && side[k] !== (VENDOR_DEFAULTS[from] || {})[k]).map((k) => [k, side[k]])));
    VENDOR_FIELDS.forEach((k) => delete n[k]);
    Object.assign(n, clone(VENDOR_DEFAULTS[to] || {}), memory && memory[to] ? clone(memory[to]) : {});
    n.vendor = to; n.caps = DEFAULT_CAPS[to];
    if (!n.label || Object.values(VENDOR_LABELS).includes(n.label)) n.label = "";
    if (n.testLoopback && n.testLoopback.name) n.testLoopback = Object.assign({}, n.testLoopback, { name: LOOPBACK_NAMES[to] || "" });
    delete n.proxyIds;
    return n;
  }
  // FIPS notes for the vendors in this design only.
  const FIPS_MODE = {
    fortigate: "FortiOS: config system fips-cc (set status enable), which reboots and erases the configuration.",
    panos: "PAN-OS: FIPS-CC mode from maintenance mode, which resets the device to factory defaults.",
    panorama: "Panorama-managed PAN-OS: FIPS-CC mode on each firewall (and Panorama) from maintenance mode, which resets the device.",
    ftd: "Cisco FTD: enable FIPS mode in the device's platform settings (FMC: Platform Settings > FIPS; check FDM support for your release).",
    iosxe: "Cisco IOS XE: follow the FIPS 140 security policy for the platform and release (Catalyst 8000V has its own validation).",
    routeros: "MikroTik RouterOS has no FIPS 140 validated mode; the algorithms are aligned only.",
    vyos: "VyOS has no FIPS 140 validated mode; the algorithms are aligned only.",
    pfsense: "pfSense has no FIPS 140 validated mode; the algorithms are aligned only.",
    scm: "SCM-managed PAN-OS: FIPS-CC mode on each firewall from maintenance mode, which resets the device.",
    junos: "Junos: run a FIPS/CC-evaluated release in FIPS mode (request system fips mode / Junos FIPS image).",
    asa: "Cisco ASA: fips enable, write memory and reload.",
    checkpoint: "Check Point: enable FIPS mode per the Gaia FIPS 140 security policy for the release.",
    sophos: "Sophos Firewall: check the FIPS 140 validation for your SFOS release; the algorithms are aligned only.",
    sonicwall: "SonicWall: enable FIPS mode (Device > Settings > Administration) on a validated SonicOS release.",
    forcepoint: "Forcepoint NGFW: FIPS-compatible operating mode during the initial configuration (resets the engine).",
    barracuda: "Barracuda CloudGen: check the FIPS validation status for your release; the algorithms are aligned only.",
    bigip: "F5 BIG-IP: use a FIPS platform (hardware FIPS HSM) or a VE licensed for FIPS on a release with a current CMVP certificate; set the FIPS profile on the IPsec objects as rendered.",
    cloud: "Cloud and SASE endpoints: FIPS status is the provider's (check the provider's FIPS / compliance documentation).",
    unifi: "UniFi Gateway has no FIPS 140 validated mode; the algorithms are aligned only.",
    edgerouter: "EdgeOS has no FIPS 140 validated mode; the algorithms are aligned only.",
  };
  function fipsNotes(m) {
    const vs = [...new Set((m.sides || []).map((s) => s.vendor))];
    return ["Algorithm set aligned with FIPS 140-3 (SP 800-77r1, SP 800-56A r3). It does not make a device FIPS compliant; each device must also run in its validated FIPS mode:",
      ...vs.map((v) => FIPS_MODE[v]).filter(Boolean),
      "Use a PSK of 32+ random characters (FortiOS 7.6.1+ FIPS requires at least 14) or ECDSA P-384 certificates." ].filter((x) => !/FortiOS 7\.6/.test(x) || vs.includes("fortigate")).map((x) => (/^Use a PSK/.test(x) && !vs.includes("fortigate") ? "Use a PSK of 32+ random characters or ECDSA P-384 certificates." : x));
  }
  function sanitizeName(s, max) {
    const t = String(s || "").trim().replace(/[^A-Za-z0-9_.-]+/g, "-").replace(/-{2,}/g, "-").replace(/^[-_.]+|[-_.]+$/g, "");
    return max ? t.slice(0, max).replace(/[-_.]+$/, "") : t;
  }
  function siteStem(m) {
    const sites = (m.sides || []).map((s) => sanitizeName(s.siteName, 12)).filter(Boolean);
    if (!sites.length || m.siteNaming === false) return null;
    const pre = m.itmPrefix === false ? "" : "ITM-";
    return sanitizeName(pre + sites.join("-"), 31);
  }
  // Returns a copy with labels and (optionally) the object-name stem derived from site names; the input is untouched.
  function applySiteNames(m) {
    if (!m || !Array.isArray(m.sides) || !m.sides.some((s) => s && (s.siteName || !s.label))) return m;
    const c = clone(m);
    const stem = siteStem(c);
    if (stem) {
      c.name = stem;
      c.sides.forEach((s) => { if (s.vendor === "fortigate" && !s.tunnelIf) s.tunnelIf = stem.slice(0, 15).replace(/[-_.]+$/, ""); });
    }
    c.sides.forEach((s) => { s.label = String(s.siteName || "").trim() || s.label || VENDOR_LABELS[s.vendor] || s.vendor; });
    return c;
  }

  // IKE version on the model: "ikev2" (default) or "ikev1" (legacy). Missing / unknown values are IKEv2.
  function ikeVersionOf(m) {
    return m && (m.ikeVersion === "ikev1" || m.ikeVersion === "1" || m.ikeVersion === 1) ? "ikev1" : "ikev2";
  }
  function isIkev1(m) { return ikeVersionOf(m) === "ikev1"; }

  // Effective crypto for a tunnel: profile values, then degraded where either side cannot do them.
  function effectiveCrypto(m) {
    const prof = PROFILES[m.profile] || PROFILES["best-practice"];
    const base = m.profile === "custom" ? m.custom : { ike: prof.ike, esp: prof.esp };
    const ike = Object.assign({}, base.ike), esp = Object.assign({}, base.esp);
    const notes = [];
    const caps = m.sides.map((s) => CAPS[s.caps || DEFAULT_CAPS[s.vendor]] || CAPS[DEFAULT_CAPS[s.vendor]]);
    const okIke = (e) => caps.every((c) => c.ikeEnc.includes(e));
    const okEsp = (e) => caps.every((c) => c.espEnc.includes(e));
    if (!okIke(ike.enc) && prof.fallback && prof.fallback[ike.enc] && okIke(prof.fallback[ike.enc])) {
      notes.push(`IKE encryption ${ike.enc} is not supported by ${caps.filter((c) => !c.ikeEnc.includes(ike.enc)).map((c) => c.label).join(", ")}; using ${prof.fallback[ike.enc]} with ${ike.integ} instead.`);
      ike.enc = prof.fallback[ike.enc];
    }
    if (!okEsp(esp.enc) && prof.fallback && prof.fallback[esp.enc] && okEsp(prof.fallback[esp.enc])) {
      notes.push(`ESP encryption ${esp.enc} is not supported on both ends; using ${prof.fallback[esp.enc]}.`);
      esp.enc = prof.fallback[esp.enc];
      if (esp.integ === "none") esp.integ = "sha384";
    }
    if (isGcm(esp.enc)) esp.integ = "none";
    else if (esp.integ === "none") esp.integ = "sha384";
    if (!isGcm(esp.enc)) {
      const okInteg = (h) => caps.every((c) => !c.espInteg || c.espInteg.includes(h));
      if (!okInteg(esp.integ)) {
        const alt = ["sha384", "sha512", "sha256"].find(okInteg);
        if (alt) {
          notes.push(`ESP integrity ${esp.integ} is not supported by ${caps.filter((c) => c.espInteg && !c.espInteg.includes(esp.integ)).map((c) => c.label).join(", ")}; using ${alt}.`);
          esp.integ = alt;
        }
      }
    }
    // AES-GCM in IKE is defined for IKEv2 only (RFC 5282). IKEv1 falls back to AES-CBC with the same integrity/PRF.
    if (isIkev1(m) && isGcm(ike.enc)) {
      const integ = (!ike.integ || ike.integ === "none") ? "sha384" : ike.integ;
      notes.push(`IKEv1 cannot use AES-GCM for the IKE SA (AES-GCM in IKE is IKEv2-only); using aes-256-cbc with ${integ} instead.`);
      ike.enc = "aes-256-cbc";
      ike.integ = integ;
    }
    return { ike, esp, notes };
  }
  const isGcm = (e) => /gcm/.test(e);
  const encBits = (e) => (/256/.test(e) ? 256 : 128);

  // ---------------------------------------------------------------- vendor crypto names
  const FORTI = {
    p1(ike) {
      if (isGcm(ike.enc)) return `aes${encBits(ike.enc)}gcm-prf${ike.integ}`;
      return `aes${encBits(ike.enc) === 256 ? 256 : 128}-${ike.integ}`;
    },
    p2(esp) {
      if (isGcm(esp.enc)) return `aes${encBits(esp.enc)}gcm`;
      return `aes${encBits(esp.enc) === 256 ? 256 : 128}-${esp.integ}`;
    },
  };
  const PAN = {
    enc: (e) => e, // PAN-OS uses aes-256-gcm, aes-256-cbc, ...
    ikeHash: (ike) => (isGcm(ike.enc) ? "non-auth" : ike.integ),
    espAuth: (esp) => (isGcm(esp.enc) ? "none" : esp.integ),
    dh: (g) => `group${g}`,
    life: (sec) => (sec % 3600 === 0 ? ["hours", sec / 3600] : sec % 60 === 0 ? ["minutes", sec / 60] : ["seconds", sec]),
  };
  const FTD = {
    enc: (e) => ({ "aes-256-gcm": "AES_GCM256", "aes-128-gcm": "AES_GCM", "aes-256-cbc": "AES256", "aes-128-cbc": "AES" })[e],
    integ: (i) => ({ sha512: "SHA512", sha384: "SHA384", sha256: "SHA256", none: "NULL" })[i],
    dh: (g) => `GROUP${g}`,
  };

  // ---------------------------------------------------------------- names
  function names(m, side) {
    const stem = m.name;
    return {
      stem,
      forti: (side.tunnelIf && side.vendor === "fortigate" ? side.tunnelIf : stem).slice(0, 35),
      addrL: (i) => `${stem}-L${i + 1}`,
      addrR: (i) => `${stem}-R${i + 1}`,
      polOut: `${stem}-out`, polIn: `${stem}-in`,
      gw: `${stem}-GW`, ikeCp: `${stem}-IKE`, ipsecCp: `${stem}-IPSEC`, tun: `${stem}-TUN`, rt: (i) => `${stem}-RT${i + 1}`,
      zoneVpn: side.zoneVpn || `${stem}-VPN`, mgmtProfile: side.mgmtProfile || "ITM-PING",
    };
  }

  // ---------------------------------------------------------------- BGP (eBGP over the tunnel interface)
  // One neighbour (the peer's tunnel address); optional network statements for the protected networks. Each protected network
  // gets a local discard (blackhole / Null0) anchor route so the network statement has a route to match.
  // Proxy IDs for a PAN-OS side: the user's list, else one per source/destination pair when the peer is policy-based (RouterOS creates one child SA per policy).
  function effPids(side, peer) {
    if (side.proxyIds && side.proxyIds.length) return side.proxyIds;
    if (!peer || peer.vendor !== "routeros") return [];
    const host = (c) => parseCidr(c).addr + "/32";
    const loc = [host(side.tunnelIp), ...(side.localNets || []).map((c) => parseCidr(c).cidr)];
    const rem = [host(peer.tunnelIp), ...(peer.localNets || []).map((c) => parseCidr(c).cidr)];
    return loc.flatMap((l) => rem.map((r) => ({ local: l, remote: r })));
  }
  // One tunnel-mode Phase 2 / policy per (local, remote) selector pair. Used for pfSense when the
  // peer is RouterOS: a pfSense VTI sends every packet on its newest child SA, which breaks level=unique.
  function pfSelectorPairs(side, peer) {
    const host = (c) => { const p = parseCidr(c); return { addr: p.addr, bits: 32, cidr: p.addr + "/32" }; };
    const net = (c) => { const p = parseCidr(c); return { addr: p.netAddr, bits: p.len, cidr: p.cidr }; };
    const loc = [host(side.tunnelIp), ...(side.localNets || []).map(net)];
    const rem = [host(peer.tunnelIp), ...(peer.localNets || []).map(net)];
    const locLabel = (k) => (k === 0 ? "tunnel address" : "network");
    const remLabel = (j) => (j === 0 ? "peer tunnel address" : "peer network");
    return loc.flatMap((l, k) => rem.map((r, j) => ({ local: l, remote: r, descr: locLabel(k) + " to " + remLabel(j) })));
  }
  function bgpInfo(m, i) {
    if (!m.routing || m.routing.type !== "bgp") return null;
    const side = m.sides[i], peer = m.sides[1 - i], b = m.routing.bgp || {};
    return { as: +(i === 0 ? b.asA : b.asB), peerAs: +(i === 0 ? b.asB : b.asA), rid: ipOnly(side.bgpRouterId || side.tunnelIp), peerIp: ipOnly(peer.tunnelIp),
      advertise: b.advertise !== false, nets: (side.localNets || []).map(parseCidr).filter(Boolean) };
  }

  // ---------------------------------------------------------------- FortiGate renderer
  function q(s) { return `"${String(s).replace(/"/g, '\\"')}"`; }
  function renderForti(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const tun = n.forti;
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp), ptip = parseCidr(peer.tunnelIp);
    const remoteNets = peer.localNets || [];
    const localNets = side.localNets || [];
    const L = [];
    const full = !m.existingTunnel; // existingTunnel: the tunnel is already up; render only the routing part
    const vdomHdr = side.vdomMode ? [`config vdom`, `    edit ${side.vdom || "root"}`] : [];
    L.push(...vdomHdr);
    if (full && side.testLoopback && side.testLoopback.name) {
      const lb = parseCidr(side.testLoopback.ip);
      L.push(`config system interface`, `    edit ${q(side.testLoopback.name)}`, `        set vdom ${q(side.vdom || "root")}`,
        `        set type loopback`, `        set ip ${lb.addr} ${lb.mask}`, `        set allowaccess ping`, `        set status up`, `    next`, `end`);
    }
    if (full) {
    L.push(`config vpn ipsec phase1-interface`, `    edit ${q(tun)}`,
      `        set interface ${q(side.underlayIf)}`,
      `        set ike-version ${isIkev1(m) ? "1" : "2"}`,
      ...(isIkev1(m) ? [`        set mode main`] : []),
      `        set local-gw ${und.addr}`,
      `        set peertype any`,
      `        set net-device disable`,
      `        set proposal ${FORTI.p1(eff.ike)}`,
      `        set dhgrp ${eff.ike.dh}`,
      `        set keylife ${eff.ike.life}`,
      `        set nattraversal ${m.natT ? "enable" : "disable"}`,
      `        set dpd ${m.dpd ? "on-idle" : "disable"}`,
      `        set remote-gw ${ipOnly(peer.underlayIp)}`,
      `        set psksecret ${psk}`,
      `    next`, `end`);
    L.push(`config vpn ipsec phase2-interface`, `    edit ${q(tun)}`,
      `        set phase1name ${q(tun)}`,
      `        set proposal ${FORTI.p2(eff.esp)}`,
      `        set pfs enable`,
      `        set dhgrp ${eff.esp.pfs}`,
      `        set keylifeseconds ${eff.esp.life}`,
      `        set auto-negotiate enable`,
      `    next`, `end`);
    L.push(`config system interface`, `    edit ${q(tun)}`, `        set vdom ${q(side.vdom || "root")}`,
      `        set ip ${tip.addr} 255.255.255.255`,
      `        set remote-ip ${ptip.addr} ${tip.mask}`,
      `        set allowaccess ping`, `    next`, `end`);
    L.push(`config firewall address`);
    localNets.forEach((c, k) => { const p = parseCidr(c); L.push(`    edit ${q(n.addrL(k))}`, `        set subnet ${p.netAddr} ${p.mask}`, `    next`); });
    remoteNets.forEach((c, k) => { const p = parseCidr(c); L.push(`    edit ${q(n.addrR(k))}`, `        set subnet ${p.netAddr} ${p.mask}`, `    next`); });
    L.push(`end`);
    }
    if (m.routing.type === "static") {
      L.push(`config router static`);
      remoteNets.forEach((c) => {
        const p = parseCidr(c);
        L.push(`    edit 0`, `        set dst ${p.netAddr} ${p.mask}`, `        set device ${q(tun)}`, `        set comment ${q(n.stem)}`, `    next`);
      });
      if (side.blackhole !== false) remoteNets.forEach((c) => {
        const p = parseCidr(c);
        L.push(`    edit 0`, `        set dst ${p.netAddr} ${p.mask}`, `        set blackhole enable`, `        set distance 254`, `        set comment ${q(n.stem + " blackhole")}`, `    next`);
      });
      L.push(`end`);
    }
    const bg = bgpInfo(m, i);
    if (!full && bg) L.push(`# Switching an existing static tunnel to BGP: first delete the old static routes to ${remoteNets.join(", ")} (show router static | grep -B3 'comment "${n.stem}"'), or they win over BGP (distance 10 vs 20).`);
    if (bg) {
      L.push(`config router static`);
      if (bg.advertise) bg.nets.forEach((p) => L.push(`    edit 0`, `        set dst ${p.netAddr} ${p.mask}`, `        set blackhole enable`, `        set distance 254`, `        set comment ${q(n.stem + " bgp anchor")}`, `    next`));
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`    edit 0`, `        set dst ${p.netAddr} ${p.mask}`, `        set blackhole enable`, `        set distance 254`, `        set comment ${q(n.stem + " blackhole")}`, `    next`); });
      L.push(`end`, `config router bgp`, `    set as ${bg.as}`, `    set router-id ${bg.rid}`,
        `    config neighbor`, `        edit ${q(bg.peerIp)}`, `            set remote-as ${bg.peerAs}`, `            set soft-reconfiguration enable`, `            set description ${q(n.stem)}`, `        next`, `    end`);
      if (bg.advertise) { L.push(`    config network`); bg.nets.forEach((p) => L.push(`        edit 0`, `            set prefix ${p.netAddr} ${p.mask}`, `        next`)); L.push(`    end`); }
      L.push(`end`);
    }
    const lanIf = side.testLoopback && side.testLoopback.name ? side.testLoopback.name : side.lanIf;
    const srcA = localNets.map((_, k) => q(n.addrL(k))).join(" ") || q("all");
    const dstA = remoteNets.map((_, k) => q(n.addrR(k))).join(" ") || q("all");
    if (full) {
    L.push(`config firewall policy`,
      `    edit 0`, `        set name ${q(n.polOut)}`, `        set srcintf ${q(lanIf)}`, `        set dstintf ${q(tun)}`,
      `        set srcaddr ${srcA}`, `        set dstaddr ${dstA}`, `        set action accept`, `        set schedule "always"`,
      `        set service "ALL"`, `        set nat disable`, `        set status enable`, `    next`,
      `    edit 0`, `        set name ${q(n.polIn)}`, `        set srcintf ${q(tun)}`, `        set dstintf ${q(lanIf)}`,
      `        set srcaddr ${dstA}`, `        set dstaddr ${srcA}`, `        set action accept`, `        set schedule "always"`,
      `        set service "ALL"`, `        set nat disable`, `        set status enable`, `    next`, `end`);
    }
    if (vdomHdr.length) L.push(`end`);

    const verify = [
      `get vpn ipsec tunnel summary`,
      `diagnose vpn ike gateway list name ${tun}`,
      `diagnose vpn tunnel list name ${tun}`,
      ...(bg ? [`get router info bgp summary`, `get router info bgp neighbors ${bg.peerIp}`, `get router info routing-table bgp`] : [`get router info routing-table static`]),
    ];
    const srcIp = side.testLoopback ? ipOnly(side.testLoopback.ip) : null;
    const dstIp = peer.testLoopback ? ipOnly(peer.testLoopback.ip) : null;
    if (srcIp && dstIp) verify.push(`execute ping-options source ${srcIp}`, `execute ping ${dstIp}`);
    verify.push(`# If the peer logs "peer SA proposal not match local policy" and this unit never initiates, check that the`,
      `# firewall policies for "${tun}" exist and are enabled (FortiOS ignores IKE for a tunnel with no enabled policy).`);

    const rollback = [
      `# Find the route and policy IDs first: show router static | grep -B3 ${n.stem} ; show firewall policy | grep -B2 ${n.stem}`,
      `config firewall policy`, `    delete <id of ${n.polOut}>`, `    delete <id of ${n.polIn}>`, `end`,
      `config router static`, `    delete <id(s) with comment ${n.stem}>`, `end`,
      `config firewall address`, ...localNets.map((_, k) => `    delete ${q(n.addrL(k))}`), ...remoteNets.map((_, k) => `    delete ${q(n.addrR(k))}`), `end`,
      ...(bg ? [`config router bgp`, `    config neighbor`, `        delete ${q(bg.peerIp)}`, `    end`, ...(bg.advertise ? [`    # delete the network entries for ${bg.nets.map((p) => p.cidr).join(", ")} (show router bgp | grep -B2 prefix)`] : []), `end`,
        `# The BGP process itself stays (FortiOS has no way to delete it); restore the pre-change backup if it did not exist before.`] : []),
      `config vpn ipsec phase2-interface`, `    delete ${q(tun)}`, `end`,
      `config vpn ipsec phase1-interface`, `    delete ${q(tun)}`, `end`,
    ];
    if (side.testLoopback && side.testLoopback.name) rollback.push(`config system interface`, `    delete ${q(side.testLoopback.name)}`, `end`);

    const gui = [
      `VPN > IPsec Tunnels > Create New > IPsec Tunnel. Name: ${tun}. Template type: Custom.`,
      `Network: IP version IPv4; Remote gateway: Static IP address ${ipOnly(peer.underlayIp)}; Interface: ${side.underlayIf}; Local gateway: Specify ${und.addr}; NAT traversal: ${m.natT ? "Enable" : "Disable"}; Dead peer detection: ${m.dpd ? "On idle" : "Disable"}.`,
      `Authentication: Method Pre-shared key; Pre-shared key: (paste the PSK); IKE version: ${isIkev1(m) ? "1 (main mode)" : "2"}.`,
      `Phase 1 proposal: Encryption ${FORTI.p1(eff.ike).split("-")[0].toUpperCase()}, ${isGcm(eff.ike.enc) ? "PRF " + eff.ike.integ.toUpperCase() : "Authentication " + eff.ike.integ.toUpperCase()}; remove every other row. Diffie-Hellman group: ${eff.ike.dh} only. Key lifetime: ${eff.ike.life} s.`,
      `Phase 2 selectors: one entry, Local address 0.0.0.0/0, Remote address 0.0.0.0/0. Advanced: Encryption ${FORTI.p2(eff.esp).toUpperCase()}${isGcm(eff.esp.enc) ? "" : ""}; Enable Perfect Forward Secrecy, DH group ${eff.esp.pfs}; Auto-negotiate on; Key lifetime ${eff.esp.life} s. OK.`,
      `Network > Interfaces > expand ${side.underlayIf} > edit tunnel ${tun}: IP ${tip.addr}/32, Remote IP/Netmask ${ptip.addr}/${tip.len}; Administrative access: PING.`,
      ...(side.testLoopback && side.testLoopback.name ? [`Network > Interfaces > Create New > Interface: ${side.testLoopback.name}, Type Loopback Interface, IP ${side.testLoopback.ip}, Administrative access PING, Status Enabled.`] : []),
      `Policy & Objects > Addresses: create ${localNets.map((c, k) => n.addrL(k) + " = " + c).concat(remoteNets.map((c, k) => n.addrR(k) + " = " + c)).join(", ")}.`,
      ...(bg ? [`Network > Static Routes > Create New (anchors): ${bg.advertise ? bg.nets.map((p) => p.cidr).join(", ") + " as Blackhole, Administrative distance 254 (gives the BGP network statement a route to match); " : ""}${side.blackhole !== false ? "also Blackhole 254 for " + remoteNets.join(", ") + "." : ""}`,
        `Network > BGP > Local AS ${bg.as}, Router ID ${bg.rid}; Neighbors > Create New: IP ${bg.peerIp}, Remote AS ${bg.peerAs}, Soft reconfiguration on${bg.advertise ? "; Networks > Create New: " + bg.nets.map((p) => p.cidr).join(", ") : ""}. Apply.`] : []),
      ...(m.routing.type === "static" ? [`Network > Static Routes > Create New: ${remoteNets.join(", ")} via interface ${tun}. Also add a Blackhole route for each with Administrative distance 254 (keeps traffic off the default route when the tunnel is down).`] : []),
      `Policy & Objects > Firewall Policy > Create New: ${n.polOut} (${lanIf} -> ${tun}) and ${n.polIn} (${tun} -> ${lanIf}), service ALL, action ACCEPT, NAT off, "Enable this policy" ON. Without an enabled policy FortiOS ignores IKE for this tunnel.`,
      `Dashboard > Network > IPsec (or VPN > IPsec Tunnels): right-click ${tun} > Bring Up > All Phase 2 Selectors.`,
    ];
    // FortiOS REST (api/v2/cmdb). Lab finding: over SSH, FortiOS 7.4.9 asks "Please enter psksecret again:" after
    // "set psksecret", which a pasted/scripted session cannot answer; the REST body sets the PSK without a prompt.
    const vq = side.vdom && side.vdom !== "root" ? `?vdom=${side.vdom}` : "";
    const post = (path, body) => `POST /api/v2/cmdb/${path}${vq}\n${JSON.stringify(body, null, 2)}`;
    const api = [];
    if (full && side.testLoopback && side.testLoopback.name) {
      const lb = parseCidr(side.testLoopback.ip);
      api.push(post("system/interface", { name: side.testLoopback.name, vdom: side.vdom || "root", type: "loopback", ip: `${lb.addr} ${lb.mask}`, allowaccess: "ping" }));
      // Lab finding: a loopback created through REST comes up administratively down even when the POST says status up; set it afterwards.
      api.push(`PUT /api/v2/cmdb/system/interface/${encodeURIComponent(side.testLoopback.name)}${vq}\n` + JSON.stringify({ status: "up" }, null, 2));
    }
    if (full) api.push(post("vpn.ipsec/phase1-interface", { name: tun, interface: side.underlayIf, "ike-version": isIkev1(m) ? "1" : "2", ...(isIkev1(m) ? { mode: "main" } : {}), "local-gw": und.addr, peertype: "any",
      "net-device": "disable", proposal: FORTI.p1(eff.ike), dhgrp: String(eff.ike.dh), keylife: eff.ike.life,
      nattraversal: m.natT ? "enable" : "disable", dpd: m.dpd ? "on-idle" : "disable", "remote-gw": ipOnly(peer.underlayIp), psksecret: psk }));
    if (full) api.push(post("vpn.ipsec/phase2-interface", { name: tun, phase1name: tun, proposal: FORTI.p2(eff.esp), pfs: "enable", dhgrp: String(eff.esp.pfs),
      keylifeseconds: eff.esp.life, "auto-negotiate": "enable" }));
    if (full) api.push(`PUT /api/v2/cmdb/system/interface/${encodeURIComponent(tun)}${vq}\n` + JSON.stringify({ ip: `${tip.addr} 255.255.255.255`, "remote-ip": `${ptip.addr} ${tip.mask}`, allowaccess: "ping" }, null, 2));
    if (full) localNets.forEach((c, k) => { const p = parseCidr(c); api.push(post("firewall/address", { name: n.addrL(k), subnet: `${p.netAddr} ${p.mask}` })); });
    if (full) remoteNets.forEach((c, k) => { const p = parseCidr(c); api.push(post("firewall/address", { name: n.addrR(k), subnet: `${p.netAddr} ${p.mask}` })); });
    if (m.routing.type === "static") {
      remoteNets.forEach((c) => { const p = parseCidr(c); api.push(post("router/static", { dst: `${p.netAddr} ${p.mask}`, device: tun, comment: n.stem })); });
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); api.push(post("router/static", { dst: `${p.netAddr} ${p.mask}`, blackhole: "enable", distance: 254, comment: n.stem + " blackhole" })); });
    }
    if (bg) {
      if (bg.advertise) bg.nets.forEach((p) => api.push(post("router/static", { dst: `${p.netAddr} ${p.mask}`, blackhole: "enable", distance: 254, comment: n.stem + " bgp anchor" })));
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); api.push(post("router/static", { dst: `${p.netAddr} ${p.mask}`, blackhole: "enable", distance: 254, comment: n.stem + " blackhole" })); });
      // PUT /router/bgp only sets the process; neighbours and networks are added one by one so a second tunnel never replaces the first.
      api.push(`PUT /api/v2/cmdb/router/bgp${vq}\n` + JSON.stringify({ as: bg.as, "router-id": bg.rid }, null, 2));
      api.push(post("router/bgp/neighbor", { ip: bg.peerIp, "remote-as": bg.peerAs, "soft-reconfiguration": "enable", description: n.stem }));
      if (bg.advertise) bg.nets.forEach((p) => api.push(post("router/bgp/network", { id: 0, prefix: `${p.netAddr} ${p.mask}` })));
    }
    const nm = (a) => a.map((x) => ({ name: x }));
    const lA = localNets.length ? localNets.map((_, k) => n.addrL(k)) : ["all"], rA = remoteNets.length ? remoteNets.map((_, k) => n.addrR(k)) : ["all"];
    if (full) api.push(post("firewall/policy", { name: n.polOut, srcintf: nm([lanIf]), dstintf: nm([tun]), srcaddr: nm(lA), dstaddr: nm(rA), action: "accept", schedule: "always", service: nm(["ALL"]), nat: "disable", status: "enable" }));
    if (full) api.push(post("firewall/policy", { name: n.polIn, srcintf: nm([tun]), dstintf: nm([lanIf]), srcaddr: nm(rA), dstaddr: nm(lA), action: "accept", schedule: "always", service: nm(["ALL"]), nat: "disable", status: "enable" }));
    const notes = ["A loopback created through the REST API starts administratively down: the output sets status up in a second call.", "FortiOS 7.4 asks \"Please enter psksecret again:\" after set psksecret over SSH; type the PSK again, or set phase 1 with the REST body (API tab)."];
    if (!full) { for (let k = gui.length - 1; k >= 0; k--) if (!/Static Routes|Network > BGP/.test(gui[k])) gui.splice(k, 1); }
    return { title: `${side.label} (FortiGate)`, cli: L.join("\n"), gui, verify: verify.join("\n"), rollback: rollback.join("\n"), api: api.join("\n\n"), notes };
  }

  // ---------------------------------------------------------------- PAN-OS renderer (firewall or Panorama template/device group)
  const E = (name) => ({ entry: name });
  function panOps(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp), ptip = parseCidr(peer.tunnelIp);
    const vr = side.vr || "default";
    const ops = []; // {scope:'net'|'vsys'|'rules', path:[], value}
    const net = (path, value) => ops.push({ scope: "net", path, value });
    const vsys = (path, value) => ops.push({ scope: "vsys", path, value });
    const rules = (path, value) => ops.push({ scope: "rules", path, value });
    const mp = n.mgmtProfile;
    net(["profiles", "interface-management-profile", E(mp), "ping"], "yes");
    const ifaces = [side.tunnelIf];
    net(["interface", "tunnel", "units", E(side.tunnelIf), "ip", E(`${tip.addr}/${tip.len}`)]);
    net(["interface", "tunnel", "units", E(side.tunnelIf), "interface-management-profile"], mp);
    net(["interface", "tunnel", "units", E(side.tunnelIf), "comment"], `${n.stem} to ${peer.label}`);
    if (side.testLoopback && side.testLoopback.name) {
      const lb = parseCidr(side.testLoopback.ip);
      net(["interface", "loopback", "units", E(side.testLoopback.name), "ip", E(lb.addr)]);
      net(["interface", "loopback", "units", E(side.testLoopback.name), "interface-management-profile"], mp);
      ifaces.push(side.testLoopback.name);
    }
    net(["virtual-router", E(vr), "interface"], ifaces);
    if (side.vendor === "panorama") vsys(["import", "network", "interface"], ifaces);
    vsys(["zone", E(n.zoneVpn), "network", "layer3"], [side.tunnelIf]);
    if (side.testLoopback && side.testLoopback.name && side.zoneLan) vsys(["zone", E(side.zoneLan), "network", "layer3"], [side.testLoopback.name]);
    const ikeLife = PAN.life(eff.ike.life), espLife = PAN.life(eff.esp.life);
    const ikeP = ["ike", "crypto-profiles", "ike-crypto-profiles", E(n.ikeCp)];
    net([...ikeP, "encryption"], [eff.ike.enc]);
    net([...ikeP, "hash"], [PAN.ikeHash(eff.ike)]);
    net([...ikeP, "dh-group"], [PAN.dh(eff.ike.dh)]);
    net([...ikeP, "lifetime", ikeLife[0]], String(ikeLife[1]));
    const ipP = ["ike", "crypto-profiles", "ipsec-crypto-profiles", E(n.ipsecCp)];
    net([...ipP, "esp", "encryption"], [eff.esp.enc]);
    net([...ipP, "esp", "authentication"], [PAN.espAuth(eff.esp)]);
    net([...ipP, "dh-group"], PAN.dh(eff.esp.pfs));
    net([...ipP, "lifetime", espLife[0]], String(espLife[1]));
    const gw = ["ike", "gateway", E(n.gw)];
    net([...gw, "authentication", "pre-shared-key", "key"], psk);
    net([...gw, "protocol", "version"], isIkev1(m) ? "ikev1" : "ikev2");
    if (isIkev1(m)) {
      net([...gw, "protocol", "ikev1", "exchange-mode"], "main");
      net([...gw, "protocol", "ikev1", "ike-crypto-profile"], n.ikeCp);
      net([...gw, "protocol", "ikev1", "dpd", "enable"], m.dpd ? "yes" : "no");
    } else {
      net([...gw, "protocol", "ikev2", "ike-crypto-profile"], n.ikeCp);
      net([...gw, "protocol", "ikev2", "dpd", "enable"], m.dpd ? "yes" : "no");
    }
    // A RouterOS peer floats to UDP 4500 (a gateway with NAT-T off ignores it) and cannot answer a 0.0.0.0/0 child SA, so the PAN-OS side must have NAT-T on and only respond (passive), or two initiators race and delete each other's SAs.
    const rosPeer = peer.vendor === "routeros";
    net([...gw, "protocol-common", "nat-traversal", "enable"], m.natT || rosPeer ? "yes" : "no");
    if (rosPeer) net([...gw, "protocol-common", "passive-mode"], "yes");
    net([...gw, "local-address", "interface"], side.underlayIf);
    net([...gw, "local-address", "ip"], `${und.addr}/${und.len}`);
    net([...gw, "peer-address", "ip"], ipOnly(peer.underlayIp));
    const tn = ["tunnel", "ipsec", E(n.tun)];
    net([...tn, "auto-key", "ike-gateway", E(n.gw)]);
    net([...tn, "auto-key", "ipsec-crypto-profile"], n.ipsecCp);
    net([...tn, "tunnel-interface"], side.tunnelIf);
    net([...tn, "anti-replay"], "yes");
    // A policy-based peer (RouterOS) negotiates one child SA per policy pair; without proxy IDs a route-based PAN-OS tunnel keeps one SA, replaces the others and the IKE SA is torn down in a loop (seen live).
    const pids = effPids(side, peer);
    pids.forEach((p, k) => {
      net([...tn, "auto-key", "proxy-id", E(`${n.stem}-P${k + 1}`), "local"], p.local);
      net([...tn, "auto-key", "proxy-id", E(`${n.stem}-P${k + 1}`), "remote"], p.remote);
      net([...tn, "auto-key", "proxy-id", E(`${n.stem}-P${k + 1}`), "protocol", "any"]);
    });
    if (m.routing.type === "static") (peer.localNets || []).forEach((c, k) => {
      const r = ["virtual-router", E(vr), "routing-table", "ip", "static-route", E(n.rt(k))];
      net([...r, "destination"], parseCidr(c).cidr);
      net([...r, "interface"], side.tunnelIf);
      net([...r, "nexthop", "ip-address"], ptip.addr);
    });
    const bg = bgpInfo(m, i);
    if (bg) {
      const vrp = ["virtual-router", E(vr), "protocol"];
      if (bg.advertise) bg.nets.forEach((p, k) => {
        const r = ["virtual-router", E(vr), "routing-table", "ip", "static-route", E(`${n.stem}-BGPA${k + 1}`)];
        net([...r, "destination"], p.cidr); net([...r, "nexthop", "discard"]);
      });
      net([...vrp, "bgp", "enable"], "yes");
      net([...vrp, "bgp", "router-id"], bg.rid);
      net([...vrp, "bgp", "local-as"], String(bg.as));
      net([...vrp, "bgp", "install-route"], "yes");
      const pg = [...vrp, "bgp", "peer-group", E(`${n.stem}-PG`)];
      net([...pg, "enable"], "yes");
      net([...pg, "type", "ebgp", "remove-private-as"], "no");
      net([...pg, "type", "ebgp", "import-nexthop"], "original");
      net([...pg, "type", "ebgp", "export-nexthop"], "resolve");
      const pe = [...pg, "peer", E(`${n.stem}-P1`)];
      net([...pe, "enable"], "yes");
      net([...pe, "peer-as"], String(bg.peerAs));
      net([...pe, "local-address", "interface"], side.tunnelIf);
      net([...pe, "local-address", "ip"], `${tip.addr}/${tip.len}`);
      net([...pe, "peer-address", "ip"], bg.peerIp);
      if (bg.advertise) {
        const rp = [...vrp, "redist-profile", E(`${n.stem}-ADV`)];
        net([...rp, "priority"], "10");
        net([...rp, "filter", "type"], ["static"]);
        net([...rp, "filter", "destination"], bg.nets.map((p) => p.cidr));
        net([...rp, "action", "redist"]);
        const rr = [...vrp, "bgp", "redist-rules", E(`${n.stem}-ADV`)];
        net([...rr, "enable"], "yes");
        net([...rr, "address-family-identifier"], "ipv4");
      }
    }
    const lanZone = side.zoneLan || "trust";
    const local = (side.localNets || []).map((c) => parseCidr(c).cidr);
    const remote = (peer.localNets || []).map((c) => parseCidr(c).cidr);
    const rule = (name, from, to, src, dst) => {
      const r = ["security", "rules", E(name)];
      rules([...r, "from"], [from]); rules([...r, "to"], [to]);
      rules([...r, "source"], src.length ? src : ["any"]); rules([...r, "destination"], dst.length ? dst : ["any"]);
      rules([...r, "source-user"], ["any"]); rules([...r, "category"], ["any"]);
      rules([...r, "application"], ["any"]); rules([...r, "service"], ["any"]);
      rules([...r, "action"], "allow"); rules([...r, "log-end"], "yes");
      rules([...r, "description"], `${n.stem} (IPSEC Tunnel Maker)`);
    };
    rule(n.polOut, lanZone, n.zoneVpn, local, remote);
    rule(n.polIn, n.zoneVpn, lanZone, remote, local);
    if (m.natExempt) {
      const r = ["nat", "rules", E(`${n.stem}-nonat`)];
      rules([...r, "from"], [lanZone]); rules([...r, "to"], [n.zoneVpn]);
      rules([...r, "source"], local.length ? local : ["any"]); rules([...r, "destination"], remote.length ? remote : ["any"]); rules([...r, "service"], "any");
      rules([...r, "description"], `${n.stem} no-NAT (IPSEC Tunnel Maker)`);
    }
    if (m.existingTunnel) return ops.filter((o) => o.scope === "net" && o.path[0] === "virtual-router" && (o.path.includes("routing-table") || o.path.includes("protocol")));
    return ops;
  }
  function panTok(t) {
    if (typeof t === "object") t = t.entry;
    return /[\s"'\[\]]/.test(t) ? `"${t}"` : t;
  }
  function panCliPrefix(side, scope) {
    const vs = side.vsys || "vsys1";
    if (side.vendor === "panorama") {
      if (scope === "rules") return `set device-group ${side.deviceGroup || "DG"} pre-rulebase`;
      if (scope === "vsys") return `set template ${side.template || "TPL"} config vsys ${vs}`;
      return `set template ${side.template || "TPL"} config network`;
    }
    if (scope === "rules") return side.multiVsys ? `set vsys ${vs} rulebase` : `set rulebase`;
    if (scope === "vsys") return side.multiVsys ? `set vsys ${vs}` : `set`;
    return `set network`;
  }
  function panXBase(side, scope) {
    const dev = "/config/devices/entry[@name='localhost.localdomain']";
    const vs = side.vsys || "vsys1";
    if (side.vendor === "panorama") {
      if (scope === "rules") return `${dev}/device-group/entry[@name='${side.deviceGroup || "DG"}']/pre-rulebase`;
      const t = `${dev}/template/entry[@name='${side.template || "TPL"}']/config/devices/entry[@name='localhost.localdomain']`;
      return scope === "vsys" ? `${t}/vsys/entry[@name='${vs}']` : `${t}/network`;
    }
    if (scope === "rules") return `${dev}/vsys/entry[@name='${vs}']/rulebase`;
    if (scope === "vsys") return `${dev}/vsys/entry[@name='${vs}']`;
    return `${dev}/network`;
  }
  const xmlEsc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  function panOpToCli(side, op) {
    const toks = op.path.map(panTok);
    let v = "";
    if (Array.isArray(op.value)) v = op.value.length === 1 ? " " + panTok(op.value[0]) : ` [ ${op.value.map(panTok).join(" ")} ]`;
    else if (op.value !== undefined) v = " " + panTok(op.value);
    return `${panCliPrefix(side, op.scope)} ${toks.join(" ")}${v}`;
  }
  function panOpToXml(side, op) {
    // Parent xpath + element for a type=config action=set call.
    const segs = op.path.map((t) => (typeof t === "object" ? `entry[@name='${t.entry}']` : t));
    const last = op.path[op.path.length - 1];
    let xpath, element;
    if (typeof last === "object") {
      xpath = `${panXBase(side, op.scope)}/${segs.slice(0, -1).join("/")}`;
      element = `<entry name="${xmlEsc(last.entry)}"/>`;
    } else {
      xpath = `${panXBase(side, op.scope)}/${segs.slice(0, -1).join("/")}`;
      if (Array.isArray(op.value)) element = `<${last}>${op.value.map((x) => `<member>${xmlEsc(x)}</member>`).join("")}</${last}>`;
      else if (op.value === undefined) element = `<${last}/>`;
      else element = `<${last}>${xmlEsc(op.value)}</${last}>`;
    }
    return { xpath, element };
  }
  // Group ops that share an entry (for example one static route) into one XML API call: PAN-OS validates
  // each set call on its own, so a static route sent as "destination only" is rejected.
  const NUL = "\u0000";
  function panApiCalls(side, ops) {
    const calls = [];
    let cur = null;
    const anchorOf = (op) => { let a = -1; op.path.forEach((t, k) => { if (typeof t === "object" && k < op.path.length - 1) a = k; }); return a; };
    for (const op of ops) {
      const a = anchorOf(op);
      if (a < 0) { calls.push(panOpToXml(side, op)); cur = null; continue; }
      const key = op.scope + "|" + JSON.stringify(op.path.slice(0, a + 1));
      if (!cur || cur.key !== key) { cur = { key, scope: op.scope, prefix: op.path.slice(0, a + 1), tree: {} }; calls.push(cur); }
      let node = cur.tree;
      const rel = op.path.slice(a + 1);
      rel.forEach((t, k) => {
        const name = typeof t === "object" ? NUL + t.entry : t;
        if (k === rel.length - 1) {
          if (typeof t === "object" || op.value === undefined) node[name] = node[name] || {};
          else node[name] = op.value;
        } else {
          if (!node[name] || typeof node[name] !== "object" || Array.isArray(node[name])) node[name] = {};
          node = node[name];
        }
      });
    }
    const xmlOf = (tree) => Object.entries(tree).map(([k, v]) => {
      const isE = k.startsWith(NUL);
      const open = isE ? `<entry name="${xmlEsc(k.slice(1))}">` : `<${k}>`;
      const close = isE ? "</entry>" : `</${k}>`;
      if (Array.isArray(v)) return `${open}${v.map((x) => `<member>${xmlEsc(x)}</member>`).join("")}${close}`;
      if (typeof v === "object") { const inner = xmlOf(v); return inner ? open + inner + close : (isE ? `<entry name="${xmlEsc(k.slice(1))}"/>` : `<${k}/>`); }
      return open + xmlEsc(v) + close;
    }).join("");
    return calls.map((c) => {
      if (!c.tree) return c;
      const segs = c.prefix.map((t) => (typeof t === "object" ? `entry[@name='${t.entry}']` : t));
      const last = c.prefix[c.prefix.length - 1];
      return { xpath: `${panXBase(side, c.scope)}/${segs.slice(0, -1).join("/")}`, element: `<entry name="${xmlEsc(last.entry)}">${xmlOf(c.tree)}</entry>` };
    });
  }
  function renderPan(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const ops = panOps(m, i, opts);
    const isPano = side.vendor === "panorama";
    const cli = ["configure", ...(m.existingTunnel && m.routing.type === "bgp" ? [`# Switching an existing static tunnel to BGP: first delete the old static routes (${(peer.localNets || []).map((_, k) => n.rt(k)).join(", ")}) under virtual-router ${side.vr || "default"}, or they win over BGP.`] : []), ...ops.map((o) => panOpToCli(side, o))];
    if (!m.existingTunnel && !m.natExempt) cli.push(`# NAT: none rendered. If this firewall source-NATs traffic towards the tunnel, set natExempt to add a no-NAT rule (rulebase nat) above the NAT rule that would match.`);
    if (isPano) cli.push("commit", `commit-all template-stack name ${side.templateStack || "TS"}`, `commit-all shared-policy device-group ${side.deviceGroup || "DG"}`);
    else cli.push("commit");
    const api = panApiCalls(side, ops).map((x) => `type=config&action=set&xpath=${x.xpath}&element=${x.element}`);
    if (isPano) api.push("type=commit&cmd=<commit></commit>",
      `type=commit&action=all&cmd=<commit-all><template-stack><name>${side.templateStack || "TS"}</name></template-stack></commit-all>`,
      `type=commit&action=all&cmd=<commit-all><shared-policy><device-group><entry name="${side.deviceGroup || "DG"}"/></device-group></shared-policy></commit-all>`);
    else api.push("type=commit&cmd=<commit></commit>");
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp);
    const where = isPano ? `Panorama, Template ${side.template || "TPL"} (vsys ${side.vsys || "vsys1"})` : "Firewall";
    const ikeLife = PAN.life(eff.ike.life), espLife = PAN.life(eff.esp.life);
    const gui = [
      ...(isPano ? [`On Panorama select Template "${side.template || "TPL"}" in the Network tab (and Device Group "${side.deviceGroup || "DG"}" in the Policies tab). Interfaces added by a template must also be imported into ${side.vsys || "vsys1"} (Device > Virtual Systems > ${side.vsys || "vsys1"} > Resource/Interfaces, or the template's vsys import list).`] : []),
      `${where}: Network > Network Profiles > Interface Mgmt > Add "${n.mgmtProfile}" with only Ping enabled (skip if it exists).`,
      `Network > Interfaces > Tunnel > Add ${side.tunnelIf}: Virtual Router ${side.vr || "default"}, Security Zone ${n.zoneVpn} (create it, Layer3); IPv4 ${tip.addr}/${tip.len}; Advanced > Management Profile ${n.mgmtProfile}.`,
      ...(side.testLoopback && side.testLoopback.name ? [`Network > Interfaces > Loopback > Add ${side.testLoopback.name}: VR ${side.vr || "default"}, zone ${side.zoneLan || "trust"}, IPv4 ${ipOnly(side.testLoopback.ip)} (PAN-OS loopbacks take a host address), Management Profile ${n.mgmtProfile}.`] : []),
      `Network > Network Profiles > IKE Crypto > Add "${n.ikeCp}": DH Group ${PAN.dh(eff.ike.dh)}; Authentication ${PAN.ikeHash(eff.ike)}${isGcm(eff.ike.enc) ? " (PAN-OS requires non-auth with AES-GCM)" : ""}; Encryption ${eff.ike.enc}; Key Lifetime ${ikeLife[1]} ${ikeLife[0]}.`,
      `Network > Network Profiles > IPSec Crypto > Add "${n.ipsecCp}": Protocol ESP; Encryption ${eff.esp.enc}; Authentication ${PAN.espAuth(eff.esp)}; DH Group ${PAN.dh(eff.esp.pfs)}; Lifetime ${espLife[1]} ${espLife[0]}.`,
      `Network > IKE Gateways > Add "${n.gw}": Version ${isIkev1(m) ? "IKEv1 only mode, exchange mode Main" : "IKEv2 only mode"}; Interface ${side.underlayIf}; Local IP Address ${und.addr}/${und.len}; Peer IP Address Type IP, Peer Address ${ipOnly(peer.underlayIp)}; Authentication Pre-Shared Key (paste the PSK twice). Advanced Options: NAT Traversal ${m.natT || peer.vendor === "routeros" ? "on" : "off"}${peer.vendor === "routeros" ? "; Passive Mode on (the MikroTik peer initiates; PAN-OS must only respond)" : ""}; ${isIkev1(m) ? "IKEv1" : "IKEv2"} > IKE Crypto Profile ${n.ikeCp}; ${isIkev1(m) ? "Dead Peer Detection" : "Liveness Check"} ${m.dpd ? "on" : "off"}.`,
      `Network > IPSec Tunnels > Add "${n.tun}": Tunnel Interface ${side.tunnelIf}; Type Auto Key; IKE Gateway ${n.gw}; IPSec Crypto Profile ${n.ipsecCp}; Proxy IDs: ${effPids(side, peer).length ? effPids(side, peer).map((p) => p.local + " <-> " + p.remote).join("; ") + (side.proxyIds && side.proxyIds.length ? "" : " (one per policy of the MikroTik peer, protocol any)") : "none (route-based; the peer uses 0.0.0.0/0 selectors)"}.`,
      ...(m.routing.type === "static" ? [`Network > Virtual Routers > ${side.vr || "default"} > Static Routes > Add: ${(peer.localNets || []).map((c, k) => `${n.rt(k)} ${parseCidr(c).cidr}`).join(", ")}; Interface ${side.tunnelIf}; Next Hop IP Address ${ipOnly(peer.tunnelIp)}.`] : []),
      ...(bgpInfo(m, i) ? (() => { const bg = bgpInfo(m, i); return [
        ...(bg.advertise ? [`Network > Virtual Routers > ${side.vr || "default"} > Static Routes > Add: ${bg.nets.map((p, k) => `${n.stem}-BGPA${k + 1} ${p.cidr}`).join(", ")}; Next Hop: Discard (anchor for the advertisement).`,
          `Network > Virtual Routers > ${side.vr || "default"} > Redistribution Profile > Add "${n.stem}-ADV": Priority 10; Type static; Destination ${bg.nets.map((p) => p.cidr).join(", ")}; Redistribute.`] : []),
        `Network > Virtual Routers > ${side.vr || "default"} > BGP: Enable; Router ID ${bg.rid}; AS Number ${bg.as}; Install Route on. Peer Group > Add "${n.stem}-PG": Type EBGP, Import Next Hop Original, Export Next Hop Resolve. Peer > Add "${n.stem}-P1": Peer AS ${bg.peerAs}; Local Address interface ${side.tunnelIf} IP ${tip.addr}/${tip.len}; Peer Address ${bg.peerIp}; Enable.`,
        ...(bg.advertise ? [`BGP > Redist Rules > Add: ${n.stem}-ADV, Address Family IPv4, Enable.`] : [])]; })() : []),
      `Policies > NAT > Add "${n.stem}-nonat" (${side.zoneLan || "trust"} -> ${n.zoneVpn}), source ${(side.localNets || []).join(", ")}, destination ${(peer.localNets || []).join(", ")}, service any, Translation Type None (a no-NAT rule above any source-NAT rule)${m.natExempt ? "" : ". Only needed if this firewall source-NATs traffic towards the tunnel."}.`,
      `Policies > Security > Add "${n.polOut}" (${side.zoneLan || "trust"} -> ${n.zoneVpn}) and "${n.polIn}" (${n.zoneVpn} -> ${side.zoneLan || "trust"}), sources/destinations as the protected networks, action Allow.`,
      isPano ? `Commit > Commit and Push (template stack ${side.templateStack || "TS"} and device group ${side.deviceGroup || "DG"}).` : `Commit.`,
    ];
    const verify = [`show vpn ike-sa gateway ${n.gw}`, `show vpn ipsec-sa tunnel ${n.tun}`, `test vpn ike-sa gateway ${n.gw}`, `test vpn ipsec-sa tunnel ${n.tun}`, ...(m.routing.type === "bgp" ? [`show routing protocol bgp summary`, `show routing protocol bgp peer`, `show routing route type bgp`] : [`show routing route type static`])];
    if (side.testLoopback && peer.testLoopback) verify.push(`ping source ${ipOnly(side.testLoopback.ip)} host ${ipOnly(peer.testLoopback.ip)}`);
    const pre = (s) => panCliPrefix(side, s).replace(/^set /, "delete ");
    const rollback = ["configure",
      `${pre("rules")} security rules ${n.polOut}`, `${pre("rules")} security rules ${n.polIn}`,
      ...(m.natExempt ? [`${pre("rules")} nat rules ${n.stem}-nonat`] : []),
      ...(m.routing.type === "bgp" ? [`${pre("net")} virtual-router ${side.vr || "default"} protocol bgp peer-group ${n.stem}-PG`, `${pre("net")} virtual-router ${side.vr || "default"} protocol bgp redist-rules ${n.stem}-ADV`,
        `${pre("net")} virtual-router ${side.vr || "default"} protocol redist-profile ${n.stem}-ADV`,
        ...(side.localNets || []).map((_, k) => `${pre("net")} virtual-router ${side.vr || "default"} routing-table ip static-route ${n.stem}-BGPA${k + 1}`),
        `# If this virtual router had no BGP before: delete ... protocol bgp (or set protocol bgp enable no)`] : []),
      ...(m.routing.type === "static" ? (peer.localNets || []).map((_, k) => `${pre("net")} virtual-router ${side.vr || "default"} routing-table ip static-route ${n.rt(k)}`) : []),
      `${pre("net")} tunnel ipsec ${n.tun}`, `${pre("net")} ike gateway ${n.gw}`,
      `${pre("net")} ike crypto-profiles ipsec-crypto-profiles ${n.ipsecCp}`, `${pre("net")} ike crypto-profiles ike-crypto-profiles ${n.ikeCp}`,
      `${pre("vsys")} zone ${n.zoneVpn}`,
      ...(isPano ? [`${pre("vsys")} import network interface ${side.tunnelIf}`] : []),
      `${pre("net")} virtual-router ${side.vr || "default"} interface ${side.tunnelIf}`,
      `${pre("net")} interface tunnel units ${side.tunnelIf}`,
      ...(side.testLoopback && side.testLoopback.name ? [`${pre("net")} virtual-router ${side.vr || "default"} interface ${side.testLoopback.name}`, `${pre("net")} interface loopback units ${side.testLoopback.name}`] : []),
      isPano ? `commit ; then commit-all template-stack name ${side.templateStack || "TS"} and commit-all shared-policy device-group ${side.deviceGroup || "DG"}` : "commit"];
    if (m.existingTunnel) { for (let k = gui.length - 1; k >= 0; k--) if (!/Virtual Routers|BGP|Commit/.test(gui[k])) gui.splice(k, 1); }
    return { title: `${side.label} (${isPano ? "Panorama-managed PAN-OS" : "PAN-OS"})`, cli: cli.join("\n"), api: api.join("\n"), gui, verify: verify.join("\n"), rollback: rollback.join("\n"), ops, notes: [] };
  }

  // ---------------------------------------------------------------- Cisco FTD (FDM) renderer
  function renderFtd(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const tip = parseCidr(side.tunnelIp);
    const tid = +(String(side.tunnelIf || "1").match(/\d+/) || [1])[0];
    const v1 = isIkev1(m);
    const ikePol = v1
      ? { name: n.ikeCp, enabled: true, priority: 1, lifetimeInSeconds: eff.ike.life,
          encryption: FTD.enc(eff.ike.enc), hash: FTD.integ(eff.ike.integ),
          diffieHellmanGroup: FTD.dh(eff.ike.dh), authenticationMethod: "PRE_SHARED_KEY", type: "ikevonepolicy" }
      : { name: n.ikeCp, enabled: true, priority: 1, lifeTime: eff.ike.life,
          encryptionTypes: [FTD.enc(eff.ike.enc)], groupTypes: [FTD.dh(eff.ike.dh)],
          integrityTypes: [isGcm(eff.ike.enc) ? "NULL" : FTD.integ(eff.ike.integ)], prfTypes: [FTD.integ(eff.ike.integ)], type: "ikevtwopolicy" };
    const prop = v1
      ? { name: n.ipsecCp, espEncryption: FTD.enc(eff.esp.enc), espHash: isGcm(eff.esp.enc) ? "NONE" : FTD.integ(eff.esp.integ), type: "ikevoneproposal" }
      : { name: n.ipsecCp, encryptionTypes: [FTD.enc(eff.esp.enc)], integrityTypes: [isGcm(eff.esp.enc) ? "NULL" : FTD.integ(eff.esp.integ)], type: "ikevtwoproposal" };
    const vtiName = `${n.stem}-vti`.toLowerCase();
    const vti = { name: vtiName, tunnelId: tid, tunnelSourceInterface: { name: side.underlayIf, type: "physicalinterface" },
      ipv4: { ipAddress: { ipAddress: tip.addr, netmask: tip.mask, type: "haipv4address" }, type: "interfaceipv4" }, mode: "ROUTED", enabled: true, mtu: 1500, monitorInterface: false, type: "virtualtunnelinterface" };
    const prof = { name: n.stem, type: "stosconnectionprofile", staticVTIEnabled: true, outsideInterfaces: [{ name: `${vtiName}`, type: "virtualtunnelinterface" }],
      remotePeerIpAddress: ipOnly(peer.underlayIp),
      ...(v1
        ? { ikev1Enabled: true, ikev2Enabled: false, ikev1AuthMethod: "PRE_SHARED_KEY",
            ikev1PreSharedKey: psk, ikev1Policies: [{ name: n.ikeCp, type: "ikevonepolicy" }],
            ikev1IpsecProposals: [{ name: n.ipsecCp, type: "ikevoneproposal" }] }
        : { ikev2Enabled: true, ikev1Enabled: false, ikev2AuthMethod: "PRE_SHARED_KEY",
            ikev2LocalPreSharedKey: psk, ikev2RemotePeerPreSharedKey: psk, ikev2Policies: [{ name: n.ikeCp, type: "ikevtwopolicy" }], ikev2Proposals: [{ name: n.ipsecCp, type: "ikevtwoproposal" }] }),
      diffieHellmanGroup: FTD.dh(eff.esp.pfs), ipsecLifetimeInSeconds: eff.esp.life, connectionType: "BIDIRECTIONAL" };
    const api = [
      `POST /api/fdm/latest/object/${v1 ? "ikev1policies" : "ikev2policies"}\n${JSON.stringify(ikePol, null, 2)}`,
      `POST /api/fdm/latest/object/${v1 ? "ikev1ipsecproposals" : "ikev2proposals"}\n${JSON.stringify(prop, null, 2)}`,
      `POST /api/fdm/latest/devices/default/virtualtunnelinterfaces\n${JSON.stringify(vti, null, 2)}`,
      `POST /api/fdm/latest/devices/default/s2sconnectionprofiles\n${JSON.stringify(prof, null, 2)}`,
      `# Then: security zone "${n.zoneVpn}" with the VTI, static routes to ${(peer.localNets || []).join(", ")} via the VTI (next hop ${ipOnly(peer.tunnelIp)}), access rules both ways, and`,
      `POST /api/fdm/latest/operational/deploy`,
      `# Object references ({name,type}) must be replaced by {id,type,name} from a GET of each object before POSTing.`,
    ];
    const gui = [
      `Licence pre-step: Device > Smart License > Register device, then enable "Export-Controlled Features". On an unregistered BASE license (FTDv 7.4.2 lab, compliant=false): AES / AES-GCM IKEv2 policies can be created but are flagged cryptoRestricted=true. A live IKEv2 AES-GCM-256/SHA384/DH20 tunnel with ESP AES-GCM-256 to a C8000V came up after deploy and carried bidirectional ICMP; the flag did not block this eval deployment (device VPN capacity 250). A custom DES policy is rejected because strong encryption is enabled; the built-in DES-SHA-SHA policy is unrestricted.`,
      v1
        ? `Objects > IKE Policies > IKEv1 > + "${n.ikeCp}": Priority 1; Encryption ${FTD.enc(eff.ike.enc)}; Hash ${FTD.integ(eff.ike.integ)}; DH group ${eff.ike.dh}; Authentication Pre-shared key; Lifetime ${eff.ike.life} s; State enabled.`
        : `Objects > IKE Policies > IKEv2 > + "${n.ikeCp}": Priority 1; Encryption ${FTD.enc(eff.ike.enc)}; Integrity ${ikePol.integrityTypes[0]}; PRF ${FTD.integ(eff.ike.integ)}; DH group ${eff.ike.dh}; Lifetime ${eff.ike.life} s; State enabled.`,
      v1
        ? `Objects > IPSec Proposals > IKEv1 > + "${n.ipsecCp}": ESP Encryption ${FTD.enc(eff.esp.enc)}; ESP Hash ${isGcm(eff.esp.enc) ? "NONE (GCM)" : FTD.integ(eff.esp.integ)}.`
        : `Objects > IPSec Proposals > IKEv2 > + "${n.ipsecCp}": Encryption ${FTD.enc(eff.esp.enc)}; Integrity hash ${FTD.integ(eff.esp.integ)}.`,
      `Device > Interfaces > Virtual Tunnel Interfaces > +: Name ${vtiName}; Tunnel ID ${tid}; Tunnel source ${side.underlayIf}; IP ${tip.addr}/${tip.len}; enabled.`,
      `Device > Site-to-Site VPN > View Configuration > +: Name ${n.stem}; Type Route Based (VTI); Local VPN access interface ${vtiName}; Remote IP ${ipOnly(peer.underlayIp)}; IKE version ${v1 ? "1 only" : "2 only"}; IKE policy ${n.ikeCp} (globally enabled); IPSec proposal ${n.ipsecCp}; Authentication Pre-shared manual key (same key both directions); Perfect Forward Secrecy on, group ${eff.esp.pfs}; Lifetime ${eff.esp.life} s.`,
      `Objects > Security Zones > + "${n.zoneVpn}" containing ${vtiName}.`,
      ...(m.routing.type === "static" ? [`Device > Routing > Static Routing > +: networks ${(peer.localNets || []).join(", ")}; Interface ${vtiName}; Gateway ${ipOnly(peer.tunnelIp)}.`] : []),
      `Policies > NAT > + Manual NAT rule (NAT exemption): source ${(side.localNets || []).join(", ")}, destination ${(peer.localNets || []).join(", ")}, translation none (identity NAT) between ${side.zoneLan || "inside_zone"} and ${n.zoneVpn}; needed only when a dynamic PAT rule would otherwise match this traffic${m.natExempt ? "" : " (not requested for this tunnel)"}.`,
      `Policies > Access Control > + two rules (${side.zoneLan || "inside_zone"} <-> ${n.zoneVpn}) for the protected networks, action Allow.`,
      `Deploy (Pending changes > Deploy Now).`,
    ];
    const bg = bgpInfo(m, i);
    if (bg) {
      api.splice(api.length - 2, 0,
        `POST /api/fdm/latest/devices/default/routing/virtualrouters/<default VR id>/bgp\n${JSON.stringify({ name: `${n.stem}-BGP`, type: "bgp", autonomousSystemNumber: String(bg.as), routerId: bg.rid,
          addressFamilyIPv4: { type: "afipv4", neighbors: [{ type: "neighboripv4", ipv4Address: bg.peerIp, remoteAs: String(bg.peerAs), activate: true }],
            networks: bg.advertise ? bg.nets.map((p) => ({ type: "bgpipv4network", network: { name: `${n.stem}-NET${bg.nets.indexOf(p) + 1}`, type: "networkobject" } })) : [] } }, null, 2)}`,
        `# FDM 7.4 eval accepted this BGP body (addressFamilyIPv4 type afipv4, neighbor type neighboripv4, field ipv4Address). Posting BGP also creates BGPGeneralSettings. A live deploy succeeded; IKE/session on that test tunnel did not come up, so the BGP session itself was not verified.`);
      gui.splice(gui.length - 1, 0, `Objects > Networks > + one network object per advertised prefix (${bg.nets.map((p) => p.cidr).join(", ")}).`,
        `Device > Routing > View Configuration > BGP > + : Name ${n.stem}-BGP; AS number ${bg.as}; Router ID ${bg.rid}; IPv4 > Neighbors > + IP ${bg.peerIp}, Remote AS ${bg.peerAs}, Activate; Networks > + ${bg.nets.map((p) => p.cidr).join(", ")}. Access rules must allow TCP 179 (BGP) from the VPN zone to the FTD.`);
    }
    const verify = [`show crypto ikev2 sa`, ...(bg ? [`show bgp summary`, `show route bgp`] : []), `show crypto ipsec sa peer ${ipOnly(peer.underlayIp)}`, `show interface tunnel${tid}`, `show route`, `show vpn-sessiondb l2l`, `# Troubleshooting (diagnostic CLI: system support diagnostic-cli): debug crypto ikev2 protocol 5 ; debug crypto ikev2 platform 5 ; undebug all afterwards. Logs: Monitoring > Events.`].join("\n");
    const rollback = [`Delete in FDM (or DELETE by id): access rules, static routes, BGP process ${n.stem}-BGP and BGPGeneralSettings if this tunnel created them, site-to-site profile ${n.stem}, VTI ${vtiName} (delete the zone reference first), zone ${n.zoneVpn}, network objects, IPSec proposal ${n.ipsecCp}, IKE policy ${n.ikeCp}; then Deploy a second time so the deletes persist.`].join("\n");
    return { title: `${side.label} (Cisco FTD, FDM)`, cli: "# FTD has no configuration CLI under FDM/FMC; use the GUI steps or the REST bodies.\n# Equivalent show commands are under Verify.", api: api.join("\n\n"), gui, verify, rollback,
      notes: ["FTD output is rendered from the FDM 7.4 API schema and was run live on FTDv 7.4.2 Build 172 (Smart License type BASE, compliant=false). AES / AES-GCM IKEv2 policies and IPsec proposals are accepted but flagged cryptoRestricted=true; a custom DES policy is rejected ('The following encryption algorithms are not supported in IKEv2 policies when strong encryption is enabled: DES'). After deploy, a live ITM-T-FTC IKEv2 tunnel (AES-GCM-256 / SHA384 / DH20 IKE, ESP AES-GCM-256) to a C8000V came up and carried bidirectional ICMP; cryptoRestricted did not block this eval deployment (vpn-sessiondb showed IKEv2 IPsec AES-GCM-256, device VPN capacity 250). Live API fixes baked into this renderer: VTI type is virtualtunnelinterface (vtiinterface is rejected); VTI names must be lowercase; VTI ipv4 needs type interfaceipv4 / haipv4address and a dotted netmask; ikev2AuthMethod is PRE_SHARED_KEY (not PRESHARED_MANUAL_KEY); include ikev2Policies; GCM IPsec integrity is NULL; static routes need ipType IPv4. FDM may report VTI linkState DOWN while diagnostic CLI shows the Tunnel interface up/up. Deploy is global and will also push any other pending changes on the device. FDM eval allows BGP objects (see the API tab for live-tested type names); posting the BGP process auto-creates BGPGeneralSettings. A live BGP deploy succeeded, but IKE/session on that test tunnel did not come up, so the BGP session was not verified."] };
  }

  // ---------------------------------------------------------------- Cisco IOS XE renderer (Catalyst 8000V, ISR, ASR; 17.x)
  const IOS = {
    ikeEnc: (e) => ({ "aes-256-gcm": "aes-gcm-256", "aes-128-gcm": "aes-gcm-128", "aes-256-cbc": "aes-cbc-256", "aes-128-cbc": "aes-cbc-128" })[e],
    espEnc: (esp) => (isGcm(esp.enc) ? `esp-gcm ${encBits(esp.enc)}` : `esp-aes ${encBits(esp.enc)} esp-${esp.integ}-hmac`),
  };
  function iosTunnel(side) { const d = String(side.tunnelIf || "").match(/(\d+)$/); return "Tunnel" + (d ? d[1] : "10"); }
  function renderIosxe(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp), ptip = parseCidr(peer.tunnelIp);
    const peerIp = ipOnly(peer.underlayIp), tun = iosTunnel(side), vrf = side.vrf || "";
    const remoteNets = peer.localNets || [];
    const L = [];
    const full = !m.existingTunnel;
    if (full && side.testLoopback && side.testLoopback.name) {
      const lb = parseCidr(side.testLoopback.ip);
      L.push(`interface ${side.testLoopback.name}`, ` description ${n.stem} test loopback`, ...(vrf ? [` vrf forwarding ${vrf}`] : []), ` ip address ${lb.addr} 255.255.255.255`, ` no shutdown`, `!`);
    }
    if (full) {
    if (isIkev1(m)) {
      const polN = 200 + (parseInt(String(tun).replace(/\D/g, ""), 10) || 10);
      const ienc = encBits(eff.ike.enc) === 128 ? "aes 128" : "aes 256";
      L.push(
        `crypto isakmp policy ${polN}`, ` encryption ${ienc}`, ` hash ${eff.ike.integ}`, ` authentication pre-share`,
        ` group ${eff.ike.dh}`, ` lifetime ${eff.ike.life}`, `!`,
        `crypto isakmp key ${psk} address ${peerIp}`,
        `! IKEv1 DPD and NAT-T (crypto isakmp keepalive / crypto ipsec nat-transparency) are global on IOS XE; this output leaves the existing device settings in place.`,
        `crypto ipsec transform-set ${n.ipsecCp} ${IOS.espEnc(eff.esp)}`, ` mode tunnel`, `!`,
        `crypto ipsec profile ${n.stem}-IPSEC-PROF`, ` set transform-set ${n.ipsecCp}`,
        ` set pfs group${eff.esp.pfs}`, ` set security-association lifetime seconds ${eff.esp.life}`, `!`,
        `interface ${tun}`, ` description ${n.stem} to ${peer.label || peerIp}`, ...(vrf ? [` vrf forwarding ${vrf}`] : []),
        ` ip address ${tip.addr} ${tip.mask}`, ` tunnel source ${und.addr}`, ` tunnel mode ipsec ipv4`, ` tunnel destination ${peerIp}`,
        ` tunnel protection ipsec profile ${n.stem}-IPSEC-PROF`, ` no shutdown`, `!`);
    } else {
    const prop = [`crypto ikev2 proposal ${n.ikeCp}`, ` encryption ${IOS.ikeEnc(eff.ike.enc)}`];
    if (isGcm(eff.ike.enc)) prop.push(` prf ${eff.ike.integ}`); else prop.push(` integrity ${eff.ike.integ}`);
    prop.push(` group ${eff.ike.dh}`, `!`);
    L.push(...prop,
      ...(side.ikePolicy
        ? [`! IOS XE selects ONE IKEv2 policy per local address; ${side.ikePolicy} already matches ${und.addr}, so this tunnel's proposal is added to it.`, `crypto ikev2 policy ${side.ikePolicy}`, ` proposal ${n.ikeCp}`, `!`]
        : [`crypto ikev2 policy ${n.stem}-POL`, ` match address local ${und.addr}`, ` proposal ${n.ikeCp}`, `!`]),
      `crypto ikev2 keyring ${n.stem}-KR`, ` peer ${n.stem}-PEER`, `  address ${peerIp}`, `  pre-shared-key ${psk}`, ` !`, `!`,
      `crypto ikev2 profile ${n.stem}-PROF`, ` match identity remote address ${peerIp} 255.255.255.255`, ` identity local address ${und.addr}`,
      ` authentication remote pre-share`, ` authentication local pre-share`, ` keyring local ${n.stem}-KR`, ` lifetime ${eff.ike.life}`,
      ...(m.dpd ? [` dpd 10 3 on-demand`] : []), `!`,
      `crypto ipsec transform-set ${n.ipsecCp} ${IOS.espEnc(eff.esp)}`, ` mode tunnel`, `!`,
      `crypto ipsec profile ${n.stem}-IPSEC-PROF`, ` set transform-set ${n.ipsecCp}`, ` set ikev2-profile ${n.stem}-PROF`,
      ` set pfs group${eff.esp.pfs}`, ` set security-association lifetime seconds ${eff.esp.life}`, `!`,
      `interface ${tun}`, ` description ${n.stem} to ${peer.label || peerIp}`, ...(vrf ? [` vrf forwarding ${vrf}`] : []),
      ` ip address ${tip.addr} ${tip.mask}`, ` tunnel source ${und.addr}`, ` tunnel mode ipsec ipv4`, ` tunnel destination ${peerIp}`,
      ` tunnel protection ipsec profile ${n.stem}-IPSEC-PROF`, ` no shutdown`, `!`);
    }
    if (!m.natT) L.splice(0, 0, `! NAT-T: IOS XE floats to UDP 4500 only when it detects NAT; nothing to disable.`);
    }
    const vr = vrf ? `vrf ${vrf} ` : "";
    if (m.routing.type === "static") {
      remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`ip route ${vr}${p.netAddr} ${p.mask} ${tun} ${ptip.addr} name ${n.stem}`); });
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`ip route ${vr}${p.netAddr} ${p.mask} Null0 254 name ${n.stem}-blackhole`); });
    }
    const bg = bgpInfo(m, i);
    if (!full && bg) L.push(`! Switching an existing static tunnel to BGP: first remove the old static routes (no ip route ${vr}<net> <mask> ${tun} ${ptip.addr}); distance 1 beats eBGP (20).`);
    if (bg) {
      if (bg.advertise) bg.nets.forEach((p) => L.push(`ip route ${vr}${p.netAddr} ${p.mask} Null0 name ${n.stem}-bgp-anchor`));
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`ip route ${vr}${p.netAddr} ${p.mask} Null0 254 name ${n.stem}-blackhole`); });
      const nb = (ind) => [`${ind}neighbor ${bg.peerIp} remote-as ${bg.peerAs}`, `${ind}neighbor ${bg.peerIp} description ${n.stem}`];
      L.push(`router bgp ${bg.as}`, ` bgp router-id ${bg.rid}`, ` bgp log-neighbor-changes`, ...(vrf ? [] : nb(" ")), `!`,
        ` address-family ipv4${vrf ? " vrf " + vrf : ""}`, ...(vrf ? nb("  ") : []), ...(bg.advertise ? bg.nets.map((p) => `  network ${p.netAddr} mask ${p.mask}`) : []),
        `  neighbor ${bg.peerIp} activate`, ` exit-address-family`, `!`);
    }
    const wc = (p) => p.mask.split(".").map((o) => 255 - o).join(".");
    if (full) {
      L.push(`! Firewall: the router itself accepts IKE (udp 500/4500) and ESP unless an interface ACL or zone-based firewall blocks them.`,
        `! With a zone-based firewall: put ${tun} in the zone of the remote site, add a zone-pair with a class-map matching the networks below, and permit udp 500/4500 + esp from ${peerIp} to the self zone.`,
        `! Networks to allow: ${(side.localNets || []).join(", ")} <-> ${remoteNets.join(", ")}`);
      if (m.natExempt) {
        L.push(`ip access-list extended ${n.stem}-NONAT`);
        (side.localNets || []).forEach((a) => remoteNets.forEach((b) => { const pa = parseCidr(a), pb = parseCidr(b); L.push(` deny ip ${pa.netAddr} ${wc(pa)} ${pb.netAddr} ${wc(pb)}`); }));
        L.push(` ! NAT exemption: copy these deny lines to the TOP of the ACL used by your "ip nat inside source list" statement (or reference ${n.stem}-NONAT from a route-map there).`, `!`);
      } else L.push(`! NAT exemption: not requested. If "ip nat inside source" covers these networks, add deny entries for them to the top of the NAT ACL (set natExempt to render them).`);
    }
    L.push(`end`);
    const srcIp = side.testLoopback ? ipOnly(side.testLoopback.ip) : null, dstIp = peer.testLoopback ? ipOnly(peer.testLoopback.ip) : null;
    const verify = [isIkev1(m) ? `show crypto isakmp sa` : `show crypto ikev2 sa detailed`, `show crypto ipsec sa interface ${tun}`, `show crypto session remote ${peerIp} detail`, `show interfaces ${tun}`, ...(bg ? [vrf ? `show bgp vrf ${vrf} ipv4 unicast summary` : `show ip bgp summary`, `show ip route ${vr}bgp`] : [`show ip route ${vr}static`])];
    if (srcIp && dstIp) verify.push(`ping ${vr}${dstIp} source ${srcIp} repeat 5`);
    verify.push(isIkev1(m) ? `! Debug only if needed: debug crypto isakmp / debug crypto ipsec (undebug all afterwards).` : `! Debug only if needed: debug crypto ikev2 / debug crypto ipsec (undebug all afterwards).`);
    const rollback = [`configure terminal`];
    if (bg) { rollback.push(`no router bgp ${bg.as}`); bg.advertise && bg.nets.forEach((p) => rollback.push(`no ip route ${vr}${p.netAddr} ${p.mask} Null0`)); }
    remoteNets.forEach((c) => { const p = parseCidr(c); rollback.push(`no ip route ${vr}${p.netAddr} ${p.mask} ${tun} ${ptip.addr}`); if (side.blackhole !== false) rollback.push(`no ip route ${vr}${p.netAddr} ${p.mask} Null0 254`); });
    if (isIkev1(m)) {
      const polN = 200 + (parseInt(String(tun).replace(/\D/g, ""), 10) || 10);
      rollback.push(`no interface ${tun}`, `no crypto ipsec profile ${n.stem}-IPSEC-PROF`, `no crypto ipsec transform-set ${n.ipsecCp}`,
        `no crypto isakmp key address ${peerIp}`, `no crypto isakmp policy ${polN}`);
    } else {
    rollback.push(`no interface ${tun}`, `no crypto ipsec profile ${n.stem}-IPSEC-PROF`, `no crypto ipsec transform-set ${n.ipsecCp}`, `no crypto ikev2 profile ${n.stem}-PROF`,
      `no crypto ikev2 keyring ${n.stem}-KR`, ...(side.ikePolicy ? [`crypto ikev2 policy ${side.ikePolicy}`, ` no proposal ${n.ikeCp}`, ` exit`] : [`no crypto ikev2 policy ${n.stem}-POL`]), `no crypto ikev2 proposal ${n.ikeCp}`);
    }
    if (side.testLoopback && side.testLoopback.name) rollback.push(`no interface ${side.testLoopback.name}`);
    rollback.push(`end`);
    const web = `Web UI: Administration > Command Line Interface (mode Configure) - the IOS XE web UI has no route-based IKEv2 form, so each step is the matching block of the CLI tab.`;
    const gui = [
      web,
      `Interfaces: Tunnel interface ${tun}: ${tip.addr}/${tip.len}, tunnel source ${und.addr} (the underlay address, not the interface name: on IOS XE a named source uses the primary address, which breaks a secondary-IP peer), tunnel destination ${peerIp}, mode ipsec ipv4, tunnel protection ipsec profile ${n.stem}-IPSEC-PROF. (Configuration > Interfaces > Tunnel in newer web UIs; otherwise paste the "interface ${tun}" block.)`,
      isIkev1(m)
        ? `IKEv1 (Phase 1): paste the "crypto isakmp policy" and "crypto isakmp key" blocks: policy encryption ${encBits(eff.ike.enc) === 128 ? "aes 128" : "aes 256"}, hash ${eff.ike.integ}, DH ${eff.ike.dh}, lifetime ${eff.ike.life}, key for ${peerIp}.`
        : `IKEv2 (Phase 1): paste the "crypto ikev2 proposal", "crypto ikev2 policy", "crypto ikev2 keyring" and "crypto ikev2 profile" blocks: proposal ${n.ikeCp}, match local address ${und.addr}, remote ${peerIp}, pre-shared key, lifetime ${eff.ike.life}.`,
      `IPsec (Phase 2): paste the "crypto ipsec transform-set ${n.ipsecCp}" and "crypto ipsec profile ${n.stem}-IPSEC-PROF" blocks: transform ${IOS.espEnc(eff.esp)}, PFS group ${eff.esp.pfs}, lifetime ${eff.esp.life}s.`,
      m.routing.type === "bgp" ? `Routing (BGP): Configuration > Routing > BGP, or paste "router bgp ${bgpInfo(m, i) ? bgpInfo(m, i).as : ""}": neighbor ${ipOnly(peer.tunnelIp)} remote-as ${bgpInfo(m, i) ? bgpInfo(m, i).peerAs : ""}, networks to advertise, address-family ipv4 activate.` : `Routing (static): Configuration > Routing > Static Routing (or paste the "ip route" lines): ${remoteNets.join(", ")} via ${tun} ${ptip.addr}, plus the distance-254 Null0 backups.`,
      `Firewall rules: if a zone-based firewall is used (Configuration > Security > Zone-Based Firewall), add ${tun} to a zone and permit ${(side.localNets || []).join(", ")} <-> ${remoteNets.join(", ")} plus udp 500/4500 and esp from ${peerIp} to the self zone.`,
      `NAT exemption: ${m.natExempt ? `Configuration > Security > NAT (or the CLI "ip access-list extended ${n.stem}-NONAT" block): put the deny entries first in the NAT ACL.` : "only if the router NATs these networks; add deny entries at the top of the NAT ACL."}`,
      `Save: Administration > Save Configuration (or "write memory"). Verify: Monitoring > Security > VPN (or the Verify tab commands).`,
    ];
    return { title: `${side.label} (Cisco IOS XE)`, cli: ["configure terminal", ...L].join("\n"), gui, verify: verify.join("\n"), rollback: rollback.join("\n"),
      api: "", notes: ["IOS XE output (17.x syntax) is designed for the lab Catalyst 8000V (17.18); not live-tested yet. Save with write memory after checking."] };
  }

  // ---------------------------------------------------------------- MikroTik RouterOS 7 renderer (CHR, RB, CCR)
  const ROS = {
    dh: { 14: "modp2048", 15: "modp3072", 16: "modp4096", 19: "ecp256", 20: "ecp384", 21: "ecp521" },
    ikeEnc: (e) => ({ "aes-256-cbc": "aes-256", "aes-128-cbc": "aes-128" })[e],
    espEnc: (e) => ({ "aes-256-gcm": "aes-256-gcm", "aes-128-gcm": "aes-128-gcm", "aes-256-cbc": "aes-256-cbc", "aes-128-cbc": "aes-128-cbc" })[e],
    life: (s) => (s % 3600 === 0 ? s / 3600 + "h" : s % 60 === 0 ? s / 60 + "m" : s + "s"),
  };
  function renderRouteros(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp), ptip = parseCidr(peer.tunnelIp);
    const peerIp = ipOnly(peer.underlayIp);
    const tunIf = side.tunnelIf || n.stem;
    const remoteNets = peer.localNets || [], localNets = side.localNets || [];
    const full = !m.existingTunnel;
    const L = [];
    const cmt = (t) => `comment=${q(t)}`;
    if (full && side.testLoopback && side.testLoopback.name) {
      const lb = parseCidr(side.testLoopback.ip);
      L.push(`/interface bridge add name=${side.testLoopback.name} ${cmt(n.stem + " test loopback")}`, `/ip address add address=${lb.addr}/32 interface=${side.testLoopback.name} ${cmt(n.stem + " test loopback")}`);
    }
    // Source selectors: this side's tunnel address and protected networks.  Level unique gives every policy its own child SA; with level require RouterOS sends all policies through one SA and a FortiGate drops the traffic (anti-spoof).
    const srcSel = [`${tip.addr}/32`, ...localNets.map((c) => parseCidr(c).cidr)];
    // Destination selectors are explicit (peer tunnel address and peer networks), never 0.0.0.0/0: with identical any-destination policies RouterOS reuses one child SA for several policies, and a peer with per-network selectors (FortiGate) then drops the traffic (anti-spoof, observed live).
    const dstSel = [`${ptip.addr}/32`, ...remoteNets.map((c) => parseCidr(c).cidr)];
    if (full) {
      L.push(
        `/interface bridge add name=${tunIf} ${cmt(n.stem + " tunnel address holder")}`,
        `/ip address add address=${tip.addr}/32 interface=${tunIf} ${cmt(n.stem)}`,
        `/ip ipsec profile add name=${n.stem}-PROF enc-algorithm=${ROS.ikeEnc(eff.ike.enc)} hash-algorithm=${eff.ike.integ} dh-group=${ROS.dh[eff.ike.dh]} lifetime=${ROS.life(eff.ike.life)} nat-traversal=${m.natT && peer.vendor !== "bigip" ? "yes" : "no"}${m.dpd ? " dpd-interval=10s dpd-maximum-failures=3" : " dpd-interval=disable-dpd"} proposal-check=obey`,
        `/ip ipsec peer add name=${n.stem}-PEER address=${peerIp}/32 local-address=${und.addr} exchange-mode=${isIkev1(m) ? "main" : "ike2"} profile=${n.stem}-PROF send-initial-contact=yes ${cmt(n.stem)}`,
        `/ip ipsec identity add peer=${n.stem}-PEER auth-method=pre-shared-key secret=${q(psk)} ${isIkev1(m) ? "" : `my-id=address:${und.addr} remote-id=address:${peerIp} `}generate-policy=no ${cmt(n.stem)}`,
        `/ip ipsec proposal add name=${n.stem}-PROP enc-algorithms=${ROS.espEnc(eff.esp.enc)} auth-algorithms=${isGcm(eff.esp.enc) ? '""' : eff.esp.integ} pfs-group=${ROS.dh[eff.esp.pfs]} lifetime=${ROS.life(eff.esp.life)}`,
        ...srcSel.flatMap((sel, k) => dstSel.map((dst, j) => `/ip ipsec policy add peer=${n.stem}-PEER tunnel=yes src-address=${sel} dst-address=${dst} proposal=${n.stem}-PROP action=encrypt level=unique ${cmt(n.stem + " " + (k === 0 ? "tunnel address" : "network") + " to " + (j === 0 ? "peer tunnel address" : "peer network"))}`)));
    }
    // RouterOS only evaluates the IPsec policy for traffic it can forward, and it cannot ARP on an empty bridge: so the tunnel address sits on the bridge as a /32 and the routes use the peer's underlay address as gateway (a real neighbour on the underlay), which makes the router start IKE by itself.
    if (full) L.push(`/ip route add dst-address=${ptip.addr}/32 gateway=${peerIp} ${cmt(n.stem + "-peer")}`);
    if (full) {
      const bgPeer = bgpInfo(m, i);
      L.push(`/ip firewall filter add chain=input protocol=udp dst-port=500,4500 src-address=${peerIp} action=accept ${cmt(n.stem + " ike")}`,
        `/ip firewall filter add chain=input protocol=ipsec-esp src-address=${peerIp} action=accept ${cmt(n.stem + " esp")}`,
        ...(bgPeer ? [`/ip firewall filter add chain=input protocol=tcp dst-port=179 src-address=${bgPeer.peerIp} action=accept ${cmt(n.stem + " bgp")}`] : []),
        `/ip firewall filter add chain=forward ipsec-policy=in,ipsec action=accept ${cmt(n.stem + " fwd-in")}`,
        `/ip firewall filter add chain=forward ipsec-policy=out,ipsec action=accept ${cmt(n.stem + " fwd-out")}`,
        `# Firewall: these accept rules are appended to the chains; with existing drop rules move them above (/ip firewall filter move [find comment~"^${n.stem}"] destination=0).`);
      if (m.natExempt) localNets.forEach((a, k) => remoteNets.forEach((b, j) => L.push(`/ip firewall nat add chain=srcnat action=accept src-address=${parseCidr(a).cidr} dst-address=${parseCidr(b).cidr} ${cmt(n.stem + " no-nat")}`)));
      else L.push(`# NAT exemption: not requested. If a srcnat masquerade rule covers these networks, add an accept rule above it for ${localNets.join(", ")} -> ${remoteNets.join(", ")} (set natExempt to render it).`);
    }
    if (m.routing.type === "static") {
      remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`/ip route add dst-address=${p.cidr} gateway=${peerIp} ${cmt(n.stem)}`); });
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`/ip route add dst-address=${p.cidr} blackhole distance=254 ${cmt(n.stem + "-blackhole")}`); });
    }
    const bg = bgpInfo(m, i);
    if (!full && bg) L.push(`# Switching an existing static tunnel to BGP: first remove the old static routes (/ip route remove [find comment="${n.stem}"]); distance 1 beats eBGP (20).`);
    if (bg) {
      if (bg.advertise) bg.nets.forEach((p) => L.push(`/ip route add dst-address=${p.cidr} blackhole ${cmt(n.stem + "-bgp-anchor")}`, `/ip firewall address-list add list=${n.stem}-ADV address=${p.cidr}`));
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); L.push(`/ip route add dst-address=${p.cidr} blackhole distance=254 ${cmt(n.stem + "-blackhole")}`); });
      L.push(`# RouterOS 7.20+ defines the BGP process in an instance (AS + router ID). Later tunnels reuse it, so it is only added when missing.`, `:if ([:len [/routing bgp instance find name=ITM-BGP]] = 0) do={ /routing bgp instance add name=ITM-BGP as=${bg.as} router-id=${bg.rid} }`,
        `/routing bgp connection add name=${n.stem} instance=ITM-BGP remote.address=${bg.peerIp} remote.as=${bg.peerAs} local.address=${ipOnly(side.tunnelIp)} local.role=ebgp multihop=yes${bg.advertise ? ` output.network=${n.stem}-ADV` : ""} ${cmt(n.stem)}`);
    }
    const srcIp = side.testLoopback ? ipOnly(side.testLoopback.ip) : null, dstIp = peer.testLoopback ? ipOnly(peer.testLoopback.ip) : null;
    const verify = [`/ip ipsec active-peers print`, `/ip ipsec installed-sa print`, `/ip ipsec policy print where comment~"${n.stem}"`, ...(bg ? [`/routing bgp session print`, `/ip route print where bgp`] : [`/ip route print where comment~"${n.stem}"`])];
    if (srcIp && dstIp) verify.push(`/ping ${dstIp} src-address=${srcIp} count=5`);
    verify.push(`# Debug only if needed: /system logging add topics=ipsec,!packet  (remove it afterwards).`);
    const rollback = [];
    if (bg) rollback.push(`/routing bgp connection remove [find name="${n.stem}"]`, `/ip firewall address-list remove [find list="${n.stem}-ADV"]`);
    rollback.push(`/ip firewall filter remove [find comment~"^${n.stem}"]`, `/ip firewall nat remove [find comment~"^${n.stem}"]`);
    rollback.push(`/ip route remove [find comment~"^${n.stem}"]`, `/ip ipsec policy remove [find comment~"^${n.stem}"]`, `/ip ipsec identity remove [find peer="${n.stem}-PEER"]`, `/ip ipsec peer remove [find name="${n.stem}-PEER"]`,
      `/ip ipsec proposal remove [find name="${n.stem}-PROP"]`, `/ip ipsec profile remove [find name="${n.stem}-PROF"]`, `/ip address remove [find comment="${n.stem}"]`, `/interface bridge remove [find name="${tunIf}"]`);
    if (side.testLoopback && side.testLoopback.name) rollback.push(`/ip address remove [find interface="${side.testLoopback.name}"]`, `/interface bridge remove [find name="${side.testLoopback.name}"]`);
    const gui = [
      `WinBox / WebFig: IP > IPsec.`,
      `Profiles > Add "${n.stem}-PROF": Hash ${eff.ike.integ}, Encryption ${ROS.ikeEnc(eff.ike.enc)}, DH Group ${ROS.dh[eff.ike.dh]}, Lifetime ${ROS.life(eff.ike.life)}, NAT Traversal ${m.natT && peer.vendor !== "bigip" ? "on" : "off"}, DPD ${m.dpd ? "10s / 3 failures" : "disabled"}.`,
      `Peers > Add "${n.stem}-PEER": Address ${peerIp}/32, Local Address ${und.addr}, Profile ${n.stem}-PROF, Exchange Mode IKE2, Send INITIAL_CONTACT on.`,
      `Identities > Add: Peer ${n.stem}-PEER, Auth. Method pre-shared key, Secret (the PSK), My ID address ${und.addr}, Remote ID address ${peerIp}, Generate Policy no.`,
      `Proposals > Add "${n.stem}-PROP": Auth. Algorithms ${isGcm(eff.esp.enc) ? "(none)" : eff.esp.integ}, Encr. Algorithms ${ROS.espEnc(eff.esp.enc)}, PFS Group ${ROS.dh[eff.esp.pfs]}, Lifetime ${ROS.life(eff.esp.life)}.`,
      `Policies > Add, one per source/destination pair (sources ${srcSel.join(", ")}; destinations ${dstSel.join(", ")}): Peer ${n.stem}-PEER, Tunnel on, Src. and Dst. Address as listed, Action encrypt, Level unique (a separate SA per policy), Proposal ${n.stem}-PROP.`,
      `Bridge > Add "${tunIf}" (no ports); IP > Addresses > Add ${tip.addr}/32 on it; IP > Routes > Add ${ptip.addr}/32 via gateway ${peerIp}.`,
      m.routing.type === "bgp" ? `Routing > BGP > Instances > Add ITM-BGP (AS, Router ID; RouterOS 7.20+); Connections > Add "${n.stem}": Remote ${ipOnly(peer.tunnelIp)} AS ${bgpInfo(m, i) ? bgpInfo(m, i).peerAs : ""}, Local ${ipOnly(side.tunnelIp)}, Role ebgp, Multihop yes (the tunnel addresses are /32s, not a shared network), Output Network = address list ${n.stem}-ADV.` : `IP > Routes > Add: ${remoteNets.join(", ")} via gateway ${peerIp} (the peer's underlay address).`,
      `IP > Firewall > Filter Rules > Add (chain input): protocol udp, dst port 500,4500, src ${peerIp}, action accept; again with protocol ipsec-esp; ${m.routing.type === "bgp" ? "again tcp port 179 from the BGP peer; " : ""}then chain forward, IPsec Policy in:ipsec and out:ipsec, action accept. Move them above any drop rule.`,
      `IP > Firewall > NAT > ${m.natExempt ? `Add chain srcnat, src ${localNets.join(", ")}, dst ${remoteNets.join(", ")}, action accept (above any masquerade rule).` : "only if a masquerade rule covers these networks: add an accept rule above it for the tunnel traffic."}`,
      `Verify: IP > IPsec > Active Peers and Installed SAs${m.routing.type === "bgp" ? ", Routing > BGP > Sessions" : ", IP > Routes"}; troubleshooting: System > Logging > Add topic ipsec (remove afterwards).`,
    ];
    return { title: `${side.label} (MikroTik RouterOS 7)`, cli: L.join("\n"), gui, verify: verify.join("\n"), rollback: rollback.join("\n"), api: "",
      notes: ["RouterOS output (7.x syntax) is designed for the lab CHR. RouterOS has no route-based IPsec interface: the tunnel is a policy per source network with destination 0.0.0.0/0, so the peer must accept narrower selectors than its own 0.0.0.0/0 and each tunnel to a different peer needs its own source networks."] };
  }

  // ---------------------------------------------------------------- pfSense CE / Plus renderer (2.7 - 2.9)
  const PF = {
    ike: (e) => ({ "aes-256-gcm": ["aes256gcm", 128], "aes-128-gcm": ["aes128gcm", 128], "aes-256-cbc": ["aes", 256], "aes-128-cbc": ["aes", 128] })[e],
    esp: (e) => ({ "aes-256-gcm": ["aes256gcm", 128], "aes-128-gcm": ["aes128gcm", 128], "aes-256-cbc": ["aes", 256], "aes-128-cbc": ["aes", 128] })[e],
  };
  function pfIkeId(side) { const d = String(side.tunnelIf || "").match(/(\d+)$/); return Math.max(1, d ? +d[1] % 1000 || +d[1] : 1); }
  function renderPfsense(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp), ptip = parseCidr(peer.tunnelIp);
    const peerIp = ipOnly(peer.underlayIp);
    const remoteNets = peer.localNets || [], localNets = side.localNets || [];
    const full = !m.existingTunnel;
    const id = pfIkeId(side), vtiIf = side.tunnelIf || `ipsec${id}`, wan = side.underlayIf || "lan", opt = side.pfOpt || `opt${id}`;
    const gwName = n.stem.replace(/[^A-Za-z0-9_]/g, "_") + "_GW";
    const [ealg, eklen] = PF.ike(eff.ike.enc), [palg, pklen] = PF.esp(eff.esp.enc);
    const hash = eff.ike.integ === "none" ? "sha256" : eff.ike.integ;
    const bg = bgpInfo(m, i);
    const rosPeer = peer.vendor === "routeros";
    const p2crypto = { protocol: "esp", "encryption-algorithm-option": [{ name: palg, keylen: String(pklen) }], ...(isGcm(eff.esp.enc) ? {} : { "hash-algorithm-option": ["hmac_" + eff.esp.integ] }), pfsgroup: String(eff.esp.pfs), lifetime: String(eff.esp.life) };
    const phase1 = { ikeid: String(id), iketype: isIkev1(m) ? "ikev1" : "ikev2", ...(isIkev1(m) ? { mode: "main" } : {}), interface: wan, "remote-gateway": peerIp, protocol: "inet", myid_type: "myaddress", myid_data: "", peerid_type: "peeraddress", peerid_data: "",
      encryption: { item: [{ "encryption-algorithm": { name: ealg, keylen: String(eklen) }, "hash-algorithm": hash, "prf-algorithm": hash, dhgroup: String(eff.ike.dh) }] },
      lifetime: String(eff.ike.life), "pre-shared-key": psk, authentication_method: "pre_shared_key", descr: n.stem, nat_traversal: m.natT ? "on" : "off", dpd_delay: m.dpd ? "10" : "", dpd_maxfail: m.dpd ? "3" : "" };
    // RouterOS level=unique needs one child SA per selector pair. A pfSense VTI sends every
    // packet on its newest child SA, so RouterOS peers get tunnel-mode Phase 2s instead of a VTI.
    const pairs = rosPeer ? pfSelectorPairs(side, peer) : [];
    const phase2 = rosPeer
      ? pairs.map((p, k) => ({ ikeid: String(id), uniqid: "<generated by uniqid()>", mode: "tunnel", reqid: String(id + k), localid: { type: "network", address: p.local.addr, netbits: String(p.local.bits) }, remoteid: { type: "network", address: p.remote.addr, netbits: String(p.remote.bits) }, descr: `${n.stem} ${p.descr}`, ...p2crypto }))
      : { ikeid: String(id), uniqid: "<generated by uniqid()>", mode: "vti", reqid: String(id), localid: { type: "network", address: tip.addr, netbits: String(tip.len) }, remoteid: { type: "network", address: ptip.addr, netbits: String(ptip.len) }, protocol: p2crypto.protocol, "encryption-algorithm-option": p2crypto["encryption-algorithm-option"], ...(p2crypto["hash-algorithm-option"] ? { "hash-algorithm-option": p2crypto["hash-algorithm-option"] } : {}), pfsgroup: p2crypto.pfsgroup, lifetime: p2crypto.lifetime, descr: n.stem };
    const tj = { phase1, phase2 };
    const rules = [
      { type: "pass", interface: "enc0", ipprotocol: "inet", source: { any: "" }, destination: { any: "" }, descr: `${n.stem} allow tunnel traffic (IPsec tab)` },
      ...(!rosPeer ? [{ type: "pass", interface: opt, ipprotocol: "inet", source: { any: "" }, destination: { any: "" }, descr: `${n.stem} allow tunnel traffic (VTI interface)` }] : []),
      { type: "pass", interface: wan, ipprotocol: "inet", protocol: "udp", source: { address: peerIp }, destination: { address: und.addr, port: "500-4500" }, descr: `${n.stem} IKE/NAT-T` },
      { type: "pass", interface: wan, ipprotocol: "inet", protocol: "esp", source: { address: peerIp }, destination: { address: und.addr }, descr: `${n.stem} ESP` },
    ];
    const L = [];
    const phpv = (o) => JSON.stringify(o, null, 2);
    if (full) {
      L.push(`# pfSense keeps IPsec in /cf/conf/config.xml. Run this as root (console option 8, or ssh as root) with the pfSsh.php developer shell; it edits the live config the way the GUI does and then reloads IPsec.`,
        `# Do not edit /var/etc/ipsec/* or swanctl.conf by hand: pfSense regenerates them from config.xml.`,
        `pfSsh.php <<'ITM_EOF'`,
        `require_once("ipsec.inc"); require_once("interfaces.inc"); require_once("gwlb.inc"); require_once("filter.inc"); require_once("vpn.inc"); require_once("util.inc");`,
        `global $config;`,
        `$t = json_decode(<<<'JSON'`, phpv(tj), `JSON`, `, true);`,
        `init_config_arr(array("ipsec", "phase1")); init_config_arr(array("ipsec", "phase2")); init_config_arr(array("gateways", "gateway_item")); init_config_arr(array("staticroutes", "route"));`,
        `$config["ipsec"]["phase1"][] = $t["phase1"];`,
        rosPeer
          ? `foreach ($t["phase2"] as $p2) { $p2["uniqid"] = uniqid(); $used = array(); foreach ($config["ipsec"]["phase2"] as $ex) { if (!empty($ex["reqid"])) $used[(int)$ex["reqid"]] = true; } $r = (int)$p2["reqid"]; while (isset($used[$r])) $r++; $p2["reqid"] = (string)$r; $config["ipsec"]["phase2"][] = $p2; }`
          : `$t["phase2"]["uniqid"] = uniqid(); $config["ipsec"]["phase2"][] = $t["phase2"];`);
      if (rosPeer) {
        L.push(`// -- Tunnel-mode Phase 2 (one per selector pair) for the RouterOS peer; no VTI.`,
          `// -- Tunnel address ${tip.addr}/32 as a localhost IP alias (policy-based IPsec has no tunnel interface).`,
          `init_config_arr(array("virtualip", "vip")); $config["virtualip"]["vip"][] = array("mode" => "ipalias", "interface" => "lo0", "type" => "single", "subnet" => "${tip.addr}", "subnet_bits" => "32", "descr" => "${n.stem} tunnel address"); interface_ipalias_configure(end($config["virtualip"]["vip"]));`);
      } else {
        L.push(`// -- Interfaces / VTI: Phase 1 + Phase 2 (mode vti) and the assignment of ${vtiIf} as ${opt}`,
          `$config["interfaces"]["${opt}"] = array("if" => "${vtiIf}", "descr" => "${n.stem.replace(/[^A-Za-z0-9_]/g, "")}", "enable" => true, "spoofmac" => "", "ipaddr" => "${tip.addr}", "subnet" => "${tip.len}");`,
          `// -- Gateway on the VTI (peer tunnel address)`,
          `$config["gateways"]["gateway_item"][] = array("interface" => "${opt}", "gateway" => "${ptip.addr}", "name" => "${gwName}", "weight" => "1", "ipprotocol" => "inet", "descr" => "${n.stem}", "monitor_disable" => "yes");`);
      }
      if (side.testLoopback && side.testLoopback.ip) {
        L.push(`// -- Test loopback: IP alias on the Localhost interface (Firewall > Virtual IPs)`, `init_config_arr(array("virtualip", "vip")); $config["virtualip"]["vip"][] = array("mode" => "ipalias", "interface" => "lo0", "type" => "single", "subnet" => "${ipOnly(side.testLoopback.ip)}", "subnet_bits" => "32", "descr" => "${n.stem} test loopback"); interface_ipalias_configure(end($config["virtualip"]["vip"]));`);
      }
      L.push(`// -- Firewall rules (IPsec tab = enc0${rosPeer ? "" : "; VTI interface"}; underlay IKE/ESP)`,
        `init_config_arr(array("filter", "rule"));`,
        `foreach (json_decode(<<<'JSON'`, phpv(rules), `JSON`, `, true) as $r) { $r["tracker"] = (string)mt_rand(1000000000, 1999999999); $config["filter"]["rule"][] = $r; }`);
    }
    L.push(`// -- Routing: ${m.routing.type === "bgp" ? "BGP is configured in FRR below (static routes are not used)" : (rosPeer ? "static routes are not required for tunnel-mode Phase 2 (IPsec installs the remote networks when the child SA is up)" : "static routes through the VTI gateway")}`);
    if (m.routing.type === "static" && !rosPeer) {
      L.push(`init_config_arr(array("staticroutes", "route"));`,
        ...remoteNets.map((c) => `$config["staticroutes"]["route"][] = array("network" => "${parseCidr(c).cidr}", "gateway" => "${gwName}", "descr" => "${n.stem}");`));
    }
    if (full) {
      if (m.natExempt) L.push(`// -- NAT exemption: hybrid outbound NAT with no-NAT rules for the tunnel traffic`, `init_config_arr(array("nat", "outbound", "rule")); $config["nat"]["outbound"]["mode"] = "hybrid";`,
        ...localNets.flatMap((a) => remoteNets.map((b) => `$config["nat"]["outbound"]["rule"][] = array("interface" => "${wan}", "source" => array("network" => "${parseCidr(a).cidr}"), "destination" => array("network" => "${parseCidr(b).cidr}"), "nonat" => true, "descr" => "${n.stem} no-NAT");`)));
      else L.push(`// NAT exemption: not requested. pfSense does not NAT traffic that routes into an ipsec interface unless a manual/hybrid outbound rule matches it; set natExempt to render no-NAT rules.`);
      if (rosPeer) L.push(`write_config("IPSEC Tunnel Maker: ${n.stem}");`,
        `if (function_exists("ipsec_configure")) { ipsec_configure(); } else { vpn_ipsec_configure(); } filter_configure();`,
        `ITM_EOF`);
      else L.push(`write_config("IPSEC Tunnel Maker: ${n.stem}");`,
        `if (function_exists("ipsec_configure")) { ipsec_configure(); } else { vpn_ipsec_configure(); } interface_configure("${opt}", true); system_routing_configure(); setup_gateways_monitor(); filter_configure();`,
        `ITM_EOF`);
    } else {
      L.push(`# The tunnel already exists: only routing is rendered. Static routes: System > Routing > Static Routes (or the PHP above, without the phase blocks).`);
    }
    if (bg) {
      L.push(`# BGP on pfSense is the FRR package (System > Package Manager > Available Packages > "frr"). Configure it in Services > FRR; the equivalent vtysh commands are:`,
        `vtysh <<'ITM_EOF'`, `configure terminal`, `router bgp ${bg.as}`, ` bgp router-id ${bg.rid}`, ` no bgp ebgp-requires-policy`, ` neighbor ${bg.peerIp} remote-as ${bg.peerAs}`, ` neighbor ${bg.peerIp} description ${n.stem}`,
        ` neighbor ${bg.peerIp} update-source ${tip.addr}`,
        ...(rosPeer ? [` neighbor ${bg.peerIp} ebgp-multihop 2`, ` neighbor ${bg.peerIp} disable-connected-check`] : []),
        ` address-family ipv4 unicast`,
        ...(bg.advertise ? bg.nets.map((p) => `  network ${p.cidr}`) : []), `  neighbor ${bg.peerIp} activate`, ` exit-address-family`, `exit`, `end`, `write memory`, `ITM_EOF`,
        `# Make the advertised prefixes exist locally: the test loopback alias above covers ${bg.nets.map((p) => p.cidr).join(", ")} only if a connected or static route for the prefix exists (add: route add -net <prefix> -iface lo0, or a Null route in System > Routing > Static Routes with gateway Null4).`);
    }
    const srcIp = side.testLoopback ? ipOnly(side.testLoopback.ip) : null, dstIp = peer.testLoopback ? ipOnly(peer.testLoopback.ip) : null;
    const verify = rosPeer
      ? [`# Status > IPsec > Overview (GUI) shows Phase 1 ESTABLISHED and one child SA per Phase 2; from a root shell:`, `swanctl --list-sas`, `swanctl --list-conns`, `ifconfig lo0`,
        ...(bg ? [`vtysh -c "show ip bgp summary"`, `vtysh -c "show ip route bgp"`] : [`# Routing table (Diagnostics > Routes): IPsec installs the remote Phase 2 networks when each child SA is up.`, `netstat -rn -f inet`]),
        ...(srcIp && dstIp ? [`ping -S ${srcIp} -c 5 ${dstIp}`] : [`ping -S ${tip.addr} -c 5 ${ptip.addr}`]),
        `# Troubleshooting: Status > System Logs > System > IPsec (raise "IKE SA" / "IKE Child SA" / "Config backend" to Diag under VPN > IPsec > Advanced Settings); tail -n 200 /var/log/ipsec.log`,
        `# pfSense blocks nothing for tunnel traffic only if the IPsec-tab rule above exists: check Diagnostics > States and Status > System Logs > Firewall.`]
      : [`# Status > IPsec > Overview (GUI) shows Phase 1 ESTABLISHED and the child SA; from a root shell:`, `swanctl --list-sas`, `swanctl --list-conns`, `ifconfig ${vtiIf}`, `netstat -rn -f inet | grep ${vtiIf}`,
        ...(bg ? [`vtysh -c "show ip bgp summary"`, `vtysh -c "show ip route bgp"`] : [`# Routing table (Diagnostics > Routes):`, `netstat -rn -f inet | grep ${ptip.addr}`]),
        ...(srcIp && dstIp ? [`ping -S ${srcIp} -c 5 ${dstIp}`] : [`ping -S ${tip.addr} -c 5 ${ptip.addr}`]),
        `# Troubleshooting: Status > System Logs > System > IPsec (raise "IKE SA" / "IKE Child SA" / "Config backend" to Diag under VPN > IPsec > Advanced Settings); tail -n 200 /var/log/ipsec.log`,
        `# pfSense blocks nothing for tunnel traffic only if the rules above exist: check Diagnostics > States and Status > System Logs > Firewall.`];
    const rollback = rosPeer
      ? [`# GUI, in this order, then Apply Changes after each page:`, `#  1. Firewall > Rules > IPsec tab and ${wan.toUpperCase()} tab: delete the "${n.stem}" rules`,
        `#  2. Firewall > Virtual IPs: delete the "${n.stem} tunnel address" alias and the test loopback alias if present`,
        `#  3. VPN > IPsec > Tunnels: delete every Phase 2 whose description starts with "${n.stem}", then Phase 1 "${n.stem}"`,
        ...(bg ? [`vtysh -c "configure terminal" -c "router bgp ${bg.as}" -c "no neighbor ${bg.peerIp}"`] : []), `# Or restore the saved config: Diagnostics > Backup & Restore > Restore (config.xml saved before the change), then reboot.`]
      : [`# GUI, in this order, then Apply Changes after each page:`, `#  1. Firewall > Rules > IPsec tab, ${opt.toUpperCase()} tab and ${wan.toUpperCase()} tab: delete the "${n.stem}" rules`, `#  2. System > Routing > Static Routes: delete the "${n.stem}" routes; System > Routing > Gateways: delete ${gwName}`,
        `#  3. Interfaces > ${opt.toUpperCase()}: Delete (frees ${vtiIf})`, `#  4. VPN > IPsec > Tunnels: delete Phase 2 "${n.stem}", then Phase 1 "${n.stem}"`,
        ...(bg ? [`vtysh -c "configure terminal" -c "router bgp ${bg.as}" -c "no neighbor ${bg.peerIp}"`] : []), `# Or restore the saved config: Diagnostics > Backup & Restore > Restore (config.xml saved before the change), then reboot.`];
    const encAlg = palg === "aes" ? "AES " + pklen + " bits" : palg.toUpperCase() + " (key length/ICV " + pklen + ")";
    const hashBit = isGcm(eff.esp.enc) ? " (no hash)" : ", Hash " + eff.esp.integ.toUpperCase();
    const p2gui = rosPeer
      ? `VPN > IPsec > Tunnels > Show Phase 2 Entries > Add one P2 per selector pair (Mode "Tunnel IPv4", Protocol ESP, Encryption ${encAlg}${hashBit}, PFS Key Group ${eff.esp.pfs}, Lifetime ${eff.esp.life}): ${pairs.map((p) => p.descr + " = local " + p.local.cidr + " <-> remote " + p.remote.cidr).join("; ")}. Save, then Apply Changes. Do not use Routed (VTI): a pfSense VTI sends every packet on its newest child SA, and a RouterOS level=unique policy drops replies that arrive on another SA.`
      : `VPN > IPsec > Tunnels > Show Phase 2 Entries > Add P2 (IPsec Phase 2 / Child SA): Mode "Routed (VTI)", Local Address ${tip.addr}, Remote Address ${ptip.addr}, Description ${n.stem}, Protocol ESP, Encryption ${encAlg}${hashBit}, PFS Key Group ${eff.esp.pfs}, Lifetime ${eff.esp.life}. Save, then Apply Changes.`;
    const ifaceGui = rosPeer
      ? `Firewall > Virtual IPs > Add: Type IP Alias, Interface Localhost, Address ${tip.addr}/32, Description ${n.stem} tunnel address, Save, Apply. (Policy-based IPsec has no VTI, so the tunnel address lives on localhost.)`
      : `Interfaces > Assignments: Available network ports > select the entry labelled "IPsec VTI: ${n.stem}" (named ipsec<N>, where N is the Phase 2 reqid pfSense assigned: expected ${vtiIf}, but editing and re-saving Phase 2 gives a new number, so check the label) > Add; open the new OPT interface (${opt.toUpperCase()}): Enable, Description ${n.stem.replace(/[^A-Za-z0-9_]/g, "")} (letters, digits and _ only: pfSense turns it into a pf macro), IPv4 Configuration Type Static IPv4, address ${tip.addr}/${tip.len}, Save, Apply Changes. (The gateway in the next step is refused until the interface has an IPv4 address.)`;
    const gwGui = rosPeer ? null : `System > Routing > Gateways > Add: Interface ${opt.toUpperCase()}, Name ${gwName}, Gateway ${ptip.addr}, tick Disable Gateway Monitoring, Save, Apply.`;
    const routeGui = m.routing.type === "bgp"
      ? `Routing (BGP): System > Package Manager > Available Packages > FRR > Install. Services > FRR > Global Settings: Enable, set a master password, Save. Services > FRR > BGP: Enable, Local AS ${bg.as}, Router ID ${bg.rid}, Save. Neighbors > Add: Name/Address ${bg.peerIp}, Remote AS ${bg.peerAs}, Description ${n.stem}, Update source ${tip.addr}${rosPeer ? " (the localhost tunnel-address alias)" : ""}, Save. Address family IPv4 Unicast > Networks to distribute: ${bg.advertise ? bg.nets.map((p) => p.cidr).join(", ") : "none"}. FRR 10 refuses to exchange eBGP routes without a policy (\"(Policy)\" in the neighbor state): Services > FRR > Global Settings > Route Maps > Add \"PERMIT-ALL\" (permit, sequence 10, no match) and select it as Route Map In and Out on each neighbor. Do not use the Raw Config tab for this, it replaces the whole generated configuration. Each advertised network needs a local route: Global Settings > Null routes > Add the network. Delete the old static routes for the peer's networks (System > Routing > Static Routes), because a kernel static route wins over BGP. Apply.`
      : (rosPeer
        ? `Routing (static): no VTI gateway is used. When each tunnel-mode child SA comes up, pfSense installs the remote Phase 2 network. Confirm under Diagnostics > Routes that ${remoteNets.join(" and ") || ptip.addr} appears via IPsec.`
        : `Routing (static): System > Routing > Static Routes > Add: Destination ${remoteNets.join(" and ")} (one entry each), Gateway ${gwName}, Description ${n.stem}, Save, Apply Changes.`);
    const fwGui = rosPeer
      ? `Firewall rules: Firewall > Rules > IPsec tab > Add (top): Pass, IPv4, protocol Any, Source any, Destination any, Description ${n.stem}; on the ${wan.toUpperCase()} tab Pass UDP from ${peerIp} to ${und.addr} ports 500 and 4500, and Pass ESP from ${peerIp}. Apply Changes.`
      : `Firewall rules: Firewall > Rules > IPsec tab > Add (top): Pass, IPv4, protocol Any, Source ${remoteNets.join(", ")}, Destination ${localNets.join(", ")}, Description ${n.stem}; the same Pass rule on the ${opt.toUpperCase()} tab (traffic arriving on a VTI is evaluated there); on the ${wan.toUpperCase()} tab Pass UDP from ${peerIp} to ${und.addr} ports 500 and 4500, and Pass ESP from ${peerIp}. Apply Changes.`;
    const gui = [
      `VPN > IPsec > Tunnels > Add P1: Key Exchange IKEv2, Internet Protocol IPv4, Interface ${wan.toUpperCase()} (${side.underlayIf || "the underlay interface"}, address ${und.addr}), Remote Gateway ${peerIp}, Description ${n.stem}. Phase 1 Proposal: Authentication Method Mutual PSK, My identifier "My IP address", Peer identifier "Peer IP address", Pre-Shared Key (the PSK). Encryption ${ealg === "aes" ? "AES " + eklen + " bits" : ealg.toUpperCase() + " " + eklen + " bits"}, Hash ${hash.toUpperCase()}, DH Group ${eff.ike.dh}, Lifetime ${eff.ike.life}. Advanced: NAT Traversal ${m.natT ? "Auto" : "Disable"}, Dead Peer Detection ${m.dpd ? "on, delay 10, max failures 3" : "off"}. Save.`,
      p2gui, ifaceGui, ...(gwGui ? [gwGui] : []), routeGui, fwGui,
      `NAT exemption: ${m.natExempt ? `Firewall > NAT > Outbound: Mode Hybrid Outbound NAT, Add: Interface ${wan.toUpperCase()}, Do not NAT ticked, Source ${localNets.join(", ")}, Destination ${remoteNets.join(", ")}, Save, Apply.` : "only needed if outbound NAT is Manual/Hybrid or the traffic leaves a NATed interface; Automatic outbound NAT skips ipsec interfaces. Set natExempt to render the rule."}`,
      ...(side.testLoopback && side.testLoopback.ip ? [`Test loopback: Firewall > Virtual IPs > Add: Type IP Alias, Interface Localhost, Address ${ipOnly(side.testLoopback.ip)}/32, Description ${n.stem} test loopback, Save, Apply.`] : []),
      `Verify: Status > IPsec > Overview (Phase 1 ESTABLISHED, ${rosPeer ? "one child SA per Phase 2" : "child SA INSTALLED"}), Diagnostics > Ping (source address ${srcIp || tip.addr}, host ${dstIp || ptip.addr}), ${bg ? "Services > FRR > Status > BGP, " : "Diagnostics > Routes, "}Status > System Logs > IPsec for troubleshooting.`,
    ];
    return { title: `${side.label} (pfSense)`, cli: L.join("\n"), gui, verify: verify.join("\n"), rollback: rollback.join("\n"), api: "",
      notes: rosPeer
        ? ["pfSense output targets CE 2.9.x / Plus 24.x+. With a RouterOS peer the tool renders tunnel-mode Phase 2s (one per selector pair) instead of a VTI, because a pfSense VTI sends every packet on its newest child SA and a level=unique RouterOS policy drops the rest. The primary route is the GUI steps; the CLI tab is a pfSsh.php script that makes the same config.xml changes as root."]
        : ["pfSense output targets CE 2.9.x / Plus 24.x+. The primary route is the GUI steps; the CLI tab is a pfSsh.php script that makes the same config.xml changes as root (a non-root admin account cannot write the config). Verified live in the lab through the web GUI, not through the script."] };
  }

  // ---------------------------------------------------------------- VyOS renderer (1.4 / 1.5 / rolling)
  const VY = {
    ikeEnc: (e) => ({ "aes-256-gcm": "aes256gcm128", "aes-128-gcm": "aes128gcm128", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" })[e],
    espEnc: (e) => ({ "aes-256-gcm": "aes256gcm128", "aes-128-gcm": "aes128gcm128", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" })[e],
  };
  function vyosVti(side) { const d = String(side.tunnelIf || "").match(/(\d+)$/); return "vti" + (d ? d[1] : "10"); }

  function renderVyos(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const und = parseCidr(side.underlayIp), tip = parseCidr(side.tunnelIp), ptip = parseCidr(peer.tunnelIp);
    const peerIp = ipOnly(peer.underlayIp), vti = vyosVti(side);
    const remoteNets = peer.localNets || [];
    const full = !m.existingTunnel;
    const L = [], S = (x) => L.push(`set ${x}`);
    const qq = (x) => `'${x}'`;
    if (full && side.testLoopback && side.testLoopback.name) {
      const lb = parseCidr(side.testLoopback.ip);
      S(`interfaces dummy ${side.testLoopback.name} address ${qq(lb.addr + "/32")}`); S(`interfaces dummy ${side.testLoopback.name} description ${qq(n.stem + " test loopback")}`);
    }
    if (full) {
      const ike = `${n.stem}-IKE`, esp = `${n.stem}-ESP`, ps = `${n.stem}-PSK`, pr = `${n.stem}`;
      S(`vpn ipsec ike-group ${ike} key-exchange ${isIkev1(m) ? "ikev1" : "ikev2"}`); S(`vpn ipsec ike-group ${ike} lifetime ${eff.ike.life}`);
      S(`vpn ipsec ike-group ${ike} proposal 1 encryption ${VY.ikeEnc(eff.ike.enc)}`); S(`vpn ipsec ike-group ${ike} proposal 1 hash ${eff.ike.integ}`); S(`vpn ipsec ike-group ${ike} proposal 1 dh-group ${eff.ike.dh}`);
      if (m.dpd) { S(`vpn ipsec ike-group ${ike} dead-peer-detection action restart`); S(`vpn ipsec ike-group ${ike} dead-peer-detection interval 10`); S(`vpn ipsec ike-group ${ike} dead-peer-detection timeout 30`); }
      S(`vpn ipsec esp-group ${esp} mode tunnel`); S(`vpn ipsec esp-group ${esp} lifetime ${eff.esp.life}`); S(`vpn ipsec esp-group ${esp} pfs dh-group${eff.esp.pfs}`);
      S(`vpn ipsec esp-group ${esp} proposal 1 encryption ${VY.espEnc(eff.esp.enc)}`); if (!isGcm(eff.esp.enc)) S(`vpn ipsec esp-group ${esp} proposal 1 hash ${eff.esp.integ}`);
      S(`vpn ipsec authentication psk ${ps} id ${qq(und.addr)}`); S(`vpn ipsec authentication psk ${ps} id ${qq(peerIp)}`); S(`vpn ipsec authentication psk ${ps} secret ${qq(psk)}`);
      S(`vpn ipsec interface ${side.underlayIf}`);
      S(`interfaces vti ${vti} address ${qq(tip.addr + "/" + tip.len)}`); S(`interfaces vti ${vti} description ${qq(n.stem + " to " + (peer.label || peerIp))}`);
      S(`vpn ipsec site-to-site peer ${pr} authentication mode pre-shared-secret`); S(`vpn ipsec site-to-site peer ${pr} authentication local-id ${qq(und.addr)}`); S(`vpn ipsec site-to-site peer ${pr} authentication remote-id ${qq(peerIp)}`);
      S(`vpn ipsec site-to-site peer ${pr} connection-type initiate`); S(`vpn ipsec site-to-site peer ${pr} ike-group ${ike}`); S(`vpn ipsec site-to-site peer ${pr} default-esp-group ${esp}`);
      S(`vpn ipsec site-to-site peer ${pr} local-address ${qq(und.addr)}`); S(`vpn ipsec site-to-site peer ${pr} remote-address ${qq(peerIp)}`);
      S(`vpn ipsec site-to-site peer ${pr} vti bind ${vti}`); S(`vpn ipsec site-to-site peer ${pr} vti esp-group ${esp}`);
      // DPD action "restart" (and a child-SA rekey) can leave the VTI admin-down after the new IKE SA is already up.
      // A one-minute task-scheduler job brings this VTI back without touching other peers.
      S(`system task-scheduler task ITM-up-${vti} interval 1`);
      // Lab finding (VyOS 2026.11.26 rolling): task-scheduler has no description node; emitting one fails the commit.
      S(`system task-scheduler task ITM-up-${vti} executable path ${qq("/bin/ip")}`);
      S(`system task-scheduler task ITM-up-${vti} executable arguments ${qq("link set dev " + vti + " up")}`);
    }
    if (m.routing.type === "static") {
      remoteNets.forEach((c) => { const p = parseCidr(c); S(`protocols static route ${p.cidr} next-hop ${ptip.addr} interface ${vti}`); });
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); S(`protocols static route ${p.cidr} blackhole distance 254`); });
    }
    const bg = bgpInfo(m, i);
    if (!full && bg) L.push(`# Switching an existing static tunnel to BGP: first delete the old static routes (delete protocols static route <net> next-hop ${ptip.addr}); distance 1 beats eBGP (20).`);
    if (bg) {
      if (bg.advertise) bg.nets.forEach((p) => S(`protocols static route ${p.cidr} blackhole`));
      if (side.blackhole !== false) remoteNets.forEach((c) => { const p = parseCidr(c); S(`protocols static route ${p.cidr} blackhole distance 254`); });
      S(`protocols bgp system-as ${bg.as}`); S(`protocols bgp parameters router-id ${bg.rid}`);
      S(`protocols bgp neighbor ${bg.peerIp} remote-as ${bg.peerAs}`); S(`protocols bgp neighbor ${bg.peerIp} description ${qq(n.stem)}`);
      S(`protocols bgp neighbor ${bg.peerIp} update-source ${qq(ipOnly(side.tunnelIp))}`);
      S(`protocols bgp neighbor ${bg.peerIp} address-family ipv4-unicast`);
      if (bg.advertise) bg.nets.forEach((p) => S(`protocols bgp address-family ipv4-unicast network ${p.cidr}`));
    }
    if (full) {
      const rb = 100 + 10 * (+(vti.match(/\d+$/) || [10])[0] % 80), fw = (k, rest) => S(`firewall ipv4 input filter rule ${rb + k} ${rest}`);
      fw(0, "action accept"); fw(0, `protocol ${qq("udp")}`); fw(0, `destination port ${qq("500,4500")}`); fw(0, `source address ${qq(peerIp)}`); fw(0, `description ${qq(n.stem + " ike")}`);
      fw(1, "action accept"); fw(1, `protocol ${qq("esp")}`); fw(1, `source address ${qq(peerIp)}`); fw(1, `description ${qq(n.stem + " esp")}`);
      const bgFw = bgpInfo(m, i);
      if (bgFw) { fw(2, "action accept"); fw(2, `protocol ${qq("tcp")}`); fw(2, `destination port ${qq("179")}`); fw(2, `source address ${qq(bgFw.peerIp)}`); fw(2, `description ${qq(n.stem + " bgp")}`); }
      L.push(`# Firewall: forwarded traffic through ${vti} is accepted unless you set a forward default-action drop; then add: set firewall ipv4 forward filter rule <n> action accept, inbound-interface name ${vti}.`);
      if (m.natExempt) {
        const nr = rb + 5;
        S(`nat source rule ${nr} exclude`); S(`nat source rule ${nr} outbound-interface name ${qq(vti)}`);
        S(`nat source rule ${nr} source address ${qq((side.localNets || [])[0] || "0.0.0.0/0")}`); S(`nat source rule ${nr} destination address ${qq(remoteNets[0] || "0.0.0.0/0")}`);
      } else L.push(`# NAT exemption: not requested. If a masquerade rule covers these networks, add: set nat source rule <n> exclude + outbound-interface name ${vti} (set natExempt to render it).`);
    }
    const srcIp = side.testLoopback ? ipOnly(side.testLoopback.ip) : null, dstIp = peer.testLoopback ? ipOnly(peer.testLoopback.ip) : null;
    const verify = [`show vpn ike sa`, `show vpn ipsec sa`, `show interfaces vti ${vti}`, ...(bg ? [`show ip bgp summary`, `show ip route bgp`] : [`show ip route static`])];
    if (srcIp && dstIp) verify.push(`ping ${dstIp} source-address ${srcIp} count 5`);
    verify.push(`# Debug only if needed: show log ipsec | match ${peerIp}   (or: sudo swanctl --list-sas)`);
    const rollback = [];
    if (bg) { rollback.push(`delete protocols bgp neighbor ${bg.peerIp}`); bg.advertise && bg.nets.forEach((p) => rollback.push(`delete protocols bgp address-family ipv4-unicast network ${p.cidr}`, `delete protocols static route ${p.cidr}`)); }
    remoteNets.forEach((c) => { const p = parseCidr(c); rollback.push(`delete protocols static route ${p.cidr}`); });
    { const rb = 100 + 10 * (+(vti.match(/\d+$/) || [10])[0] % 80); [0, 1, 2].forEach((k) => rollback.push(`delete firewall ipv4 input filter rule ${rb + k}`)); if (m.natExempt) rollback.push(`delete nat source rule ${rb + 5}`); }
    rollback.push(`delete vpn ipsec site-to-site peer ${n.stem}`, `delete interfaces vti ${vti}`, `delete system task-scheduler task ITM-up-${vti}`, `delete vpn ipsec authentication psk ${n.stem}-PSK`, `delete vpn ipsec esp-group ${n.stem}-ESP`, `delete vpn ipsec ike-group ${n.stem}-IKE`);
    if (side.testLoopback && side.testLoopback.name) rollback.push(`delete interfaces dummy ${side.testLoopback.name}`);
    const gui = [
      `VyOS has no built-in web editor for IPsec (the rolling "VyOS GUI" console only shows state); every step below is a block of the CLI tab, typed on SSH or the console in "configure" mode.`,
      `Interfaces: vti interface ${vti} ${tip.addr}/${tip.len} ("set interfaces vti ${vti} ..."), plus dummy test loopback if used.`,
      `IKE (Phase 1): "set vpn ipsec ike-group ${n.stem}-IKE ..." (${isIkev1(m) ? "IKEv1" : "IKEv2"}, ${eff.ike.enc}, ${eff.ike.integ}, DH ${eff.ike.dh}, lifetime ${eff.ike.life}), pre-shared key under "vpn ipsec authentication psk", peer under "vpn ipsec site-to-site peer ${n.stem}".`,
      `ESP (Phase 2): "set vpn ipsec esp-group ${n.stem}-ESP ..." (${eff.esp.enc}, PFS group ${eff.esp.pfs}, lifetime ${eff.esp.life}), bound to the VTI with "vti bind ${vti}".`,
      m.routing.type === "bgp" ? `Routing (BGP): "set protocols bgp system-as ..., neighbor ${ipOnly(peer.tunnelIp)} remote-as ..., address-family ipv4-unicast network ..." with router-id and update-source ${ipOnly(side.tunnelIp)}.` : `Routing (static): "set protocols static route <net> next-hop ${ptip.addr} interface ${vti}" for ${remoteNets.join(", ")}, plus distance-254 blackhole routes.`,
      `Firewall rules: "set firewall ipv4 input filter rule ..." accept udp 500,4500 and esp from ${peerIp}${m.routing.type === "bgp" ? ", tcp 179 from the BGP peer" : ""}.`,
      `NAT exemption: ${m.natExempt ? `"set nat source rule ... exclude" with outbound-interface name ${vti}.` : "only needed when a masquerade rule covers these networks (set natExempt to render it)."}`,
      `Commit: "compare", then "commit-confirm 5" (confirm with "confirm") if you reach the router over the same network, then "save". Verify with the Verify tab commands in operational mode.`,
    ];
    return { title: `${side.label} (VyOS)`, cli: ["configure", ...L, "commit", "save"].join("\n"), gui, verify: verify.join("\n"), rollback: ["configure", ...rollback, "commit", "save"].join("\n"), api: "",
      notes: ["VyOS output targets VyOS 1.4+ syntax (verified against the lab rolling image). Commit with 'commit-confirm' first when you manage the router over the same network. A task-scheduler job (ITM-up-<vti>, every minute) brings the VTI back up if a DPD restart or IKE rekey leaves it admin-down while the IPsec SA is already re-established."] };
  }

  // ---------------------------------------------------------------- vendor registry (src/vendors.js and later modules plug in here)
  // A module adds renderers, capability tables, terminology, UI hints and pre-checks without editing this file.
  const EXT = { renderers: {}, checks: [], policyBased: new Set(["ftd"]), vendors: [], placeholders: {} };
  function registerVendor(def) {
    Object.assign(EXT.renderers, def.renderers || {});
    Object.assign(CAPS, def.caps || {});
    Object.assign(DEFAULT_CAPS, def.defaultCaps || {});
    for (const [k, v] of Object.entries(def.terms || {})) TERMS[k] = Object.assign(TERMS[k] || {}, v);
    (def.vendors || []).forEach((v) => { if (!EXT.vendors.some((x) => x[0] === v[0])) EXT.vendors.push(v); });
    Object.assign(EXT.placeholders, def.placeholders || {});
    if (def.check) EXT.checks.push(def.check);
    (def.policyBased || []).forEach((v) => EXT.policyBased.add(v));
  }

  // "Palo Alto PAN-OS (PAN-OS)" -> "Palo Alto PAN-OS": when a side has no label or site name its name is the vendor label,
  // so the renderer's vendor suffix would repeat it.
  function render(m, i, opts) {
    const r = renderSide(m, i, opts), s = m.sides[i];
    if (r && r.title && !s.label && !s.siteName) r.title = r.title.replace(/^(.*) \(([^()]+)\)$/, (x, a, b) => (a === VENDOR_LABELS[s.vendor] && a.toLowerCase().includes(b.toLowerCase().split(" ")[0]) ? a : x));
    return r;
  }
  function renderSide(m, i, opts) {
    m = applySiteNames(m);
    const v = m.sides[i].vendor;
    if (EXT.renderers[v]) return EXT.renderers[v](m, i, opts);
    if (v === "fortigate") return renderForti(m, i, opts);
    if (v === "panos" || v === "panorama") return renderPan(m, i, opts);
    if (v === "ftd") return renderFtd(m, i, opts);
    if (v === "iosxe") return renderIosxe(m, i, opts);
    if (v === "routeros") return renderRouteros(m, i, opts);
    if (v === "vyos") return renderVyos(m, i, opts);
    if (v === "pfsense") return renderPfsense(m, i, opts);
    throw new Error("Unknown vendor " + v);
  }

  // ---------------------------------------------------------------- pre-checks
  function precheck(m, ctx) {
    m = applySiteNames(m);
    const out = [];
    const add = (level, code, msg, fix) => out.push({ level, code, msg, fix: fix || "" });
    const eff = effectiveCrypto(m);
    eff.notes.forEach((nt) => add("info", "crypto-degrade", nt));
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,30}$/.test(m.name || "")) add("error", "name", "Tunnel name must be 1-31 characters: letters, digits, dot, dash, underscore.");
    if (isIkev1(m)) {
      add("warn", "ikev1-legacy", "IKEv1 is a legacy option; prefer IKEv2. AES-GCM cannot be used for the IKE SA and is degraded to AES-CBC.");
      if ((m.cis === "l2" || m.cis === "l1") && m.sides.some((s) => ["panos", "panorama", "scm"].includes(s.vendor))) {
        add("warn", "ikev1-ppk", "CIS Level 2 post-quantum PPK (RFC 8784, PAN-OS 1.7.1) is IKEv2-only; it does not apply to this IKEv1 tunnel.");
      }
    }
    m.sides.forEach((s, i) => {
      const peer = m.sides[1 - i];
      const tag = `${s.label || "Side " + (i + 1)}`;
      const capKey = s.caps || DEFAULT_CAPS[s.vendor];
      const cap = CAPS[capKey];
      for (const [k, v] of [["underlayIp", s.underlayIp], ["tunnelIp", s.tunnelIp]]) if (!parseCidr(v)) add("error", "addr", `${tag}: ${k} "${v || ""}" is not an IPv4 address with prefix length.`);
      (s.localNets || []).forEach((c) => { if (!parseCidr(c)) add("error", "addr", `${tag}: protected network "${c}" is not valid.`); });
      if (s.vendor === "fortigate") {
        const tn = s.tunnelIf || m.name;
        if (!/^[A-Za-z0-9_.-]+$/.test(tn)) add("error", "forti-name-chars", `${tag}: FortiGate tunnel/phase 1 name "${tn}" may only use letters, digits, dot, dash and underscore.`);
        if (tn.length > 15) add("error", "forti-name", `${tag}: FortiGate tunnel/phase 1 name "${tn}" is longer than 15 characters (it becomes an interface name).`, "Shorten the tunnel name.");
        add("info", "forti-policy", `${tag}: FortiOS ignores IKE for a route-based tunnel until an ENABLED firewall policy references the tunnel interface (the peer then logs "peer SA proposal not match local policy"). The output always creates both policies enabled.`);
        add("info", "forti-dup-gw", `${tag}: FortiOS refuses a second phase 1 with the same remote gateway on the same interface ("The remote gateway is a duplicate of another IPsec gateway entry"). Use one tunnel per peer pair, and switch it to BGP with "Tunnel already exists" instead of building a second one.`);
        if (s.createPolicies === false) add("error", "forti-policy-missing", `${tag}: policy creation is turned off; the tunnel will not negotiate without an enabled policy on "${tn}".`);
      }
      if (s.vendor === "panos" || s.vendor === "panorama") {
        if (!/^tunnel\.\d+$/.test(s.tunnelIf || "")) add("error", "pan-tunnel", `${tag}: PAN-OS tunnel interface must look like tunnel.N.`);
        if (s.testLoopback && s.testLoopback.ip && parseCidr(s.testLoopback.ip) && parseCidr(s.testLoopback.ip).len !== 32) add("warn", "pan-loopback", `${tag}: PAN-OS loopbacks take a host address; ${s.testLoopback.ip} is rendered as a /32.`);
        if (s.vendor === "panorama" && (!s.template || !s.deviceGroup || !s.templateStack)) add("error", "pano-scope", `${tag}: Panorama needs a template, a template stack and a device group.`);
        add("info", "pan-mgmt-profile", `${tag}: tunnel and loopback interfaces get a ping-only management profile (${names(m, s).mgmtProfile}); without one PAN-OS drops pings to its own tunnel/loopback addresses.`);
      }
      if (s.vendor === "vyos") {
        if (!/^(vti)?\d+$/i.test(s.tunnelIf || "")) add("error", "vyos-vti", `${tag}: VyOS tunnel interface must be vtiN (or just the number).`);
        if (s.testLoopback && s.testLoopback.name && !/^dum\d+$/i.test(s.testLoopback.name)) add("error", "vyos-dummy", `${tag}: VyOS test loopback is a dummy interface named dumN.`);
        add("info", "vyos-commit", `${tag}: use "commit-confirm" when you manage VyOS over the same network, then "confirm" and "save".`);
      }
      if (s.vendor === "pfsense") {
        if (!/^ipsec\d+$/i.test(s.tunnelIf || "")) add("error", "pf-vti", `${tag}: pfSense VTI interface must be ipsecN (N = the Phase 2 reqid; the first tunnel is ipsec1).`);
        if (!/^(wan|lan|opt\d+)$/i.test(s.underlayIf || "")) add("warn", "pf-if", `${tag}: pfSense Phase 1 Interface is the interface identifier (wan, lan, optN), not the em0/vtnet0 device name.`);
        if (s.testLoopback && s.testLoopback.ip && s.testLoopback.name && s.testLoopback.name !== "lo0") add("warn", "pf-lo", `${tag}: pfSense test loopbacks are IP-alias virtual IPs on the Localhost interface (lo0).`);
        m.sides.filter((o) => o !== s && o.vendor === "routeros").forEach((o) => add("info", "pf-ros", `${tag}: RouterOS peer "${o.label}" negotiates one child SA per policy. The pfSense output uses a tunnel-mode Phase 2 per selector pair (not a VTI), because a pfSense VTI sends every packet on its newest child SA and a level=unique RouterOS policy drops the rest.`));
        add("info", "pf-root", `${tag}: a non-root pfSense admin cannot write config.xml from the shell (no sudo); use the web GUI, or root with the pfSsh.php script. BGP needs the FRR package.`);
      }
      if (s.vendor === "routeros") {
        if (!/^[A-Za-z0-9_.-]{1,30}$/.test(s.tunnelIf || m.name || "")) add("error", "ros-name", `${tag}: RouterOS tunnel holder bridge name must be 1-30 characters (letters, digits, dot, dash, underscore).`);
        if (!isGcm(eff.esp.enc) && eff.esp.integ === "sha384") add("error", "ros-esp-sha384", `${tag}: RouterOS ESP has no sha384 integrity; use AES-GCM, or sha256 / sha512.`, "Use a profile with AES-GCM ESP or set ESP integrity to sha256.");
        add("info", "ros-selectors", `${tag}: RouterOS has no route-based IPsec interface. The tunnel is policies (level unique) with source = this side's tunnel address and protected networks and destination = the peer's tunnel address and networks, one child SA each. The peer must accept several child SAs, and a second tunnel to another peer needs different source networks, because RouterOS picks the first matching policy.`);
        m.sides.filter((o) => o !== s && (o.vendor === "panos" || o.vendor === "panorama")).forEach((o) => add("info", "ros-pan", `${tag}: PAN-OS peer "${o.label}": the generated gateway turns NAT Traversal on and Passive Mode on, because RouterOS floats IKE to UDP 4500 and can only act as initiator against a 0.0.0.0/0 child SA.`));
        if ((s.localNets || []).some((c) => /^0\.0\.0\.0\//.test(c))) add("error", "ros-any", `${tag}: a 0.0.0.0/0 protected network would encrypt the router's own management traffic.`, "List only the lab or test networks.");
      }
      if (s.vendor === "ftd") {
        if (!/^\d{1,5}$/.test(String(s.tunnelIf || "")) || +s.tunnelIf > 10413) add("error", "ftd-vti", `${tag}: Cisco FTD tunnel ID must be a number from 0 to 10413 (it becomes Tunnel<ID>).`);
        if (capKey === "ftd-eval" || (cap && cap.restricted)) add("error", "ftd-licence", `${tag}: FTD with an unregistered / non-compliant Smart License (type BASE, compliant=false, seen on FTDv 7.4.2) flags AES / AES-GCM IKEv2 policies as cryptoRestricted=true, so they are not usable for site-to-site VPN. The built-in AES-GCM-NULL-SHA and AES-SHA-SHA policies are likewise restricted; only DES-SHA-SHA is unrestricted. A custom DES IKEv2 policy is rejected with "The following encryption algorithms are not supported in IKEv2 policies when strong encryption is enabled: DES."`, "Register the device in Smart Licensing and enable Export-Controlled Features, then set the capability to Cisco FTD 7.x (registered, export-controlled crypto).");
        else add("warn", "ftd-licence-check", `${tag}: confirm the FTD is registered with Export-Controlled Features; an unregistered BASE license flags AES IKEv2 policies as cryptoRestricted.`);
      }
      if (s.vendor === "iosxe") {
        if (!/^(Tunnel)?\d+$/i.test(s.tunnelIf || "")) add("error", "ios-tunnel", `${tag}: IOS XE tunnel interface must be TunnelN (or just the number).`);
        if (s.testLoopback && s.testLoopback.name && !/^Loopback\d+$/i.test(s.testLoopback.name)) add("error", "ios-loopback", `${tag}: IOS XE loopback must be named LoopbackN.`);
        if (capKey === "iosxe-c8kv-nolicence") add("error", "ios-licence", `${tag}: this Catalyst 8000V has no licence boot level, so IOS XE offers no crypto ikev2 / crypto ipsec commands.`, "configure terminal; license boot level network-essentials addon dna-essentials; end; write memory; reload. Then pick the 'Cisco IOS XE 17.x' capability.");
        add("info", "ios-policy", `${tag}: IOS XE uses one IKEv2 policy per local address (the first match wins). For a second tunnel from the same address with different crypto, fill in "Existing IKEv2 policy" so the proposal is added to it; otherwise the second tunnel stays in negotiation.`);
        add("info", "ios-zbfw", `${tag}: no firewall rules are rendered for IOS XE; if a zone-based firewall is on, put the tunnel in a zone and allow the protected networks.`);
      }
      if (cap && cap.vendor && cap.vendor !== VENDOR_KEY(s.vendor)) add("error", "caps", `${tag}: capability table "${cap.label}" does not belong to this vendor.`);
      if (cap && !cap.restricted) {
        if (!cap.ikeEnc.includes(eff.ike.enc)) add("error", "crypto-ike", `${tag}: ${cap.label} does not accept IKE encryption ${eff.ike.enc}.`, `Use one of: ${cap.ikeEnc.join(", ")}.`);
        if (!cap.espEnc.includes(eff.esp.enc)) add("error", "crypto-esp", `${tag}: ${cap.label} does not accept ESP encryption ${eff.esp.enc}.`, `Use one of: ${cap.espEnc.join(", ")}.`);
        for (const g of [eff.ike.dh, eff.esp.pfs]) if (!cap.dh.includes(+g)) add("error", "crypto-dh", `${tag}: ${cap.label} does not accept DH group ${g}.`);
        if (cap.note) add("info", "caps-note", `${tag}: ${cap.note}`);
      }
      // management overlap
      const own = [s.underlayIp, s.tunnelIp, ...(s.localNets || []), s.testLoopback && s.testLoopback.ip].filter(Boolean);
      (m.mgmtNets || []).forEach((mg) => own.forEach((c) => {
        const cc = parseCidr(c);
        if (cc && overlaps(cc.cidr, mg)) add("error", "mgmt-overlap", `${tag}: ${c} overlaps the protected management network ${mg}.`, "Pick addresses outside the management network; do not change its routing.");
      }));
      // tunnel addressing
      const a = parseCidr(s.tunnelIp), b = parseCidr(peer.tunnelIp);
      if (a && b && i === 0) {
        if (a.cidr !== b.cidr) add("error", "tunnel-subnet", `Tunnel addresses ${s.tunnelIp} and ${peer.tunnelIp} are not in the same subnet.`);
        if (a.ip === b.ip) add("error", "tunnel-dup", `Both tunnel interfaces use ${a.addr}.`);
      }
      const u = parseCidr(s.underlayIp), pu = parseCidr(peer.underlayIp);
      if (u && pu && i === 0 && u.ip === pu.ip) add("error", "underlay-dup", `Both sides use underlay address ${u.addr}.`);
      (s.localNets || []).forEach((c) => (peer.localNets || []).forEach((d) => {
        if (i === 0 && overlaps(c, d)) add("error", "nets-overlap", `Protected networks overlap: ${c} (${s.label}) and ${d} (${peer.label}). Route-based VPNs need unique prefixes or NAT.`);
      }));
      (s.localNets || []).forEach((c) => { if (a && overlaps(c, a.cidr)) add("warn", "nets-tunnel", `${tag}: protected network ${c} overlaps the tunnel subnet ${a.cidr}.`); });
    });
    // selector / proxy-ID matching
    const sel = (s, peer) => {
      if (EXT.policyBased.has(s.vendor) && s.policyBased) return { local: s.localNets || [], remote: peer.localNets || [] };
      if (s.proxyIds && s.proxyIds.length) return { local: s.proxyIds.map((p) => p.local), remote: s.proxyIds.map((p) => p.remote) };
      return { local: ["0.0.0.0/0"], remote: ["0.0.0.0/0"] };
    };
    const sa = sel(m.sides[0], m.sides[1]), sb = sel(m.sides[1], m.sides[0]);
    const norm = (l) => l.map((c) => (parseCidr(c) || { cidr: c }).cidr).sort().join(",");
    if (norm(sa.local) !== norm(sb.remote) || norm(sa.remote) !== norm(sb.local))
      add("error", "selectors", `Phase 2 selectors / proxy IDs do not mirror: ${m.sides[0].label} local [${sa.local}] remote [${sa.remote}] vs ${m.sides[1].label} local [${sb.local}] remote [${sb.remote}].`, "Make each side's local equal the other side's remote (route-based: 0.0.0.0/0 on both, no proxy IDs).");
    if (m.profile === "fips") {
      const g = [eff.ike.dh, eff.esp.pfs];
      if (g.some((x) => [1, 2, 5, 22, 23, 24].includes(+x))) add("error", "fips-dh", "FIPS profile: DH groups 1, 2, 5 and 22-24 are not allowed.");
      if (m.sides.some((s) => (s.caps || "").includes("fipscc") === false)) add("warn", "fips-mode", "FIPS profile: the algorithms are aligned, but each device must run in FIPS-CC mode for a compliant deployment (select the FIPS-CC capability when it does).");
      if (encBits(eff.esp.enc) > encBits(eff.ike.enc)) add("error", "fips-strength", "FIPS: the child SA must not be stronger than the IKE SA (FortiOS FIPS-CC enforces this).");
    }
    if (m.routing.type === "bgp") {
      const b = m.routing.bgp || {}, okAs = (x) => Number.isInteger(+x) && +x >= 1 && +x <= 4294967295;
      if (!okAs(b.asA) || !okAs(b.asB)) add("error", "bgp-as", "BGP AS numbers must be integers 1-4294967295.");
      else if (+b.asA === +b.asB) add("error", "bgp-same-as", "Both sides use the same AS number: this tool renders eBGP; use different AS numbers.");
      m.sides.forEach((s, k) => { if ((s.vendor === "panos" || s.vendor === "panorama") && (+(k === 0 ? b.asA : b.asB) > 65535 || +(k === 0 ? b.asB : b.asA) > 65535)) add("error", "bgp-as-2byte", `${s.label}: a PAN-OS virtual router here rejects 4-byte AS numbers (commit fails with "Peer-AS number does not fit in 2-byte AS format"); use AS numbers up to 65535 on tunnels that touch PAN-OS.`); });
      m.sides.forEach((s) => { if (b.advertise !== false && !(s.localNets || []).length) add("warn", "bgp-no-nets", `${s.label}: advertising is on but there are no protected networks to advertise.`); });
      add("info", "bgp-scope", "BGP: one eBGP neighbour on the peer's tunnel address; only the protected networks (test loopback nets in the lab) are advertised, each with a local discard anchor route. Authentication is not rendered; add MD5/TCP-AO per your policy.");
      m.sides.forEach((s, k) => { if (s.vendor === "ftd") add("warn", "bgp-ftd", `${s.label}: FTD BGP output is rendered from the FDM schema and has not been run live.`); });
    }
    if (ctx && ctx.pskLength !== undefined && ctx.pskLength > 0) {
      if (ctx.pskLength < 14) add("error", "psk-length", "PSK shorter than 14 characters (FIPS minimum on FortiOS 7.6.1+).");
      else if (ctx.pskLength < 32) add("warn", "psk-length", "Use a PSK of 32+ random characters.");
    }
    // imported-config checks
    if (ctx && ctx.imports) ctx.imports.forEach((imp) => {
      if (imp.kind === "fortigate" && !m.existingTunnel) m.sides.forEach((s, k) => { if (s.vendor !== "fortigate") return; const rg = ipOnly(m.sides[1 - k].underlayIp);
        imp.phase1.filter((x) => x.remote === rg && x.name !== (s.tunnelIf || m.name)).forEach((x) => add("error", "forti-dup-gw-import", `Imported FortiGate config: phase 1 "${x.name}" already uses remote gateway ${rg}; FortiOS rejects a duplicate. Reuse that tunnel (Tunnel already exists) or pick another peer address.`)); });
      if (imp.kind === "fortigate") imp.policies.filter((p) => p.status === "disable").forEach((p) => {
        const tn = m.sides.find((s) => s.vendor === "fortigate");
        const tun = tn ? (tn.tunnelIf || m.name) : null;
        if (tun && (p.srcintf.includes(tun) || p.dstintf.includes(tun))) add("error", "forti-policy-disabled", `Imported FortiGate config: policy ${p.id} (${p.name || "unnamed"}) for tunnel ${tun} is disabled. Enable it or IKE is ignored.`);
      });
      imp.addresses.forEach((c) => m.sides.forEach((s) => [s.tunnelIp, ...(s.localNets || [])].forEach((x) => {
        const cc = parseCidr(x); if (cc && c.cidr && overlaps(cc.cidr, c.cidr) && imp.side !== undefined && imp.side !== m.sides.indexOf(s)) {
          add("warn", "import-overlap", `${s.label}: ${x} overlaps ${c.cidr} on ${imp.name} (${c.where}).`);
        }
      })));
    });
    EXT.checks.forEach((fn) => fn(m, add, { eff, ctx }));
    const order = { error: 0, warn: 1, info: 2 };
    out.sort((x, y) => order[x.level] - order[y.level]);
    return out;
  }

  // ---------------------------------------------------------------- importers (structural facts only; secrets are never read)
  function parseFortiConf(text) {
    const lines = String(text).split(/\r?\n/);
    const res = { kind: "fortigate", name: "FortiGate config", interfaces: [], zones: [], vdoms: [], phase1: [], policies: [], addresses: [], hostname: "" };
    const stack = []; let cur = null;
    const SKIP = /^(set|unset)\s+(psksecret|password|passwd|private-key|certificate|key|secret|auth-pwd|ppk-secret|.*-key|.*password.*)\b/i;
    for (let raw of lines) {
      const l = raw.trim();
      if (!l || l.startsWith("#")) continue;
      let mm;
      if ((mm = l.match(/^config\s+(.+)$/))) { stack.push({ sect: mm[1], edit: null }); continue; }
      if (l === "end") { stack.pop(); continue; }
      const top = stack[stack.length - 1];
      if (!top) continue;
      if ((mm = l.match(/^edit\s+"?([^"]*)"?$/))) {
        top.edit = { name: mm[1], props: {} };
        if (top.sect === "vdom" && stack.length === 1) res.vdoms.push(mm[1]);
        continue;
      }
      if (l === "next") {
        const e = top.edit; top.edit = null;
        if (!e) continue;
        const p = e.props;
        if (top.sect === "system interface") {
          const ip = p.ip ? p.ip.split(/\s+/) : [];
          let cidr = "";
          if (ip.length === 2) { const len = ip[1].split(".").reduce((a, o) => a + ((+o).toString(2).match(/1/g) || []).length, 0); cidr = `${ip[0]}/${len}`; }
          res.interfaces.push({ name: e.name, ip: cidr, vdom: p.vdom || "", type: p.type || "physical", role: p.role || "" });
          if (cidr && parseCidr(cidr) && parseCidr(cidr).len < 32) res.addresses.push({ cidr: parseCidr(cidr).cidr, where: "interface " + e.name });
        } else if (top.sect === "system zone") res.zones.push({ name: e.name, interfaces: (p.interface || "").replace(/"/g, "").split(/\s+/).filter(Boolean) });
        else if (top.sect === "vpn ipsec phase1-interface") res.phase1.push({ name: e.name, interface: p.interface || "", remote: p["remote-gw"] || "", ikeVersion: p["ike-version"] || "1" });
        else if (top.sect === "firewall policy") res.policies.push({ id: e.name, name: p.name || "", status: p.status || "enable",
          srcintf: (p.srcintf || "").replace(/"/g, "").split(/\s+/).filter(Boolean), dstintf: (p.dstintf || "").replace(/"/g, "").split(/\s+/).filter(Boolean) });
        else if (top.sect === "router static" && p.dst) { const d = p.dst.split(/\s+/); if (d.length === 2) { const len = d[1].split(".").reduce((a, o) => a + ((+o).toString(2).match(/1/g) || []).length, 0); res.addresses.push({ cidr: `${d[0]}/${len}`.replace(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/, (x, a, b) => parseCidr(`${a}/${b}`).cidr), where: "static route" }); } }
        else if (top.sect === "system global" ) {}
        continue;
      }
      if ((mm = l.match(/^set\s+hostname\s+"?([^"]*)"?/)) && top.sect === "system global") { res.hostname = mm[1]; continue; }
      if (SKIP.test(l)) continue;
      if (top.edit && (mm = l.match(/^set\s+(\S+)\s+(.*)$/))) {
        const k = mm[1];
        if (["ip", "vdom", "type", "role", "interface", "remote-gw", "ike-version", "status", "srcintf", "dstintf", "name", "dst"].includes(k)) top.edit.props[k] = mm[2].replace(/^"|"$/g, "");
      }
    }
    if (res.hostname) res.name = res.hostname;
    return res;
  }

  // Minimal XML parser (elements, attributes, text). Enough for PAN-OS configs; no DTDs, no entities beyond the basic five.
  function parseXml(text) {
    const s = String(text);
    const root = { tag: "#root", attrs: {}, children: [], text: "" };
    const stack = [root];
    const re = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!\[CDATA\[([\s\S]*?)\]\]>|<(\/?)([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g;
    const unesc = (t) => t.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
    let mm;
    while ((mm = re.exec(s))) {
      if (mm[1] !== undefined) { stack[stack.length - 1].text += mm[1]; continue; }
      if (mm[6] !== undefined) { stack[stack.length - 1].text += unesc(mm[6]); continue; }
      if (!mm[3]) continue;
      if (mm[2] === "/") { if (stack.length > 1) stack.pop(); continue; }
      const attrs = {};
      (mm[4] || "").replace(/([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g, (x, k, a, b) => { attrs[k] = unesc(a !== undefined ? a : b); return ""; });
      const node = { tag: mm[3], attrs, children: [], text: "" };
      stack[stack.length - 1].children.push(node);
      if (!mm[5]) stack.push(node);
    }
    return root;
  }
  const kids = (n, tag) => (n ? n.children.filter((c) => c.tag === tag) : []);
  const kid = (n, tag) => kids(n, tag)[0];
  const path = (n, ...tags) => tags.reduce((a, t) => (a ? kid(a, t) : null), n);
  const entries = (n) => kids(n, "entry");
  const members = (n) => kids(n, "member").map((x) => x.text.trim());
  function panDeviceFacts(dev, where) {
    const f = { interfaces: [], zones: [], vrs: [], vsys: [], addresses: [] };
    const ifc = path(dev, "network", "interface");
    const addIf = (name, ipNode, kind) => {
      const ips = entries(ipNode).map((e) => e.attrs.name);
      f.interfaces.push({ name, ip: ips[0] || "", kind });
      ips.forEach((ip) => { const c = parseCidr(ip); if (c && c.len < 32) f.addresses.push({ cidr: c.cidr, where: `${where} ${name}` }); });
    };
    entries(path(ifc, "ethernet")).forEach((e) => {
      addIf(e.attrs.name, path(e, "layer3", "ip"), "ethernet");
      entries(path(e, "layer3", "units")).forEach((u) => addIf(u.attrs.name, path(u, "ip"), "subinterface"));
    });
    entries(path(ifc, "aggregate-ethernet")).forEach((e) => addIf(e.attrs.name, path(e, "layer3", "ip"), "aggregate"));
    entries(path(ifc, "loopback", "units")).forEach((e) => addIf(e.attrs.name, path(e, "ip"), "loopback"));
    entries(path(ifc, "tunnel", "units")).forEach((e) => addIf(e.attrs.name, path(e, "ip"), "tunnel"));
    entries(path(ifc, "vlan", "units")).forEach((e) => addIf(e.attrs.name, path(e, "ip"), "vlan"));
    entries(path(dev, "network", "virtual-router")).forEach((v) => {
      f.vrs.push({ name: v.attrs.name, interfaces: members(path(v, "interface")) });
      entries(path(v, "routing-table", "ip", "static-route")).forEach((r) => { const d = path(r, "destination"); const c = d && parseCidr(d.text.trim()); if (c && c.len > 0) f.addresses.push({ cidr: c.cidr, where: `${where} route ${r.attrs.name}` }); });
    });
    entries(path(dev, "vsys")).forEach((v) => {
      f.vsys.push(v.attrs.name);
      entries(path(v, "zone")).forEach((z) => f.zones.push({ name: z.attrs.name, vsys: v.attrs.name, interfaces: members(path(z, "network", "layer3")) }));
    });
    return f;
  }
  function parsePanXml(text) {
    const doc = parseXml(text);
    const cfg = kid(doc, "config") || path(doc, "response", "result", "config");
    if (!cfg) throw new Error("Not a PAN-OS configuration (no <config> element)");
    const dev = path(cfg, "devices");
    const local = entries(dev).find((e) => e.attrs.name === "localhost.localdomain") || entries(dev)[0];
    const res = { kind: "panos", name: "PAN-OS config", version: (cfg.attrs && (cfg.attrs["detail-version"] || cfg.attrs.version)) || "", interfaces: [], zones: [], vrs: [], vsys: [], templates: [], templateStacks: [], deviceGroups: [], addresses: [], hostname: "" };
    if (!local) return res;
    const hn = path(local, "deviceconfig", "system", "hostname");
    if (hn) res.hostname = res.name = hn.text.trim();
    const own = panDeviceFacts(local, "device");
    Object.assign(res, { interfaces: own.interfaces, zones: own.zones, vrs: own.vrs, vsys: own.vsys, addresses: own.addresses });
    const tpls = entries(path(local, "template"));
    if (tpls.length || path(local, "device-group")) {
      res.kind = "panorama";
      tpls.forEach((t) => {
        const tdev = entries(path(t, "config", "devices"))[0];
        const f = tdev ? panDeviceFacts(tdev, `template ${t.attrs.name}`) : { interfaces: [], zones: [], vrs: [], vsys: [], addresses: [] };
        res.templates.push({ name: t.attrs.name, ...f });
        f.interfaces.forEach((x) => res.interfaces.push({ ...x, template: t.attrs.name }));
        f.zones.forEach((x) => res.zones.push({ ...x, template: t.attrs.name }));
        f.vrs.forEach((x) => res.vrs.push({ ...x, template: t.attrs.name }));
        res.addresses.push(...f.addresses);
      });
      entries(path(local, "template-stack")).forEach((t) => res.templateStacks.push({ name: t.attrs.name, templates: members(path(t, "templates")), devices: entries(path(t, "devices")).map((d) => d.attrs.name) }));
      res.deviceGroupDevices = {};
      entries(path(local, "device-group")).forEach((d) => { res.deviceGroups.push(d.attrs.name); res.deviceGroupDevices[d.attrs.name] = entries(path(d, "devices")).map((x) => x.attrs.name); });
    }
    return res;
  }
  function importBackup(fileName, text) {
    const t = String(text).trimStart();
    if (t.startsWith("<")) return parsePanXml(text);
    if (/^#config-version=|^config system /m.test(t)) return parseFortiConf(text);
    throw new Error(`${fileName}: not a FortiGate .conf or PAN-OS XML file`);
  }

  // ---------------------------------------------------------------- full render
  function renderAll(m, opts) {
    m = applySiteNames(m);
    const eff = effectiveCrypto(m);
    return { crypto: eff, sides: [0, 1].map((i) => render(m, i, opts)), checks: precheck(m, opts && opts.ctx) };
  }
  function cryptoSummary(m) {
    const e = effectiveCrypto(m);
    const s = cryptoSummaryOf(e);
    if (isIkev1(m)) s.ike = s.ike.replace(/^IKEv2 /, "IKEv1 ");
    return s;
  }
  function cryptoSummaryOf(e) {
    return {
      ike: `IKEv2 ${e.ike.enc} ${isGcm(e.ike.enc) ? "PRF " : ""}${e.ike.integ} DH${e.ike.dh} ${e.ike.life}s`,
      esp: `ESP ${e.esp.enc}${e.esp.integ === "none" ? "" : " " + e.esp.integ} PFS DH${e.esp.pfs} ${e.esp.life}s`,
      forti: { p1: FORTI.p1(e.ike), p2: FORTI.p2(e.esp) },
      pan: { ike: `${e.ike.enc}/${PAN.ikeHash(e.ike)}/${PAN.dh(e.ike.dh)}`, esp: `${e.esp.enc}/${PAN.espAuth(e.esp)}/${PAN.dh(e.esp.pfs)}` },
      ftd: { ike: `${FTD.enc(e.ike.enc)}/${FTD.integ(e.ike.integ)}/${FTD.dh(e.ike.dh)}`, esp: `${FTD.enc(e.esp.enc)}/${FTD.integ(e.esp.integ)}` },
    };
  }

  return { VERSION, BUILD_DATE, LATEST_URL, PSK_PLACEHOLDER, PROFILES, CAPS, DEFAULT_CAPS, TERMS, ENC, INTEG, DH, registerVendor, EXT, names, bgpInfo, FTD, renderFtdCore: renderFtd,
    VENDOR_LABELS, sanitizeName, siteStem, applySiteNames, cryptoSummaryOf, FORTI, PAN, isGcm, VENDOR_DEFAULTS, VENDOR_FIELDS, switchVendor, fipsNotes, FIPS_MODE,
    parseCidr, overlaps, defaultModel, exportModel, importModel, effectiveCrypto, cryptoSummary, ikeVersionOf, isIkev1,
    render, renderAll, renderForti, renderPan, renderFtd, renderIosxe, panOps, panOpToXml, panApiCalls, panOpToCli, precheck,
    parseFortiConf, parsePanXml, parseXml, importBackup };
});
