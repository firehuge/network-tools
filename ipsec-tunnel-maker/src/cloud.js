/* IPSEC Tunnel Maker cloud peers: AWS, Azure, Google Cloud, Oracle Cloud, IBM Cloud, Zscaler ZIA and Prisma Access.
 * A cloud design is a normal two-sided design whose second side has vendor "cloud" and a provider. The cloud side is
 * rendered here (console steps + provider CLI); the on-prem side is rendered by the existing vendor renderers once per
 * cloud tunnel (each cloud tunnel becomes its own two-sided model), then merged with the redundancy blocks below.
 * Pure functions only; no network APIs. Provider facts are from official documentation (see docs/CLOUD.md). */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.PROVIDERS) return ITM;
  const { CAPS, PROFILES, parseCidr, overlaps, PSK_PLACEHOLDER } = ITM;
  const baseRenderAll = ITM.renderAll, basePrecheck = ITM.precheck, baseSummary = ITM.cryptoSummary;
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join(".");
  const ipOnly = (s) => { const c = parseCidr(s); return c ? c.addr : ""; };
  const host = (cidr, k) => { const c = parseCidr(cidr); return c ? intToIp(c.net + k) : ""; };
  const isGcm = (e) => /gcm/.test(e || "");
  const bits = (e) => (/256/.test(e) ? 256 : 128);
  const uniq = (a) => [...new Set(a)];
  const ALL_ENC = ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"];
  const CBC_ONLY = ["aes-256-cbc", "aes-128-cbc"];

  // ---------------------------------------------------------------- provider catalogue (doc-checked facts)
  // ike/esp: encryption, integrity and DH groups each provider accepts (in our vocabulary). life: [min, max] seconds,
  // fixed: values we always use for that provider. inside: tunnel inside addressing. cloudHost/peerHost: host offsets in the /30.
  const PROVIDERS = {
    aws: {
      label: "AWS Site-to-Site VPN", short: "AWS", kind: "site-to-site",
      variants: { vgw: "Virtual private gateway (VGW)", tgw: "Transit gateway (TGW)" }, variant: "vgw",
      ike: { enc: ALL_ENC, integ: ["sha256", "sha384", "sha512"], dh: [2, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24] },
      esp: { enc: ALL_ENC, integ: ["sha256", "sha384", "sha512"], dh: [2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24] },
      life: { ike: [900, 28800], esp: [900, 3600] }, ikeVersions: "IKEv1, IKEv2 (restrict to IKEv2)",
      dpd: "DPD timeout 40 s default (30 s minimum); action clear (default), restart or none. We set restart.",
      natT: "NAT-T supported (UDP 4500).",
      tunnels: { default: 2, allowed: [2, 4], note: "Every VPN connection has two tunnels, each to a different AWS public IP in a different AZ. Configure both. Four tunnels = two VPN connections (ECMP needs a transit gateway and BGP)." },
      routing: ["static", "bgp"], staticMode: "active-standby", bgpMode: "ecmp",
      asn: { cloudDefault: 64512, cloudRanges: [[64512, 65534], [4200000000, 4294967294]], peerReserved: [7224, 9059, 10124, 17943],
        peerNote: "Customer gateway ASN 1-2147483647 (except 7224 everywhere, 9059 eu-west-1, 10124 ap-northeast-1, 17943 ap-southeast-1); the 32-bit private range 4200000000-4294967294 is not supported for the customer gateway." },
      inside: { range: "169.254.0.0/16", len: 30, cloudHost: 1, peerHost: 2,
        reserved: ["169.254.0.0/30", "169.254.1.0/30", "169.254.2.0/30", "169.254.3.0/30", "169.254.4.0/30", "169.254.5.0/30", "169.254.169.252/30"],
        note: "/30 from 169.254.0.0/16, unique per virtual private gateway; AWS takes the first host, the customer gateway the second." },
      mtu: (eff, natT) => isGcm(eff.esp.enc) ? (natT ? [1438, 1398] : [1446, 1406]) : (eff.esp.integ === "sha512" ? (natT ? [1406, 1366] : [1422, 1382]) : eff.esp.integ === "sha384" ? [1422, 1382] : (natT ? [1422, 1382] : [1438, 1398])),
      policyBased: "Route-based only. Traffic selectors default to 0.0.0.0/0; AWS supports one SA pair per tunnel, so policy-based devices must summarize to one selector pair.",
      docs: ["https://docs.aws.amazon.com/vpn/latest/s2svpn/VPNTunnels.html", "https://docs.aws.amazon.com/vpn/latest/s2svpn/tunnel-configure.html",
        "https://docs.aws.amazon.com/vpn/latest/s2svpn/cgw-options.html", "https://docs.aws.amazon.com/vpn/latest/s2svpn/cgw-best-practice.html",
        "https://docs.aws.amazon.com/vpn/latest/s2svpn/initiate-vpn-tunnels.html", "https://docs.aws.amazon.com/cli/latest/reference/ec2/modify-vpn-tunnel-options.html"],
    },
    azure: {
      label: "Azure VPN Gateway", short: "Azure", kind: "site-to-site",
      variants: { "active-standby": "Active-standby (one public IP)", "active-active": "Active-active (two public IPs)" }, variant: "active-active",
      ike: { enc: ALL_ENC, integ: ["sha256", "sha384"], dh: [14, 19, 20, 24] },
      esp: { enc: ALL_ENC, integ: ["sha256"], dh: [14, 19, 20, 24] },
      life: { ike: [28800, 28800], esp: [300, 172799] }, fixed: { ike: 28800 }, ikeVersions: "IKEv2 for route-based gateways (IKEv1 only on policy-based Basic)",
      dpd: "DPD timeout 45 s default (9-3600 s; Microsoft recommends 30-45 s).", natT: "NAT-T supported.",
      tunnels: { default: 2, allowed: [1, 2, 4], note: "Active-standby: one tunnel. Active-active: one connection, two tunnels (one per gateway instance) to the same on-prem device. Four tunnels = two on-prem devices, each its own local network gateway." },
      routing: ["static", "bgp"], staticMode: "active-standby", bgpMode: "ecmp",
      asn: { cloudDefault: 65515, cloudRanges: [[1, 4294967295]], peerReserved: [8074, 8075, 12076, 65515, 65517, 65518, 65519, 65520, 23456],
        peerReservedRanges: [[64496, 64511], [65535, 65551]], peerNote: "Azure reserves 8074, 8075, 12076, 65515, 65517-65520; IANA 23456, 64496-64511, 65535-65551. 32-bit ASNs are supported (set them with the CLI/PowerShell)." },
      inside: { range: "169.254.21.0-169.254.22.255", len: 30, cloudHost: 1, peerHost: 2,
        note: "BGP uses APIPA: the Azure custom APIPA BGP address must be in 169.254.21.0-169.254.22.255 and unique; with APIPA the on-prem device must initiate BGP." },
      mtu: () => [1400, 1350], policyBased: "Route-based gateways accept any-to-any; set UsePolicyBasedTrafficSelectors for policy-based peers.",
      docs: ["https://learn.microsoft.com/en-us/azure/vpn-gateway/ipsec-ike-policy-howto", "https://learn.microsoft.com/en-us/azure/vpn-gateway/configure-bgp",
        "https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-highlyavailable", "https://learn.microsoft.com/en-us/azure/vpn-gateway/about-active-active-gateways",
        "https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-about-vpn-devices"],
    },
    gcp: {
      label: "Google Cloud HA VPN", short: "Google Cloud", kind: "site-to-site",
      variants: { ha: "HA VPN (99.99% SLA, BGP)", classic: "Classic VPN (single tunnel, static)" }, variant: "ha",
      ike: { enc: ALL_ENC, integ: ["sha256", "sha384", "sha512"], dh: [2, 5, 14, 15, 16, 19, 20, 21, 31] },
      esp: { enc: ALL_ENC, integ: ["sha256", "sha512"], dh: [2, 5, 14, 15, 16, 19, 20, 21, 31] },
      life: { ike: [36000, 36000], esp: [10800, 10800] }, fixed: { ike: 36000, esp: 10800 }, ikeVersions: "IKEv2 (IKEv1 only AES-128/SHA1/group 2)",
      dpd: "Cloud VPN runs DPD; keep it on (on-idle) on the peer.", natT: "Supported for peers behind NAT (one-to-one NAT).",
      tunnels: { default: 2, allowed: [1, 2, 4], note: "HA VPN: two interfaces; configure a tunnel on both for the 99.99% SLA. One peer IP -> SINGLE_IP_INTERNALLY_REDUNDANT (2 tunnels); two -> TWO_IPS_REDUNDANCY (2 tunnels); four -> FOUR_IPS_REDUNDANCY (4 tunnels)." },
      routing: ["bgp"], staticMode: "active-standby", bgpMode: "ecmp",
      asn: { cloudDefault: 64514, cloudRanges: [[64512, 65534], [4200000000, 4294967294]], peerReserved: [16550],
        peerNote: "Cloud Router uses a private ASN (64512-65534 or 4200000000-4294967294); 16550 is only for Partner Interconnect." },
      inside: { range: "169.254.0.0/16", len: 30, cloudHost: 1, peerHost: 2, note: "/30 from 169.254.0.0/16 per tunnel, unique across all Cloud Routers in the VPC; use the first or second host only." },
      mtu: () => [1460, 1420], policyBased: "Route-based (HA VPN); Classic VPN also supports policy-based selectors.",
      docs: ["https://cloud.google.com/network-connectivity/docs/vpn/concepts/supported-ike-ciphers", "https://cloud.google.com/network-connectivity/docs/vpn/how-to/creating-ha-vpn",
        "https://cloud.google.com/network-connectivity/docs/vpn/how-to/configuring-peer-gateway", "https://cloud.google.com/network-connectivity/docs/vpn/concepts/advanced",
        "https://cloud.google.com/network-connectivity/docs/vpn/concepts/classic-vpn"],
    },
    oci: {
      label: "Oracle Cloud Site-to-Site VPN", short: "Oracle Cloud", kind: "site-to-site",
      variants: { v2: "Site-to-Site VPN v2 (IPSec connection, two tunnels)" }, variant: "v2",
      ike: { enc: CBC_ONLY, integ: ["sha256", "sha384"], dh: [2, 5, 14, 19, 20, 24] },
      esp: { enc: ALL_ENC, integ: ["sha256"], dh: [2, 5, 14, 19, 20, 24] },
      life: { ike: [28800, 28800], esp: [3600, 3600] }, ikeVersions: "IKEv1 or IKEv2 (per tunnel)",
      dpd: "DPD on; Oracle tunnels can be set to initiator-and-responder or responder-only.", natT: "Supported (set the CPE IKE identifier when the CPE is behind NAT).",
      tunnels: { default: 2, allowed: [2], note: "Each IPSec connection has two tunnels on different Oracle headends; Oracle routes asymmetrically across both, so allow traffic on both." },
      routing: ["static", "bgp"], staticMode: "active-standby", bgpMode: "ecmp",
      asn: { cloudDefault: 31898, cloudFixed: true, cloudRanges: [[31898, 31898], [14544, 14544]], peerReserved: [31898, 14544],
        peerNote: "Oracle's BGP ASN is 31898 (14544 in Serbia Central; Government regions differ). Use 2- or 4-byte ASNs for the CPE." },
      inside: { range: "0.0.0.0/0", len: 30, cloudHost: 1, peerHost: 2, note: "Inside tunnel interface IPs (/30 or /31) are required for BGP; any range that does not overlap your networks." },
      mtu: () => [1430, 1387], policyBased: "Route-based recommended; policy-based CPEs need the encryption domain configured on the tunnel.",
      docs: ["https://docs.oracle.com/en-us/iaas/Content/Network/Reference/supportedIPsecparams.htm", "https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/ip-sec-tunnel_update.htm",
        "https://docs.oracle.com/en-us/iaas/Content/Network/Tasks/overviewIPsec.htm", "https://docs.oracle.com/en-us/iaas/Content/Network/Reference/junipersrxCPE.htm"],
    },
    ibm: {
      label: "IBM Cloud VPC VPN gateway", short: "IBM Cloud", kind: "site-to-site",
      variants: { route: "Route-based gateway (two members, static or dynamic/BGP)", policy: "Policy-based gateway" }, variant: "route",
      ike: { enc: CBC_ONLY, integ: ["sha256", "sha384", "sha512"], dh: [14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 31] },
      esp: { enc: ALL_ENC, integ: ["sha256", "sha384", "sha512"], dh: [14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 31] },
      life: { ike: [1800, 86400], esp: [1800, 86400] }, ikeVersions: "IKEv2 recommended (IKEv1 deprecated)",
      dpd: "DPD: action restart, interval 2 s, timeout 10 s by default.", natT: "Supported.",
      tunnels: { default: 2, allowed: [1, 2], note: "Route-based gateway: two members, each with its own public IP, one tunnel to each. Policy-based: active/standby members." },
      routing: ["static", "bgp"], staticMode: "active-standby", bgpMode: "ecmp",
      asn: { cloudDefault: 64520, cloudRanges: [[1, 4294967295]], peerReserved: [],
        peerNote: "Dynamic route-based gateways default to local ASN 64520 and must be attached to a Transit Gateway; avoid ASNs that IBM lists as restricted." },
      inside: { range: "169.254.0.0/16", len: 30, cloudHost: 1, peerHost: 2, note: "Tunnel interface IPs from 169.254.0.0/16, a different /30 per tunnel, not overlapping VPC or transit-gateway prefixes." },
      mtu: () => [1400, 1360], policyBased: "Policy-based gateway uses local/peer CIDRs as selectors; route-based uses VTIs.",
      docs: ["https://cloud.ibm.com/docs/vpc?topic=vpc-using-vpn", "https://cloud.ibm.com/docs/vpc?topic=vpc-creating-ike-policy", "https://cloud.ibm.com/docs/vpc?topic=vpc-creating-ipsec-policy",
        "https://cloud.ibm.com/docs/vpc?topic=vpc-vpn-create-gateway", "https://cloud.ibm.com/docs/vpc?topic=vpc-planning-considerations-vpn"],
    },
    zscaler: {
      label: "Zscaler ZIA IPsec (internet forwarding)", short: "Zscaler ZIA", kind: "internet-forwarding",
      variants: { zia: "ZIA Location with primary + secondary ZEN tunnels" }, variant: "zia",
      ike: { enc: CBC_ONLY, integ: ["sha256", "sha384", "sha512"], dh: [2, 5, 14, 19, 20, 21] },
      esp: { enc: ALL_ENC, integ: ["sha256", "sha384", "sha512"], dh: [2, 5, 14, 19, 20, 21] },
      life: { ike: [86400, 86400], esp: [28800, 28800] }, fixed: { ike: 86400, esp: 28800 }, ikeVersions: "IKEv2 (IKEv1 disabled for new tenants)",
      pfs: "Decision: PFS stays on (the profile's group, DH 20). ZIA supports phase 2 PFS enabled or disabled; Zscaler's 'Understanding IPSec VPNs' page recommends disabling it but gives no security reason, and the same page recommends AES-GCM over NULL. The tool never renders NULL ESP, both profiles call for PFS (NIST SP 800-77r1, RFC 8247), and ZIA rekeys ESP only every 8 h, so the DH cost is small. To follow Zscaler's recommendation instead, turn PFS off in your device's phase 2 by hand after applying (the tool always renders PFS); ZIA accepts either.",
      dpd: "DPD 20 s, 5 retries; NAT keepalive 20 s.", natT: "Supported.",
      tunnels: { default: 2, allowed: [2], note: "One tunnel to the primary ZEN and one to the secondary ZEN (different data centers); the secondary is a standby path." },
      routing: ["static"], staticMode: "active-standby", bgpMode: null,
      asn: null,
      inside: { range: "169.254.0.0/16", len: 30, cloudHost: 1, peerHost: 2, note: "Zscaler has no tunnel inside addresses; the /30 is local to your device (needed by numbered VTIs) and never configured in ZIA." },
      mtu: () => [1400, 1360], policyBased: "Route-based or policy-based; at most 8 child SAs per tunnel.",
      docs: ["https://help.zscaler.com/zia/understanding-ipsec-vpns", "https://help.zscaler.com/zia/configuring-ipsec-vpn-tunnels",
        "https://www.zscaler.com/blogs/product-insights/new-ipsec-traffic-forwarding-guidance-zscaler-customers",
        "https://www.zscaler.com/resources/reference-architectures/traffic-forwarding-in-zscaler-internet-access.pdf",
        "https://help.zscaler.com/zia/ipsec-vpn-configuration-guide-fortigate-firewall", "https://help.zscaler.com/zia/ipsec-vpn-configuration-guide-palo-alto-networks-firewall",
        "https://help.zscaler.com/zia/ipsec-vpn-configuration-guide-cisco-asa-55xx"],
    },
    prisma: {
      label: "Palo Alto Prisma Access", short: "Prisma Access", kind: "site-to-site",
      variants: { rn: "Remote Network (branch)", sc: "Service Connection (HQ / data center)" }, variant: "rn",
      ike: { enc: CBC_ONLY, integ: ["sha256", "sha384", "sha512"], dh: [14, 19, 20] },
      esp: { enc: ALL_ENC, integ: ["sha256", "sha384", "sha512"], dh: [14, 19, 20] },
      life: { ike: [180, 28800 * 8], esp: [180, 28800] }, ikeVersions: "IKEv2 only, IKEv2 preferred, or IKEv1",
      dpd: "IKEv2 liveness check / DPD on by default.", natT: "Supported.",
      tunnels: { default: 2, allowed: [1, 2, 3, 4], note: "Remote network: one tunnel, plus a secondary WAN tunnel (active/standby), or up to four tunnels with ECMP load balancing (BGP only). Service connection: primary + secondary tunnel." },
      routing: ["static", "bgp"], staticMode: "active-standby", bgpMode: "ecmp",
      asn: { cloudDefault: 65534, cloudRanges: [[64512, 65534], [4200000000, 4294967294]], peerReserved: [],
        peerNote: "Prisma Access infrastructure AS defaults to 65534 (RFC 6996 private, 2- or 4-byte). Use an RFC 6996 private AS for your peer and a different one from the infrastructure AS." },
      inside: { range: "0.0.0.0/0", len: 30, cloudHost: 1, peerHost: 2, note: "Prisma Access has no tunnel addresses of its own; the tool puts the optional BGP Local IP Address on the first host and your Peer IP Address on the second. Keep them out of your infrastructure subnet and out of 169.254.0.0/16 and 100.64.0.0/10, which Prisma Access reserves internally." },
      mtu: () => [1400, 1360], policyBased: "Route-based; proxy IDs only for policy-based branch devices.",
      docs: ["https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-remote-networks/onboard-a-remote-network",
        "https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-service-connections/configure-a-service-connection",
        "https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-setup/configure-the-prisma-access-service-infrastructure",
        "https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles/define-ike-crypto-profiles",
        "https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-advanced-deployments/service-connection-advanced-deployments/route-preferences-for-service-connection-traffic"],
    },
  };
  // Capability entries so the core crypto engine degrades the profile against the provider like any device.
  for (const [k, p] of Object.entries(PROVIDERS)) CAPS["cloud-" + k] = { label: p.label, vendor: "cloud", ikeEnc: p.ike.enc, espEnc: p.esp.enc, dh: uniq(p.ike.dh.filter((g) => p.esp.dh.includes(g))) };
  ITM.DEFAULT_CAPS.cloud = "cloud-aws";
  ITM.TERMS && Object.values(ITM.TERMS).forEach((t) => { t.cloud = t.cloud || "Cloud side (see the cloud tab)"; });
  ITM.VENDOR_LABELS.cloud = "Cloud provider";

  // ---------------------------------------------------------------- crypto: profile -> on-prem caps -> provider limits
  const DH_PREF = [20, 19, 21, 16, 15, 14, 24, 31];
  function cloudCrypto(m) {
    const cs = m.sides[1], prov = PROVIDERS[cs.provider];
    const probe = clone(m); probe.sides[1].caps = "cloud-" + cs.provider; probe.sides[1].vendor = "cloud";
    const e = ITM.effectiveCrypto(probe);
    const ike = Object.assign({}, e.ike), esp = Object.assign({}, e.esp), notes = e.notes.slice();
    const onCap = CAPS[m.sides[0].caps || ITM.DEFAULT_CAPS[m.sides[0].vendor]] || { dh: DH_PREF, ikeEnc: ALL_ENC, espEnc: ALL_ENC };
    const want = { ike: clone(ike), esp: clone(esp) };
    if (!prov.ike.enc.includes(ike.enc)) { const alt = ike.enc.replace("gcm", "cbc"); if (prov.ike.enc.includes(alt) && onCap.ikeEnc.includes(alt)) ike.enc = alt; }
    if (!prov.esp.enc.includes(esp.enc)) { const alt = esp.enc.replace("gcm", "cbc"); if (prov.esp.enc.includes(alt)) esp.enc = alt; }
    if (!prov.ike.integ.includes(ike.integ)) ike.integ = ["sha384", "sha512", "sha256"].find((x) => prov.ike.integ.includes(x));
    if (isGcm(esp.enc)) esp.integ = "none";
    else { if (esp.integ === "none") esp.integ = "sha256"; if (!prov.esp.integ.includes(esp.integ)) esp.integ = ["sha512", "sha256", "sha384"].find((x) => prov.esp.integ.includes(x) && (m.sides[0].vendor !== "routeros" || x !== "sha384")); }
    const okDh = (g, list) => list.includes(+g) && onCap.dh.includes(+g);
    if (!okDh(ike.dh, prov.ike.dh)) ike.dh = DH_PREF.find((g) => okDh(g, prov.ike.dh));
    if (!okDh(esp.pfs, prov.esp.dh)) esp.pfs = DH_PREF.find((g) => okDh(g, prov.esp.dh));
    // Zscaler: Phase 1 SHA-384/SHA-512 integrity is only accepted with DH group 14; keep the stronger DH and use SHA-256.
    if (cs.provider === "zscaler" && ["sha384", "sha512"].includes(ike.integ) && +ike.dh !== 14) ike.integ = "sha256";
    const fix = prov.fixed || {};
    const clamp = (v, [lo, hi]) => Math.min(hi, Math.max(lo, v));
    ike.life = fix.ike || clamp(ike.life, prov.life.ike); esp.life = fix.esp || clamp(esp.life, prov.life.esp);
    const diff = [];
    for (const [ph, a, b] of [["IKE", want.ike, ike], ["ESP", want.esp, esp]]) for (const k of Object.keys(b)) if (String(a[k]) !== String(b[k])) diff.push(`${ph} ${k} ${a[k]} -> ${b[k]}`);
    if (diff.length) notes.push(`${prov.label} cannot do the selected profile exactly; nearest supported set used: ${diff.join(", ")}.`);
    return { ike, esp, notes };
  }

  // ---------------------------------------------------------------- plan: one two-sided model per cloud tunnel
  const TUN_DEFAULT = { fortigate: "", panos: "tunnel.10", panorama: "tunnel.10", ftd: "1", iosxe: "Tunnel10", routeros: "ITM-T10", vyos: "vti10", pfsense: "ipsec1" };
  function tunnelIfFor(side, stem, k) {
    const base = side.tunnelIf || TUN_DEFAULT[side.vendor] || "";
    if (side.vendor === "fortigate") { const suf = `-${k + 1}`; return (base || stem).slice(0, 15 - suf.length).replace(/[-_.]+$/, "") + suf; }
    if (side.vendor === "routeros") return `${(base || "ITM-T").slice(0, 26)}-${k + 1}`;
    const mm = String(base).match(/^(.*?)(\d+)$/);
    return mm ? `${mm[1]}${+mm[2] + k}` : `${base}${k + 1}`;
  }
  function cloudTunnels(m) {
    const cs = m.sides[1], prov = PROVIDERS[cs.provider];
    const n = (cs.tunnels && cs.tunnels.length) ? cs.tunnels.length : prov.tunnels.default;
    const out = [];
    for (let k = 0; k < n; k++) {
      const t = (cs.tunnels || [])[k] || {};
      const inside = parseCidr(t.inside || `169.254.${200 + k}.0/30`);
      const cloudIp = t.publicIp || `203.0.113.${10 + k}`;
      out.push({ k, publicIp: ipOnly(cloudIp) || cloudIp, inside: inside ? inside.cidr : "", cloudInside: inside ? `${host(inside.cidr, prov.inside.cloudHost)}/${inside.len}` : "",
        peerInside: inside ? `${host(inside.cidr, prov.inside.peerHost)}/${inside.len}` : "", onpremIp: t.onpremIp || m.sides[0].underlayIp, onpremIf: t.onpremIf || m.sides[0].underlayIf,
        psk: t.psk || "", role: prov.kind === "internet-forwarding" ? (k === 0 ? "primary ZEN" : "secondary ZEN") : (m.routing.type === "static" ? (k === 0 ? "primary" : "standby") : "active") });
    }
    return out;
  }
  function plan(m) {
    m = ITM.applySiteNames(m);
    const on = m.sides[0], cs = m.sides[1], prov = PROVIDERS[cs.provider];
    if (!prov) throw new Error("Unknown cloud provider " + cs.provider);
    const eff = cloudCrypto(m);
    const tunnels = cloudTunnels(m);
    const stem = m.name;
    const bgp = m.routing.type === "bgp";
    const azureLoop = cs.provider === "azure" && bgp && tunnels.filter((t) => ipOnly(t.onpremIp) === ipOnly(on.underlayIp)).length > 1;
    const rid = on.bgpRouterId || ipOnly(azureLoop ? (cs.bgpLoopback || "169.254.21.250/32") : tunnels[0].peerInside);
    const models = tunnels.map((t, k) => {
      const tm = clone(m);
      tm.name = `${stem}-${k + 1}`.slice(0, 31);
      delete tm.siteNaming; tm.sides.forEach((s) => { delete s.siteName; });
      tm.profile = "custom"; tm.custom = { ike: clone(eff.ike), esp: clone(eff.esp) };
      const s0 = tm.sides[0];
      s0.label = on.label; s0.underlayIp = t.onpremIp; s0.underlayIf = t.onpremIf; s0.tunnelIf = tunnelIfFor(on, stem, k); s0.tunnelIp = t.peerInside;
      s0.bgpRouterId = rid;
      if (s0.vendor === "pfsense") s0.pfOpt = on.pfOpt ? on.pfOpt.replace(/\d+$/, (d) => String(+d + k)) : undefined;
      if (k > 0) {
        if (s0.testLoopback && s0.testLoopback.name && s0.vendor === "fortigate") s0.lanIf = s0.testLoopback.name;
        s0.testLoopback = null; s0.blackhole = false;
        if (s0.vendor === "iosxe") s0.ikePolicy = on.ikePolicy || `${stem}-1-POL`;
      }
      tm.sides[1] = { vendor: "cloud", caps: "cloud-" + cs.provider, label: `${prov.short} ${t.role === "active" ? "tunnel " + (k + 1) : t.role}`,
        underlayIp: `${t.publicIp}/32`, tunnelIp: t.cloudInside, localNets: prov.kind === "internet-forwarding" ? ["0.0.0.0/1", "128.0.0.0/1"] : (cs.localNets || []), testLoopback: null };
      if (m.routing.type === "static" && k > 0) tm.sides[1].localNets = []; // the standby tunnel gets floating routes below
      if (bgp && k > 0 && s0.vendor !== "routeros") tm.routing.bgp = Object.assign({}, tm.routing.bgp, { advertise: false }); // network statements are global
      if (azureLoop) tm.routing = { type: "static", bgp: tm.routing.bgp }, tm.sides[1].localNets = [];
      return tm;
    });
    return { m, on, cs, prov, eff, tunnels, models, stem, bgp, azureLoop, rid, variant: cs.variant || prov.variant,
      asOn: +(m.routing.bgp || {}).asA, asCloud: +((m.routing.bgp || {}).asB || (prov.asn && prov.asn.cloudDefault)) };
  }

  // ---------------------------------------------------------------- on-prem: per-vendor redundancy, steering and MTU blocks
  const CMT = { iosxe: "!", pfsense: "#", asa: "!" };
  const cmt = (v) => CMT[v] || "#";
  const vtiOf = (s) => "vti" + ((String(s.tunnelIf).match(/(\d+)$/) || [0, "10"])[1]);
  const iosTun = (s) => "Tunnel" + ((String(s.tunnelIf).match(/(\d+)$/) || [0, "10"])[1]);
  const panPre = (s) => (s.vendor === "panorama" ? `set template ${s.template || "TPL"} config network` : "set network");
  const fortiTun = (s) => s.tunnelIf;
  const vr = (s) => s.vr || "default";

  // Floating static routes for a standby tunnel (distance 20), used when routing is static and there are several tunnels.
  function floatingRoutes(P, tm, nets, k) {
    const s = tm.sides[0], d = 20, c = (x) => parseCidr(x);
    const v = s.vendor, cli = [], name = `${tm.name}`;
    if (!nets.length) return { cli, gui: "" };
    if (v === "fortigate") { cli.push("config router static"); nets.forEach((n) => cli.push("    edit 0", `        set dst ${c(n).netAddr} ${c(n).mask}`, `        set device "${fortiTun(s)}"`, `        set distance ${d}`, `        set comment "${name} standby"`, "    next")); cli.push("end"); }
    else if (v === "panos" || v === "panorama") nets.forEach((n, j) => cli.push(`${panPre(s)} virtual-router ${vr(s)} routing-table ip static-route ${name}-RT${j + 1} destination ${c(n).cidr}`, `${panPre(s)} virtual-router ${vr(s)} routing-table ip static-route ${name}-RT${j + 1} interface ${s.tunnelIf}`, `${panPre(s)} virtual-router ${vr(s)} routing-table ip static-route ${name}-RT${j + 1} metric ${d * 10}`));
    else if (v === "iosxe") nets.forEach((n) => cli.push(`ip route ${c(n).netAddr} ${c(n).mask} ${iosTun(s)} ${d} name ${name}-standby`));
    else if (v === "vyos") nets.forEach((n) => cli.push(`set protocols static route ${c(n).cidr} interface ${vtiOf(s)} distance ${d}`));
    else if (v === "pfsense") cli.push(`# pfSense: System > Routing > Gateway Groups: Tier 1 = tunnel 1 VTI gateway, Tier 2 = ${s.tunnelIf} gateway; route ${nets.join(", ")} via the group (Trigger level: Member down).`);
    else if (v === "routeros") cli.push(`# RouterOS is policy-based: the first matching policy wins, so ${nets.join(", ")} uses tunnel 1 only. For failover, disable tunnel 1's policies (/ip ipsec policy disable [find comment~"${P.stem}-1"]) or script it from netwatch.`);
    else if (v === "ftd") cli.push(`# FTD: Routing > Static Routing > Add: ${nets.join(", ")}, interface ${tm.name}-vti, metric ${d}.`);
    const gui = { fortigate: `Network > Static Routes > Create New: ${nets.join(", ")} via ${fortiTun(s)}, Administrative distance ${d} (standby path, used only when tunnel 1 is down).`,
      panos: `Network > Virtual Routers > ${vr(s)} > Static Routes > Add: ${nets.join(", ")}, Interface ${s.tunnelIf}, Metric ${d * 10}; enable Path Monitoring (or Tunnel Monitor on the IPSec tunnel) so the primary route is withdrawn when tunnel 1 fails.`,
      iosxe: `Configuration > Routing > Static Routing > Add: ${nets.join(", ")} via ${iosTun(s)}, distance ${d}.`, vyos: `Static routes: ${nets.join(", ")} via ${vtiOf(s)} distance ${d} (standby).`,
      pfsense: `System > Routing > Gateway Groups > Add: tunnel 1 gateway Tier 1, ${s.tunnelIf} gateway Tier 2; System > Routing > Static Routes: ${nets.join(", ")} via the gateway group.`,
      routeros: `IP > IPsec > Policies: RouterOS uses the first matching policy; failover means disabling tunnel 1's policies (netwatch script).`, ftd: `Routing > Static Routing > Add: ${nets.join(", ")} via ${tm.name}-vti, metric ${d}.` };
    gui.panorama = gui.panos;
    return { cli, gui: gui[v] || "" };
  }

  // BGP multipath (ECMP) across the cloud tunnels.
  function bgpEcmp(P) {
    const s = P.models[0].sides[0], v = s.vendor, n = P.tunnels.length, cli = [];
    if (v === "fortigate") cli.push("config router bgp", "    set ebgp-multipath enable", "end");
    else if (v === "panos" || v === "panorama") cli.push(`${panPre(s)} virtual-router ${vr(s)} ecmp enable yes`, `${panPre(s)} virtual-router ${vr(s)} ecmp max-path ${Math.min(4, Math.max(2, n))}`);
    else if (v === "iosxe") cli.push(`router bgp ${P.asOn}`, ` address-family ipv4`, `  maximum-paths ${n}`, ` exit-address-family`);
    else if (v === "vyos") cli.push(`set protocols bgp address-family ipv4-unicast maximum-paths ebgp ${n}`);
    else if (v === "pfsense") cli.push(`vtysh -c "configure terminal" -c "router bgp ${P.asOn}" -c "address-family ipv4 unicast" -c "maximum-paths ${n}" -c "end" -c "write memory"`);
    else if (v === "routeros") cli.push(`# RouterOS policy-based IPsec carries data on the first matching policy only; the extra BGP sessions give route redundancy, not ECMP.`);
    else if (v === "ftd") cli.push(`# FTD: Routing > BGP > Settings > Number of Paths: ${n} (eBGP).`);
    const gui = { fortigate: "Network > BGP > Advanced: EBGP multipath on (ECMP across the cloud tunnels).", panos: `Network > Virtual Routers > ${vr(s)} > Router Settings > ECMP: Enable, Max Path ${Math.min(4, Math.max(2, n))}.`,
      iosxe: `BGP > Advanced: maximum-paths ${n}.`, vyos: `BGP maximum-paths ebgp ${n}.`, pfsense: `Services > FRR > BGP > Advanced: Maximum paths ${n}.`, routeros: "Routing > BGP: no ECMP for policy-based IPsec.", ftd: `Routing > BGP > Settings: Number of Paths ${n}.` };
    gui.panorama = gui.panos;
    return { cli, gui: gui[v] };
  }

  // TCP MSS / MTU per provider guidance.
  function mssBlock(P) {
    const [mtu, mss] = P.prov.mtu(P.eff, P.m.natT);
    const cli = [], s0 = P.models[0].sides[0], v = s0.vendor;
    P.models.forEach((tm) => { const s = tm.sides[0];
      if (v === "fortigate") cli.push("config system interface", `    edit "${fortiTun(s)}"`, `        set mtu-override enable`, `        set mtu ${mtu}`, `        set tcp-mss ${mss}`, "    next", "end");
      else if (v === "panos" || v === "panorama") cli.push(`${panPre(s)} interface tunnel units ${s.tunnelIf} mtu ${mtu}`);
      else if (v === "iosxe") cli.push(`interface ${iosTun(s)}`, ` ip mtu ${mtu}`, ` ip tcp adjust-mss ${mss}`, " exit");
      else if (v === "vyos") cli.push(`set interfaces vti ${vtiOf(s)} mtu ${mtu}`, `set interfaces vti ${vtiOf(s)} ip adjust-mss ${mss}`);
    });
    if (v === "routeros") cli.push(`/ip firewall mangle add chain=forward protocol=tcp tcp-flags=syn ipsec-policy=out,ipsec action=change-mss new-mss=${mss} passthrough=yes comment="${P.stem} mss"`);
    if (v === "pfsense") cli.push(`# System > Advanced > Firewall & NAT: Enable MSS clamping on VPN traffic, Maximum MSS ${mss}.`);
    if (v === "ftd") cli.push(`# FTD: FlexConfig "sysopt connection tcpmss ${mss}" (Device > Advanced Configuration > FlexConfig).`);
    if (v === "panos" || v === "panorama") cli.push(`# PAN-OS: also set Adjust TCP MSS on the LAN-facing Layer3 interface (Advanced > Other Info) so MSS <= ${mss}.`);
    return { cli, gui: `${P.prov.short} MTU/MSS: tunnel MTU ${mtu}, TCP MSS ${mss} (provider guidance for ${P.eff.esp.enc}${P.m.natT ? " with NAT-T" : ""}).`, mtu, mss };
  }

  // Zscaler: keep IKE to the ZENs on the WAN (host routes) and steer internet traffic into the tunnels.
  function zscalerSteer(P) {
    const s = P.on, v = s.vendor, gw = s.wanGateway || "198.51.100.254", zens = P.tunnels.map((t) => t.publicIp), cli = [];
    if (v === "fortigate") { cli.push("config router static"); zens.forEach((z) => cli.push("    edit 0", `        set dst ${z} 255.255.255.255`, `        set gateway ${gw}`, `        set device "${s.underlayIf}"`, `        set comment "${P.stem} ZEN via WAN"`, "    next")); cli.push("end"); }
    else if (v === "panos" || v === "panorama") zens.forEach((z, j) => cli.push(`${panPre(s)} virtual-router ${vr(s)} routing-table ip static-route ${P.stem}-ZEN${j + 1} destination ${z}/32`, `${panPre(s)} virtual-router ${vr(s)} routing-table ip static-route ${P.stem}-ZEN${j + 1} interface ${s.underlayIf}`, `${panPre(s)} virtual-router ${vr(s)} routing-table ip static-route ${P.stem}-ZEN${j + 1} nexthop ip-address ${gw}`));
    else if (v === "iosxe") zens.forEach((z) => cli.push(`ip route ${z} 255.255.255.255 ${gw} name ${P.stem}-ZEN`));
    else if (v === "routeros") zens.forEach((z) => cli.push(`/ip route add dst-address=${z}/32 gateway=${gw} comment="${P.stem} ZEN via WAN"`));
    else if (v === "vyos") zens.forEach((z) => cli.push(`set protocols static route ${z}/32 next-hop ${gw}`));
    else if (v === "pfsense") cli.push(`# pfSense: pfSense adds the IPsec peer host routes itself via the Phase 1 interface gateway; check Diagnostics > Routes shows ${zens.join(", ")} via ${gw}.`);
    else if (v === "ftd") cli.push(`# FTD: Routing > Static Routing: ${zens.map((z) => z + "/32").join(", ")} via ${gw} on ${s.underlayIf}.`);
    const pbr = { fortigate: "Policy route alternative: Network > Policy Routes > Create New: incoming LAN, source the LAN networks, outgoing the ZEN tunnel (keep RFC 1918 destinations on the normal table).",
      panos: "Policy Based Forwarding alternative: Policies > Policy Based Forwarding > Add: source zone LAN, destination any except RFC 1918, Forward to the ZEN tunnel interface, Monitor the ZEN.",
      iosxe: "PBR alternative: route-map ZIA permit 10 / match ip address <internet ACL> / set interface Tunnel<primary> Tunnel<secondary>; ip policy route-map ZIA on the LAN interface.",
      routeros: "Policy-based: the IPsec policies (LAN -> 0.0.0.0/1, 128.0.0.0/1) already steer the traffic; exclude RFC 1918 with a higher-priority bypass policy (action=none).",
      vyos: "PBR alternative: set policy route ZIA rule 10 destination group network-group !RFC1918, set table 100 + static default in table 100 via the vti, apply to the LAN interface.",
      pfsense: "Firewall > Rules > LAN: pass rule for !RFC1918 destinations with Advanced > Gateway = the ZEN gateway group (Tier 1 primary VTI, Tier 2 secondary VTI).",
      ftd: "Policy Based Routing (FDM 7.1+): Device > Routing > Policy Based Routing: match internet ACL, forward to the ZEN VTIs." };
    pbr.panorama = pbr.panos;
    return { cli: [`${cmt(v)} Keep IKE/ESP to the ZENs on the WAN (otherwise the split default routes below capture it):`, ...cli,
      `${cmt(v)} Internet traffic is steered into the tunnel with two /1 routes (0.0.0.0/1 + 128.0.0.0/1), which beat the WAN default route without replacing it. Keep internal/RFC 1918 routes more specific.`,
      `${cmt(v)} ${pbr[v]}`], gui: `Steering into ZIA: host routes for the ZENs (${zens.join(", ")}) via ${gw}; 0.0.0.0/1 + 128.0.0.0/1 via the primary tunnel, the same at distance 20 via the secondary. ${pbr[v]}` };
  }

  // Azure active-active + BGP from one device: Azure accepts BGP only from the single BgpPeerIpAddress of the local network gateway,
  // so the device peers from one loopback address over both tunnels (eBGP multihop, /32 routes to each Azure APIPA BGP address).
  function azureLoopbackBgp(P) {
    const s = P.on, v = s.vendor, lb = parseCidr(P.cs.bgpLoopback || "169.254.21.250/32"), az = P.tunnels.map((t) => ipOnly(t.cloudInside)), cli = [];
    const nets = (s.localNets || []).map(parseCidr).filter(Boolean), A = P.asOn, B = P.asCloud, lbName = { fortigate: `${P.stem}-BGP`.slice(0, 15), panos: "loopback.250", panorama: "loopback.250", iosxe: "Loopback250", vyos: "dum250" }[v];
    if (v === "fortigate") {
      cli.push("config system interface", `    edit "${lbName}"`, `        set vdom "${s.vdom || "root"}"`, "        set type loopback", `        set ip ${lb.addr} 255.255.255.255`, "        set allowaccess ping", "    next", "end", "config router static");
      P.models.forEach((tm, k) => cli.push("    edit 0", `        set dst ${az[k]} 255.255.255.255`, `        set device "${fortiTun(tm.sides[0])}"`, `        set comment "${P.stem} azure bgp"`, "    next"));
      nets.forEach((p) => cli.push("    edit 0", `        set dst ${p.netAddr} ${p.mask}`, "        set blackhole enable", "        set distance 254", `        set comment "${P.stem} bgp anchor"`, "    next"));
      cli.push("end", "config router bgp", `    set as ${A}`, `    set router-id ${lb.addr}`, "    set ebgp-multipath enable", "    config neighbor");
      az.forEach((a) => cli.push(`        edit "${a}"`, `            set remote-as ${B}`, "            set ebgp-enforce-multihop enable", `            set update-source "${lbName}"`, "            set soft-reconfiguration enable", "        next"));
      cli.push("    end", "    config network"); nets.forEach((p) => cli.push("        edit 0", `            set prefix ${p.netAddr} ${p.mask}`, "        next")); cli.push("    end", "end",
        "config firewall policy", "    edit 0", `        set name "${P.stem}-bgp"`, `        set srcintf ${P.models.map((tm) => `"${fortiTun(tm.sides[0])}"`).join(" ")}`, `        set dstintf "${lbName}"`, '        set srcaddr "all"', '        set dstaddr "all"', "        set action accept", '        set schedule "always"', '        set service "BGP"', "    next", "end");
    } else if (v === "panos" || v === "panorama") {
      const p = panPre(s);
      cli.push(`${p} interface loopback units ${lbName} ip ${lb.addr}`, `${p} virtual-router ${vr(s)} interface ${lbName}`);
      P.models.forEach((tm, k) => cli.push(`${p} virtual-router ${vr(s)} routing-table ip static-route ${P.stem}-AZ${k + 1} destination ${az[k]}/32`, `${p} virtual-router ${vr(s)} routing-table ip static-route ${P.stem}-AZ${k + 1} interface ${tm.sides[0].tunnelIf}`));
      cli.push(`${p} virtual-router ${vr(s)} protocol bgp enable yes`, `${p} virtual-router ${vr(s)} protocol bgp router-id ${lb.addr}`, `${p} virtual-router ${vr(s)} protocol bgp local-as ${A}`, `${p} virtual-router ${vr(s)} ecmp enable yes`);
      az.forEach((a, k) => cli.push(`${p} virtual-router ${vr(s)} protocol bgp peer-group ${P.stem}-PG type ebgp`, `${p} virtual-router ${vr(s)} protocol bgp peer-group ${P.stem}-PG peer AZ${k + 1} peer-as ${B}`,
        `${p} virtual-router ${vr(s)} protocol bgp peer-group ${P.stem}-PG peer AZ${k + 1} peer-address ip ${a}`, `${p} virtual-router ${vr(s)} protocol bgp peer-group ${P.stem}-PG peer AZ${k + 1} local-address interface ${lbName}`,
        `${p} virtual-router ${vr(s)} protocol bgp peer-group ${P.stem}-PG peer AZ${k + 1} local-address ip ${lb.addr}`, `${p} virtual-router ${vr(s)} protocol bgp peer-group ${P.stem}-PG peer AZ${k + 1} connection-options multihop 2`));
      nets.forEach((q, j) => cli.push(`${p} virtual-router ${vr(s)} protocol redist-profile ${P.stem}-ADV filter destination ${q.cidr}`, `${p} virtual-router ${vr(s)} routing-table ip static-route ${P.stem}-BGPA${j + 1} destination ${q.cidr} nexthop discard`));
      cli.push(`${p} virtual-router ${vr(s)} protocol redist-profile ${P.stem}-ADV priority 1 action redist`, `${p} virtual-router ${vr(s)} protocol bgp redist-rules ${P.stem}-ADV enable yes`, `# Put ${lbName} in the VPN zone and allow tcp/179 between the VPN zone and ${lbName}.`);
    } else if (v === "iosxe") {
      cli.push(`interface ${lbName}`, ` ip address ${lb.addr} 255.255.255.255`, " exit");
      P.models.forEach((tm, k) => cli.push(`ip route ${az[k]} 255.255.255.255 ${iosTun(tm.sides[0])}`)); nets.forEach((q) => cli.push(`ip route ${q.netAddr} ${q.mask} Null0 254`));
      cli.push(`router bgp ${A}`, ` bgp router-id ${lb.addr}`, " bgp log-neighbor-changes"); az.forEach((a) => cli.push(` neighbor ${a} remote-as ${B}`, ` neighbor ${a} ebgp-multihop 2`, ` neighbor ${a} update-source ${lbName}`));
      cli.push(" address-family ipv4"); nets.forEach((q) => cli.push(`  network ${q.netAddr} mask ${q.mask}`)); az.forEach((a) => cli.push(`  neighbor ${a} activate`)); cli.push(`  maximum-paths ${az.length}`, " exit-address-family", "end");
    } else if (v === "vyos") {
      cli.push(`set interfaces dummy ${lbName} address '${lb.addr}/32'`); P.models.forEach((tm, k) => cli.push(`set protocols static route ${az[k]}/32 interface ${vtiOf(tm.sides[0])}`));
      nets.forEach((q) => cli.push(`set protocols static route ${q.cidr} blackhole distance 254`));
      cli.push(`set protocols bgp system-as ${A}`, `set protocols bgp parameters router-id ${lb.addr}`, `set protocols bgp address-family ipv4-unicast maximum-paths ebgp ${az.length}`);
      az.forEach((a) => cli.push(`set protocols bgp neighbor ${a} remote-as ${B}`, `set protocols bgp neighbor ${a} ebgp-multihop 2`, `set protocols bgp neighbor ${a} update-source ${lbName}`, `set protocols bgp neighbor ${a} address-family ipv4-unicast`));
      nets.forEach((q) => cli.push(`set protocols bgp address-family ipv4-unicast network ${q.cidr}`));
    } else if (v === "pfsense") {
      cli.push(`# Firewall > Virtual IPs > Add: IP Alias ${lb.addr}/32 on Localhost.`, "vtysh <<'ITM_EOF'", "configure terminal");
      P.models.forEach((tm, k) => cli.push(`ip route ${az[k]}/32 ${tm.sides[0].tunnelIf}`)); cli.push(`router bgp ${A}`, ` bgp router-id ${lb.addr}`, " no bgp ebgp-requires-policy");
      az.forEach((a) => cli.push(` neighbor ${a} remote-as ${B}`, ` neighbor ${a} ebgp-multihop 2`, ` neighbor ${a} update-source ${lb.addr}`)); cli.push(" address-family ipv4 unicast"); nets.forEach((q) => cli.push(`  network ${q.cidr}`)); cli.push(`  maximum-paths ${az.length}`, " exit-address-family", "end", "write memory", "ITM_EOF");
    } else if (v === "ftd") cli.push(`# FTD: add a loopback interface ${lb.addr}/32 (FDM 7.2+), static /32 routes to ${az.join(", ")} via each VTI, then Routing > BGP: neighbors ${az.join(", ")} remote AS ${B}, update source the loopback, eBGP multihop 2.`);
    else cli.push(`# RouterOS: loopback-sourced BGP over policy-based IPsec needs extra policies per tunnel; not rendered. Use an active-standby Azure gateway (one tunnel) with RouterOS.`);
    return { cli, gui: `Azure active-active BGP: one BGP source address ${lb.addr} (loopback) on the device, /32 routes to each Azure APIPA BGP address (${az.join(", ")}) via its tunnel, eBGP multihop 2, update-source the loopback, multipath ${az.length}. The Azure local network gateway BGP peer IP is ${lb.addr}.` };
  }

  // Strip the configure/commit wrappers of every tunnel block but the first/last so the merged CLI pastes as one session.
  function mergeCli(v, parts) {
    const wrap = { panos: [["configure"], ["commit"]], panorama: [["configure"], [/^commit/]], vyos: [["configure"], ["commit", "save"]] }[v];
    return parts.map((p, k) => {
      let L = p.split("\n");
      if (wrap) {
        if (k > 0) while (L.length && wrap[0].some((w) => (w instanceof RegExp ? w.test(L[0]) : L[0] === w))) L.shift();
        if (k < parts.length - 1) while (L.length && wrap[1].some((w) => (w instanceof RegExp ? w.test(L[L.length - 1]) : L[L.length - 1] === w))) L.pop();
      }
      return L.join("\n");
    });
  }

  // Vendors with hand-written redundancy/steering/MTU blocks above; any other registered vendor gets the same design as
  // vendor-neutral steps (its tunnel, crypto, BGP and policy output still comes from its own renderer, once per tunnel).
  const CORE_ONPREM = ["fortigate", "panos", "panorama", "iosxe", "vyos", "pfsense", "routeros", "ftd"];
  function genericBlocks(P) {
    const v = P.on.vendor, c = cmt(v), name = ITM.VENDOR_LABELS[v] || v, T = P.tunnels, cli = [], gui = [];
    const tif = (k) => P.models[k].sides[0].tunnelIf, [mtu, mss] = P.prov.mtu(P.eff, P.m.natT);
    if (P.prov.kind === "internet-forwarding") {
      const gw = P.on.wanGateway || "198.51.100.254";
      const t = `Steering into ZIA (${name}): host routes for the ZENs (${T.map((x) => x.publicIp).join(", ")}) via the WAN gateway ${gw}; 0.0.0.0/1 + 128.0.0.0/1 via ${tif(0)} (primary)${T[1] ? ` and the same via ${tif(1)} with a higher distance/metric (secondary)` : ""}; or policy-based routing of LAN internet traffic into the primary tunnel. Keep RFC 1918 destinations on the normal table.`;
      cli.push(`${c} ===== Steering internet traffic into ZIA`, `${c} ${t}`); gui.push(t);
    } else if (P.m.routing.type === "static" && T.length > 1) {
      const t = `Standby (${name}): route ${(P.cs.localNets || []).join(", ")} via ${T.slice(1).map((x) => tif(x.k)).join(", ")} with a higher administrative distance / metric (20) than via ${tif(0)}, so they carry traffic only when tunnel 1 is down.`;
      cli.push(`${c} ===== Standby routes`, `${c} ${t}`); gui.push(t);
    }
    if (P.azureLoop) {
      const lb = ipOnly(P.cs.bgpLoopback || "169.254.21.250/32"), az = T.map((x) => ipOnly(x.cloudInside));
      const t = `Azure active-active BGP (${name}): add loopback ${lb}/32, /32 routes to ${az.map((a, k) => `${a} via ${tif(k)}`).join(", ")}, and BGP neighbors ${az.join(", ")} remote AS ${P.asCloud} with eBGP multihop 2, update-source the loopback and multipath ${az.length}. The per-tunnel BGP neighbors in the blocks above are replaced by these.`;
      cli.push(`${c} ===== Azure active-active BGP from one loopback address`, `${c} ${t}`); gui.push(t);
    } else if (P.bgp && T.length > 1) {
      const t = `BGP multipath (${name}): allow ${T.length} equal eBGP paths (maximum-paths / ECMP) so traffic uses every tunnel.`;
      cli.push(`${c} ===== BGP multipath across the ${T.length} tunnels`, `${c} ${t}`); gui.push(t);
    }
    const t = `MTU / MSS (${name}): tunnel interface MTU ${mtu} and TCP MSS clamp ${mss} on ${T.map((x) => tif(x.k)).join(", ")} (${P.prov.short}).`;
    cli.push(`${c} ===== MTU / TCP MSS (${P.prov.short}: MTU ${mtu}, MSS ${mss})`, `${c} ${t}`); gui.push(t);
    return { cli, gui };
  }
  function renderOnprem(P, opts) {
    const v = P.on.vendor, c = cmt(v);
    const pskFor = (t) => (opts && opts.psk ? (t.psk || opts.psk) : (opts && opts.pskOut && t.psk ? t.psk : undefined));
    const parts = P.models.map((tm, k) => ITM.render(tm, 0, { psk: pskFor(P.tunnels[k]) }));
    const head = (k) => `${c} ===== ${P.prov.short} tunnel ${k + 1} of ${P.tunnels.length} (${P.tunnels[k].role}): ${P.on.label} ${ipOnly(P.tunnels[k].onpremIp)} <-> ${P.tunnels[k].publicIp}, inside ${P.tunnels[k].peerInside} -> ${P.tunnels[k].cloudInside}`;
    const extras = [], gui = [];
    if (!CORE_ONPREM.includes(v)) { const g = genericBlocks(P); extras.push(...g.cli); gui.push(...g.gui); }
    else if (P.prov.kind === "internet-forwarding") { const z = zscalerSteer(P); extras.push(`${c} ===== Steering internet traffic into ZIA`, ...z.cli); gui.push(z.gui); }
    if (CORE_ONPREM.includes(v) && P.m.routing.type === "static" && P.tunnels.length > 1) P.models.slice(1).forEach((tm, j) => {
      const nets = P.prov.kind === "internet-forwarding" ? ["0.0.0.0/1", "128.0.0.0/1"] : (P.cs.localNets || []);
      const f = floatingRoutes(P, tm, nets, j + 1); if (f.cli.length) { extras.push(`${c} ===== Standby routes via tunnel ${j + 2} (distance 20)`, ...f.cli); gui.push(f.gui); } });
    if (!CORE_ONPREM.includes(v)) { /* generic blocks above */ }
    else if (P.azureLoop) { const a = azureLoopbackBgp(P); extras.push(`${c} ===== Azure active-active BGP from one loopback address`, ...a.cli); gui.push(a.gui); }
    else if (P.bgp && P.tunnels.length > 1) { const e = bgpEcmp(P); extras.push(`${c} ===== BGP multipath across the ${P.tunnels.length} tunnels`, ...e.cli); gui.push(e.gui); }
    if (CORE_ONPREM.includes(v)) { const ms = mssBlock(P); extras.push(`${c} ===== MTU / TCP MSS (${P.prov.short}: MTU ${ms.mtu}, MSS ${ms.mss})`, ...ms.cli); gui.push(ms.gui); }
    let blocks = mergeCli(v, parts.map((r, k) => `${head(k)}\n${r.cli}`));
    let tail = [];
    if (["panos", "panorama", "vyos"].includes(v)) { const L = blocks[blocks.length - 1].split("\n"); while (L.length && /^(commit|save)/.test(L[L.length - 1])) tail.unshift(L.pop()); blocks[blocks.length - 1] = L.join("\n"); }
    const ext = v === "iosxe" ? ["configure terminal", ...extras, "end", "write memory"] : extras;
    let cli = [...blocks, ext.join("\n"), ...tail].filter(Boolean).join("\n");
    if (v === "fortigate") cli = cli.replace(/^config [^\n]+\nend\n/gm, ""); // empty blocks left by secondary tunnels
    return {
      title: `${P.on.label === ITM.VENDOR_LABELS[v] ? P.on.label : `${P.on.label} (${ITM.VENDOR_LABELS[v] || v})`} to ${P.prov.label}`,
      cli,
      gui: [...parts.flatMap((r, k) => [`--- ${P.prov.short} tunnel ${k + 1} of ${P.tunnels.length} (${P.tunnels[k].role}) ---`, ...r.gui]), ...gui],
      api: parts.map((r, k) => (r.api ? `${c} tunnel ${k + 1}\n${r.api}` : "")).filter(Boolean).join("\n\n"),
      verify: parts.map((r, k) => `${c} tunnel ${k + 1}\n${r.verify}`).join("\n"),
      rollback: parts.slice().reverse().map((r, j) => `${c} tunnel ${P.tunnels.length - j}\n${r.rollback}`).join("\n"),
      terraform: "",
      notes: uniq(parts.flatMap((r) => r.notes || [])),
    };
  }

  // ---------------------------------------------------------------- provider vocabularies
  const AWSN = { enc: { "aes-256-gcm": "AES256-GCM-16", "aes-128-gcm": "AES128-GCM-16", "aes-256-cbc": "AES256", "aes-128-cbc": "AES128" }, integ: { sha256: "SHA2-256", sha384: "SHA2-384", sha512: "SHA2-512" } };
  const AZN = { enc: { "aes-256-gcm": "GCMAES256", "aes-128-gcm": "GCMAES128", "aes-256-cbc": "AES256", "aes-128-cbc": "AES128" }, integ: { sha256: "SHA256", sha384: "SHA384" },
    dh: { 14: "DHGroup14", 19: "ECP256", 20: "ECP384", 24: "DHGroup24" }, pfs: { 14: "PFS2048", 19: "ECP256", 20: "ECP384", 24: "PFS24" } };
  const GCN = { enc: { "aes-256-gcm": "AES-GCM-16-256", "aes-128-gcm": "AES-GCM-16-128", "aes-256-cbc": "AES-CBC-256", "aes-128-cbc": "AES-CBC-128" },
    integ: { sha256: "HMAC-SHA2-256-128", sha384: "HMAC-SHA2-384-192", sha512: "HMAC-SHA2-512-256" }, prf: { sha256: "PRF-HMAC-SHA2-256", sha384: "PRF-HMAC-SHA2-384", sha512: "PRF-HMAC-SHA2-512" }, dh: (g) => `Group-${g}` };
  const OCN = { enc: { "aes-256-gcm": "AES_256_GCM", "aes-128-gcm": "AES_128_GCM", "aes-256-cbc": "AES_256_CBC", "aes-128-cbc": "AES_128_CBC" }, ike: { sha256: "SHA2_256", sha384: "SHA2_384" }, esp: { sha256: "HMAC_SHA2_256_128" }, dh: (g) => `GROUP${g}` };
  const IBN = { enc: { "aes-256-gcm": "aes256gcm16", "aes-128-gcm": "aes128gcm16", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" } };
  const ZSN = { enc: { "aes-256-gcm": "AES-256-GCM", "aes-128-gcm": "AES-128-GCM", "aes-256-cbc": "AES-256", "aes-128-cbc": "AES-128" }, integ: { sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512", none: "N/A (GCM)" } };
  const pskOf = (t, opts) => (opts && opts.psk ? (t.psk || opts.psk) : (opts && opts.pskOut && t.psk ? t.psk : PSK_PLACEHOLDER));
  const cidrList = (a) => (a || []).map((x) => (parseCidr(x) || {}).cidr).filter(Boolean);

  // ---------------------------------------------------------------- AWS
  function renderAws(P, opts) {
    const { eff, tunnels, stem } = P, tgw = P.variant === "tgw", st = P.m.routing.type === "static", on = P.on;
    const onNets = cidrList(on.localNets), cloudNets = cidrList(P.cs.localNets), A = P.asOn, B = P.asCloud;
    const conns = []; for (let i = 0; i < tunnels.length; i += 2) conns.push(tunnels.slice(i, i + 2));
    const vid = (j) => (j === 0 && P.cs.connectionId ? P.cs.connectionId : `<vpn-id-${j + 1}>`);
    const topt = (t) => awsTunnelOptions(P, t, opts, true);
    const cli = [`# AWS CLI v2. Replace <...> ids with your own; ${PSK_PLACEHOLDER} stays a placeholder unless you opt in.`,
      `# 1. Customer gateway (your ${ITM.VENDOR_LABELS[on.vendor]})`];
    uniq(tunnels.map((t) => ipOnly(t.onpremIp))).forEach((ip, j) => cli.push(`aws ec2 create-customer-gateway --type ipsec.1 --ip-address ${ip}${st ? "" : ` --bgp-asn ${A}`} --device-name ${stem}-CGW${j + 1} --tag-specifications 'ResourceType=customer-gateway,Tags=[{Key=Name,Value=${stem}-CGW${j + 1}}]'`));
    if (tgw) cli.push("# 2. Transit gateway (ECMP on for multiple VPN tunnels)", `aws ec2 create-transit-gateway --description ${stem} --options AmazonSideAsn=${B},VpnEcmpSupport=enable,DefaultRouteTableAssociation=enable,DefaultRouteTablePropagation=enable`,
      `aws ec2 create-transit-gateway-vpc-attachment --transit-gateway-id <tgw-id> --vpc-id <vpc-id> --subnet-ids <subnet-a> <subnet-b>`);
    else cli.push("# 2. Virtual private gateway, attached to the VPC, with route propagation", `aws ec2 create-vpn-gateway --type ipsec.1 --amazon-side-asn ${B} --tag-specifications 'ResourceType=vpn-gateway,Tags=[{Key=Name,Value=${stem}-VGW}]'`,
      `aws ec2 attach-vpn-gateway --vpn-gateway-id <vgw-id> --vpc-id <vpc-id>`, `aws ec2 enable-vgw-route-propagation --route-table-id <rtb-id> --gateway-id <vgw-id>`);
    cli.push(`# 3. VPN connection(s): two tunnels each, tunnel options pinned to the ${PROFILES[P.m.profile] ? PROFILES[P.m.profile].label : P.m.profile} profile (IKE ${eff.ike.enc}/${eff.ike.integ}/DH${eff.ike.dh}, ESP ${eff.esp.enc}/PFS${eff.esp.pfs})`);
    conns.forEach((pair, j) => cli.push(`aws ec2 create-vpn-connection --type ipsec.1 --customer-gateway-id <cgw-id-${j + 1}> ${tgw ? "--transit-gateway-id <tgw-id>" : "--vpn-gateway-id <vgw-id>"} --options '${JSON.stringify({ StaticRoutesOnly: st, TunnelOptions: pair.map(topt) })}'`));
    cli.push(P.cs.connectionId ? `# Imported connection ${P.cs.connectionId}: align both tunnels to the selected profile (AWS renegotiates each tunnel; do one at a time)` : "# Existing connection (for example after importing AWS's downloaded config): align each tunnel to the profile",
      ...tunnels.map((t) => { const o = awsTunnelOptions(P, t, opts, false); return `aws ec2 modify-vpn-tunnel-options --vpn-connection-id ${vid(Math.floor(t.k / 2))} --vpn-tunnel-outside-ip-address ${t.publicIp} --tunnel-options '${JSON.stringify(o)}'`; }));
    if (st) { cli.push("# 4. Static routes to your networks"); conns.forEach((_, j) => onNets.forEach((n) => cli.push(tgw ? `aws ec2 create-transit-gateway-route --transit-gateway-route-table-id <tgw-rtb-id> --destination-cidr-block ${n} --transit-gateway-attachment-id <tgw-vpn-attach-id-${j + 1}>` : `aws ec2 create-vpn-connection-route --vpn-connection-id ${vid(j)} --destination-cidr-block ${n}`))); }
    else cli.push(`# 4. BGP: AWS ASN ${B}, your ASN ${A}; AWS peers from the first host of each inside /30 (${tunnels.map((t) => ipOnly(t.cloudInside)).join(", ")}). Up to 100 prefixes from your side.`);
    if (tgw) onNets.forEach((n) => cli.push(`aws ec2 create-route --route-table-id <vpc-rtb-id> --destination-cidr-block ${n} --transit-gateway-id <tgw-id>`));
    cli.push(`# 5. Security groups / NACLs: allow ${onNets.join(", ")} to the VPC workloads (${cloudNets.join(", ")}).`);
    const gui = [`VPC console > Customer gateways > Create: Name ${stem}-CGW1, IP address ${ipOnly(on.underlayIp)}${st ? "" : `, BGP ASN ${A}`}.`,
      tgw ? `VPC console > Transit gateways > Create: Amazon side ASN ${B}, VPN ECMP support enabled, default route table association/propagation on; Transit gateway attachments > Create (VPC).` : `VPC console > Virtual private gateways > Create: ASN ${B === 64512 ? "Amazon default ASN (64512)" : "Custom " + B}; Actions > Attach to VPC; Route tables > (VPC table) > Route propagation > Edit > enable the VGW.`,
      `VPC console > Site-to-Site VPN connections > Create: Target gateway ${tgw ? "Transit gateway" : "Virtual private gateway"}, Customer gateway Existing ${stem}-CGW1, Routing options ${st ? "Static (Static IP prefixes: " + onNets.join(", ") + ")" : "Dynamic (requires BGP)"}.`,
      ...tunnels.slice(0, 2).map((t) => `Tunnel ${t.k + 1} options: Inside IPv4 CIDR ${t.inside}; Pre-shared key ${PSK_PLACEHOLDER}; Edit tunnel ${t.k + 1} options > Advanced: Phase 1 encryption ${AWSN.enc[eff.ike.enc]} only, Phase 1 integrity ${AWSN.integ[eff.ike.integ]}, Phase 1 DH ${eff.ike.dh}, Phase 2 encryption ${AWSN.enc[eff.esp.enc]}, Phase 2 integrity ${AWSN.integ[isGcm(eff.esp.enc) ? "sha256" : eff.esp.integ]}, Phase 2 DH ${eff.esp.pfs}, IKE version ikev2 only, Phase 1 lifetime ${eff.ike.life}, Phase 2 lifetime ${eff.esp.life}, DPD timeout 40, DPD action Restart, Startup action Start. Clear every other algorithm.`),
      ...(tunnels.length > 2 ? [`Repeat for the second VPN connection (tunnels 3 and 4) to the transit gateway; ECMP spreads traffic over all four.`] : []),
      `Site-to-Site VPN connections > ${stem} > Tunnel details: both tunnels UP${st ? "" : " (Details: BGP ROUTES > 0)"}; Download configuration only for reference: this tool's on-prem output uses the stronger profile above.`,
      `CloudWatch > Metrics > VPN > TunnelState (1 = up); Site-to-Site VPN > Tunnel logs > CloudWatch Logs for IKE troubleshooting.`];
    const tf = awsTerraform(P, opts, conns);
    const verify = [`aws ec2 describe-vpn-connections --vpn-connection-ids ${vid(0)} --query 'VpnConnections[0].VgwTelemetry[].[OutsideIpAddress,Status,StatusMessage,AcceptedRouteCount]' --output table`,
      `aws ec2 describe-vpn-connections --vpn-connection-ids ${vid(0)} --query 'VpnConnections[0].Options.TunnelOptions'`,
      `aws cloudwatch get-metric-statistics --namespace AWS/VPN --metric-name TunnelState --dimensions Name=VpnId,Value=${vid(0)} --start-time <iso> --end-time <iso> --period 300 --statistics Maximum`,
      `# Troubleshooting: enable tunnel logs: aws ec2 modify-vpn-tunnel-options ... --tunnel-options '{"LogOptions":{"CloudWatchLogOptions":{"LogEnabled":true,"LogGroupArn":"<arn>","LogOutputFormat":"json"}}}'`];
    const rollback = [...conns.map((_, j) => `aws ec2 delete-vpn-connection --vpn-connection-id ${vid(j)}`), ...uniq(tunnels.map((t) => ipOnly(t.onpremIp))).map((_, j) => `aws ec2 delete-customer-gateway --customer-gateway-id <cgw-id-${j + 1}>`),
      ...(tgw ? [`aws ec2 delete-transit-gateway-vpc-attachment --transit-gateway-attachment-id <tgw-attach-id>`, `aws ec2 delete-transit-gateway --transit-gateway-id <tgw-id>`] : [`aws ec2 disable-vgw-route-propagation --route-table-id <rtb-id> --gateway-id <vgw-id>`, `aws ec2 detach-vpn-gateway --vpn-gateway-id <vgw-id> --vpc-id <vpc-id>`, `aws ec2 delete-vpn-gateway --vpn-gateway-id <vgw-id>`])];
    return { cli: cli.join("\n"), gui, terraform: tf, api: "", verify: verify.join("\n"), rollback: rollback.join("\n") };
  }
  function awsTunnelOptions(P, t, opts, create) {
    const eff = P.eff;
    return Object.assign(create ? { TunnelInsideCidr: t.inside, PreSharedKey: pskOf(t, opts) } : {}, { IKEVersions: [{ Value: "ikev2" }],
      Phase1EncryptionAlgorithms: [{ Value: AWSN.enc[eff.ike.enc] }], Phase1IntegrityAlgorithms: [{ Value: AWSN.integ[eff.ike.integ] }], Phase1DHGroupNumbers: [{ Value: +eff.ike.dh }], Phase1LifetimeSeconds: eff.ike.life,
      Phase2EncryptionAlgorithms: [{ Value: AWSN.enc[eff.esp.enc] }], Phase2IntegrityAlgorithms: [{ Value: AWSN.integ[isGcm(eff.esp.enc) ? "sha256" : eff.esp.integ] }], Phase2DHGroupNumbers: [{ Value: +eff.esp.pfs }], Phase2LifetimeSeconds: eff.esp.life,
      DPDTimeoutSeconds: 40, DPDTimeoutAction: "restart", StartupAction: "start" });
  }
  function awsTerraform(P, opts, conns) {
    const tgw = P.variant === "tgw", st = P.m.routing.type === "static", A = P.asOn, B = P.asCloud, S = P.stem.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const L = [`# Terraform (hashicorp/aws). Variables: vpc_id, vpc_route_table_id${tgw ? ", vpc_subnet_ids" : ""}, psk (sensitive).`,
      ...tfHead("hashicorp/aws", ">= 5.0", [["vpc_id", "string"], ["vpc_route_table_id", "string"], ...(tgw ? [["vpc_subnet_ids", "list(string)"]] : []), ["psk", "string", true]])];
    const ips = uniq(P.tunnels.map((t) => ipOnly(t.onpremIp)));
    ips.forEach((ip, j) => L.push(`resource "aws_customer_gateway" "${S}_cgw${j + 1}" {`, `bgp_asn = ${st ? 65000 : A}`, `ip_address = "${ip}"`, `type = "ipsec.1"`, `tags = {`, `Name = "${P.stem}-CGW${j + 1}"`, `}`, `}`, ``));
    if (tgw) L.push(`resource "aws_ec2_transit_gateway" "${S}" {`, `amazon_side_asn = ${B}`, `vpn_ecmp_support = "enable"`, `}`, ``, `resource "aws_ec2_transit_gateway_vpc_attachment" "${S}" {`, `transit_gateway_id = aws_ec2_transit_gateway.${S}.id`, `vpc_id = var.vpc_id`, `subnet_ids = var.vpc_subnet_ids`, `}`, ``);
    else L.push(`resource "aws_vpn_gateway" "${S}" {`, `vpc_id = var.vpc_id`, `amazon_side_asn = ${B}`, `}`, ``, `resource "aws_vpn_gateway_route_propagation" "${S}" {`, `vpn_gateway_id = aws_vpn_gateway.${S}.id`, `route_table_id = var.vpc_route_table_id`, `}`, ``);
    const e = P.eff;
    conns.forEach((pair, j) => {
      L.push(`resource "aws_vpn_connection" "${S}_${j + 1}" {`, `customer_gateway_id = aws_customer_gateway.${S}_cgw${Math.min(j, ips.length - 1) + 1}.id`, tgw ? `transit_gateway_id = aws_ec2_transit_gateway.${S}.id` : `vpn_gateway_id = aws_vpn_gateway.${S}.id`, `type = "ipsec.1"`, `static_routes_only = ${st}`);
      pair.forEach((t, x) => { const n = `tunnel${x + 1}`;
        L.push(`${n}_inside_cidr = "${t.inside}"`, `${n}_preshared_key = var.psk`, `${n}_ike_versions = ["ikev2"]`,
          `${n}_phase1_encryption_algorithms = ["${AWSN.enc[e.ike.enc]}"]`, `${n}_phase1_integrity_algorithms = ["${AWSN.integ[e.ike.integ]}"]`, `${n}_phase1_dh_group_numbers = [${e.ike.dh}]`, `${n}_phase1_lifetime_seconds = ${e.ike.life}`,
          `${n}_phase2_encryption_algorithms = ["${AWSN.enc[e.esp.enc]}"]`, `${n}_phase2_integrity_algorithms = ["${AWSN.integ[isGcm(e.esp.enc) ? "sha256" : e.esp.integ]}"]`, `${n}_phase2_dh_group_numbers = [${e.esp.pfs}]`, `${n}_phase2_lifetime_seconds = ${e.esp.life}`,
          `${n}_dpd_timeout_seconds = 40`, `${n}_dpd_timeout_action = "restart"`, `${n}_startup_action = "start"`); });
      L.push(`}`, ``);
      if (st && !tgw) cidrList(P.on.localNets).forEach((c, q) => L.push(`resource "aws_vpn_connection_route" "${S}_${j + 1}_${q + 1}" {`, `vpn_connection_id = aws_vpn_connection.${S}_${j + 1}.id`, `destination_cidr_block = "${c}"`, `}`, ``));
      if (st && tgw) cidrList(P.on.localNets).forEach((c, q) => L.push(`resource "aws_ec2_transit_gateway_route" "${S}_${j + 1}_${q + 1}" {`, `destination_cidr_block = "${c}"`, `transit_gateway_attachment_id = aws_vpn_connection.${S}_${j + 1}.transit_gateway_attachment_id`, `transit_gateway_route_table_id = aws_ec2_transit_gateway.${S}.association_default_route_table_id`, `}`, ``));
    });
    if (tgw) cidrList(P.on.localNets).forEach((c, q) => L.push(`resource "aws_route" "${S}_onprem_${q + 1}" {`, `route_table_id = var.vpc_route_table_id`, `destination_cidr_block = "${c}"`, `transit_gateway_id = aws_ec2_transit_gateway.${S}.id`, `}`, ``));
    return hcl(L);
  }
  function tfFmt(text) {
    const L = text.split("\n"), out = [];
    let run = [];
    const flush = () => { const w = Math.max(0, ...run.map((r) => r.key.length)); run.forEach((r) => out.push(`${r.ind}${r.key.padEnd(w)} = ${r.val}`)); run = []; };
    for (const line of L) {
      const m = line.match(/^(\s*)([A-Za-z0-9_"-]+)\s*=\s*(.*)$/);
      if (m && !/[{[(]$/.test(m[3])) { if (run.length && run[0].ind !== m[1]) flush(); run.push({ ind: m[1], key: m[2], val: m[3] }); continue; }
      flush();
      out.push(m ? `${m[1]}${m[2]} = ${m[3]}` : line);
    }
    flush();
    return out.join("\n");
  }
  const tfHead = (src, ver, vars) => [`terraform {`, `required_providers {`, `${src.split("/")[1]} = {`, `source = "${src}"`, `version = "${ver}"`, `}`, `}`, `}`, ``,
    ...vars.map(([n, t, sens]) => sens ? `variable "${n}" {\ntype = ${t}\nsensitive = true\n}` : `variable "${n}" {\ntype = ${t}\n}`), ``];
  // indent a flat HCL list by brace depth, then align.
  function hcl(lines) {
    let d = 0; const out = [];
    for (const raw of lines.join("\n").split("\n")) { const l = raw.trim(); if (/^[}\]]/.test(l)) d--; out.push(l ? "  ".repeat(Math.max(0, d)) + l : ""); if (/[{[]$/.test(l)) d++; }
    return tfFmt(out.join("\n")).replace(/\n{3,}/g, "\n\n").replace(/\n+$/, "\n");
  }

  // ---------------------------------------------------------------- Azure
  function renderAzure(P, opts) {
    const { eff, tunnels, stem } = P, aa = tunnels.length > 1 && P.variant !== "active-standby", bgp = P.bgp, A = P.asOn, B = P.asCloud;
    const onIps = uniq(tunnels.map((t) => ipOnly(t.onpremIp))), onNets = cidrList(P.on.localNets), lb = ipOnly(P.cs.bgpLoopback || "169.254.21.250/32");
    const az = tunnels.slice(0, aa ? 2 : 1).map((t) => ipOnly(t.cloudInside));
    const peerBgp = (j) => (P.azureLoop ? lb : ipOnly(tunnels.find((t) => ipOnly(t.onpremIp) === onIps[j]).peerInside));
    const pol = `--ike-encryption ${AZN.enc[eff.ike.enc]} --ike-integrity ${AZN.integ[eff.ike.integ]} --dh-group ${AZN.dh[eff.ike.dh]} --ipsec-encryption ${AZN.enc[eff.esp.enc]} --ipsec-integrity ${isGcm(eff.esp.enc) ? AZN.enc[eff.esp.enc] : "SHA256"} --pfs-group ${AZN.pfs[eff.esp.pfs]} --sa-lifetime ${eff.esp.life} --sa-max-size 102400000`;
    const cli = [`# Azure CLI. Resource group RG, virtual network VNET (with a /27 GatewaySubnet). Deployment of a VPN gateway takes 30-45 minutes.`,
      ...[1, 2].slice(0, aa ? 2 : 1).map((k) => `az network public-ip create -g RG -n ${stem}-PIP${k} --sku Standard --allocation-method Static --zone 1 2 3`),
      `az network vnet subnet create -g RG --vnet-name VNET -n GatewaySubnet --address-prefixes <gateway-subnet>/27`,
      `az network vnet-gateway create -g RG -n ${stem}-VNG --vnet VNET --gateway-type Vpn --vpn-type RouteBased --sku VpnGw2AZ --vpn-gateway-generation Generation2 --public-ip-addresses ${stem}-PIP1${aa ? ` ${stem}-PIP2` : ""}${bgp ? ` --asn ${B}` : ""} --no-wait`,
      ...(bgp ? [`# Custom APIPA BGP addresses (instance 0${aa ? ", instance 1" : ""}): ${az.join(", ")}`, `az network vnet-gateway update -g RG -n ${stem}-VNG --set bgpSettings.bgpPeeringAddresses[0].customBgpIpAddresses='["${az[0]}"]'${aa ? ` bgpSettings.bgpPeeringAddresses[1].customBgpIpAddresses='["${az[1]}"]'` : ""}`] : []),
      ...onIps.map((ip, j) => `az network local-gateway create -g RG -n ${stem}-LNG${j + 1} --gateway-ip-address ${ip}${bgp ? ` --asn ${A} --bgp-peering-address ${peerBgp(j)}` : ` --local-address-prefixes ${onNets.join(" ")}`}`),
      ...onIps.flatMap((ip, j) => [`az network vpn-connection create -g RG -n ${stem}-CONN${j + 1} --vnet-gateway1 ${stem}-VNG --local-gateway2 ${stem}-LNG${j + 1} --shared-key "${pskOf(tunnels[j], opts)}"${bgp ? " --enable-bgp" : ""}`,
        `az network vpn-connection update -g RG -n ${stem}-CONN${j + 1} --set connectionProtocol=IKEv2 dpdTimeoutSeconds=45`,
        `az network vpn-connection ipsec-policy add -g RG --connection-name ${stem}-CONN${j + 1} ${pol}`]),
      `# Network security groups on the workload subnets: allow ${onNets.join(", ")}.`];
    const gui = [`Portal > Virtual network gateways > Create: Gateway type VPN, SKU VpnGw2AZ, Generation 2, VNET with GatewaySubnet, Public IP ${stem}-PIP1 (Standard, static, zone-redundant); Enable active-active mode ${aa ? "Enabled, second public IP " + stem + "-PIP2" : "Disabled"}; Configure BGP ${bgp ? `Enabled, ASN ${B}, Custom Azure APIPA BGP IP ${az.join(" / ")}` : "Disabled"}.`,
      ...onIps.map((ip, j) => `Portal > Local network gateways > Create ${stem}-LNG${j + 1}: Endpoint IP address ${ip}; ${bgp ? `Address space empty; Advanced > Configure BGP settings Yes, ASN ${A}, BGP peer IP ${peerBgp(j)}` : `Address space ${onNets.join(", ")}`}.`),
      ...onIps.map((_, j) => `Virtual network gateway ${stem}-VNG > Connections > Add ${stem}-CONN${j + 1}: Site-to-site (IPsec), local network gateway ${stem}-LNG${j + 1}, Shared key ${PSK_PLACEHOLDER}, IKE Protocol IKEv2${bgp ? ", Enable BGP" : ""}${bgp ? ", (APIPA: on-prem initiates BGP)" : ""}.`),
      `Connection > Configuration: IPsec / IKE policy Custom: IKE Phase 1 ${AZN.enc[eff.ike.enc]} / ${AZN.integ[eff.ike.integ]} / ${AZN.dh[eff.ike.dh]}; IKE Phase 2 ${AZN.enc[eff.esp.enc]} / ${isGcm(eff.esp.enc) ? AZN.enc[eff.esp.enc] : "SHA256"} / ${AZN.pfs[eff.esp.pfs]}; IPsec SA lifetime ${eff.esp.life} s, 102400000 KB; DPD timeout 45 s; Use policy based traffic selector Disable. Save.`,
      `Connection > Overview: Status Connected${aa ? " (both instances)" : ""}; Virtual network gateway > BGP peers${bgp ? " shows the on-prem peer Connected" : ""}; Diagnose and solve problems > VPN troubleshoot for IKE logs.`];
    const S = stem.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const tf = hcl([...tfHead("hashicorp/azurerm", ">= 3.100", [["resource_group_name", "string"], ["location", "string"], ["gateway_subnet_id", "string"], ["psk", "string", true]]),
      `provider "azurerm" {`, `features {}`, `}`, ``,
      ...[1, 2].slice(0, aa ? 2 : 1).flatMap((k) => [`resource "azurerm_public_ip" "${S}_pip${k}" {`, `name = "${stem}-PIP${k}"`, `resource_group_name = var.resource_group_name`, `location = var.location`, `allocation_method = "Static"`, `sku = "Standard"`, `zones = ["1", "2", "3"]`, `}`, ``]),
      `resource "azurerm_virtual_network_gateway" "${S}" {`, `name = "${stem}-VNG"`, `resource_group_name = var.resource_group_name`, `location = var.location`, `type = "Vpn"`, `vpn_type = "RouteBased"`, `sku = "VpnGw2AZ"`, `generation = "Generation2"`, `active_active = ${aa}`, `bgp_enabled = ${bgp}`,
      ...[1, 2].slice(0, aa ? 2 : 1).flatMap((k) => [`ip_configuration {`, `name = "ipconfig${k}"`, `public_ip_address_id = azurerm_public_ip.${S}_pip${k}.id`, `subnet_id = var.gateway_subnet_id`, `}`]),
      ...(bgp ? [`bgp_settings {`, `asn = ${B}`, ...az.flatMap((a, k) => [`peering_addresses {`, `ip_configuration_name = "ipconfig${k + 1}"`, `apipa_addresses = ["${a}"]`, `}`]), `}`] : []), `}`, ``,
      ...onIps.flatMap((ip, j) => [`resource "azurerm_local_network_gateway" "${S}_lng${j + 1}" {`, `name = "${stem}-LNG${j + 1}"`, `resource_group_name = var.resource_group_name`, `location = var.location`, `gateway_address = "${ip}"`,
        ...(bgp ? [`bgp_settings {`, `asn = ${A}`, `bgp_peering_address = "${peerBgp(j)}"`, `}`] : [`address_space = [${onNets.map((n) => `"${n}"`).join(", ")}]`]), `}`, ``,
        `resource "azurerm_virtual_network_gateway_connection" "${S}_conn${j + 1}" {`, `name = "${stem}-CONN${j + 1}"`, `resource_group_name = var.resource_group_name`, `location = var.location`, `type = "IPsec"`,
        `virtual_network_gateway_id = azurerm_virtual_network_gateway.${S}.id`, `local_network_gateway_id = azurerm_local_network_gateway.${S}_lng${j + 1}.id`, `shared_key = var.psk`, `connection_protocol = "IKEv2"`, `bgp_enabled = ${bgp}`, `dpd_timeout_seconds = 45`,
        `ipsec_policy {`, `ike_encryption = "${AZN.enc[eff.ike.enc]}"`, `ike_integrity = "${AZN.integ[eff.ike.integ]}"`, `dh_group = "${AZN.dh[eff.ike.dh]}"`, `ipsec_encryption = "${AZN.enc[eff.esp.enc]}"`, `ipsec_integrity = "${isGcm(eff.esp.enc) ? AZN.enc[eff.esp.enc] : "SHA256"}"`, `pfs_group = "${AZN.pfs[eff.esp.pfs]}"`, `sa_lifetime = ${eff.esp.life}`, `sa_datasize = 102400000`, `}`, `}`, ``])]);
    const verify = [`az network vpn-connection show -g RG -n ${stem}-CONN1 --query "{status:connectionStatus,ingress:ingressBytesTransferred,egress:egressBytesTransferred}"`, `az network vpn-connection ipsec-policy list -g RG --connection-name ${stem}-CONN1`,
      ...(bgp ? [`az network vnet-gateway list-bgp-peer-status -g RG -n ${stem}-VNG -o table`, `az network vnet-gateway list-learned-routes -g RG -n ${stem}-VNG -o table`] : [`az network vnet-gateway show -g RG -n ${stem}-VNG --query "ipConfigurations[].publicIpAddress"`]),
      `# Troubleshooting: az network vpn-connection show-device-config-script, or Portal > VPN troubleshoot (writes IKE logs to a storage account).`];
    const rollback = [...onIps.map((_, j) => `az network vpn-connection delete -g RG -n ${stem}-CONN${j + 1}`), ...onIps.map((_, j) => `az network local-gateway delete -g RG -n ${stem}-LNG${j + 1}`), `az network vnet-gateway delete -g RG -n ${stem}-VNG`, ...[1, 2].slice(0, aa ? 2 : 1).map((k) => `az network public-ip delete -g RG -n ${stem}-PIP${k}`)];
    return { cli: cli.join("\n"), gui, terraform: tf, api: "", verify: verify.join("\n"), rollback: rollback.join("\n") };
  }

  // ---------------------------------------------------------------- Google Cloud
  function renderGcp(P, opts) {
    const { eff, tunnels, stem } = P, A = P.asOn, B = P.asCloud, classic = P.variant === "classic";
    const onIps = uniq(tunnels.map((t) => ipOnly(t.onpremIp))), red = onIps.length >= 4 ? "FOUR_IPS_REDUNDANCY" : onIps.length === 2 ? "TWO_IPS_REDUNDANCY" : "SINGLE_IP_INTERNALLY_REDUNDANT";
    const lower = stem.toLowerCase().replace(/[^a-z0-9-]/g, "-"), ifOf = (t) => (tunnels.length >= 4 ? (t.k < 2 ? 0 : 1) : t.k % 2), peerIf = (t) => Math.max(0, onIps.indexOf(ipOnly(t.onpremIp)));
    const ciph = `--phase1-encryption=${GCN.enc[eff.ike.enc]}${isGcm(eff.ike.enc) ? "" : ` --phase1-integrity=${GCN.integ[eff.ike.integ]}`} --phase1-prf=${GCN.prf[eff.ike.integ]} --phase1-dh=${GCN.dh(eff.ike.dh)} --phase2-encryption=${GCN.enc[eff.esp.enc]}${isGcm(eff.esp.enc) ? "" : ` --phase2-integrity=${GCN.integ[eff.esp.integ]}`} --phase2-pfs=${GCN.dh(eff.esp.pfs)}`;
    const cli = classic ? [`# Classic VPN: one tunnel, 99.9% SLA, static routing only for new tunnels. Prefer HA VPN.`, `gcloud compute target-vpn-gateways create ${lower}-gw --network=VPC --region=REGION`, `gcloud compute addresses create ${lower}-ip --region=REGION`,
      `gcloud compute forwarding-rules create ${lower}-esp --region=REGION --address=${lower}-ip --ip-protocol=ESP --target-vpn-gateway=${lower}-gw`, `gcloud compute forwarding-rules create ${lower}-udp500 --region=REGION --address=${lower}-ip --ip-protocol=UDP --ports=500 --target-vpn-gateway=${lower}-gw`, `gcloud compute forwarding-rules create ${lower}-udp4500 --region=REGION --address=${lower}-ip --ip-protocol=UDP --ports=4500 --target-vpn-gateway=${lower}-gw`, `gcloud compute vpn-tunnels create ${lower}-t1 --region=REGION --peer-address=${ipOnly(tunnels[0].onpremIp)} --shared-secret="${pskOf(tunnels[0], opts)}" --ike-version=2 --target-vpn-gateway=${lower}-gw --local-traffic-selector=0.0.0.0/0 --remote-traffic-selector=0.0.0.0/0`,
      ...cidrList(P.on.localNets).map((n, j) => `gcloud compute routes create ${lower}-r${j + 1} --network=VPC --destination-range=${n} --next-hop-vpn-tunnel=${lower}-t1 --next-hop-vpn-tunnel-region=REGION`)]
      : [`# gcloud. VPC network VPC, region REGION.`, `gcloud compute vpn-gateways create ${lower}-havpn --network=VPC --region=REGION --stack-type=IPV4_ONLY`,
        `gcloud compute external-vpn-gateways create ${lower}-peer --interfaces=${onIps.map((ip, j) => `${j}=${ip}`).join(",")}`,
        `gcloud compute routers create ${lower}-cr --region=REGION --network=VPC --asn=${B}`,
        ...tunnels.map((t) => `gcloud compute vpn-tunnels create ${lower}-t${t.k + 1} --region=REGION --vpn-gateway=${lower}-havpn --interface=${ifOf(t)} --peer-external-gateway=${lower}-peer --peer-external-gateway-interface=${peerIf(t)} --ike-version=2 --shared-secret="${pskOf(t, opts)}" --router=${lower}-cr ${ciph}`),
        ...tunnels.flatMap((t) => [`gcloud compute routers add-interface ${lower}-cr --region=REGION --interface-name=${lower}-if${t.k + 1} --vpn-tunnel=${lower}-t${t.k + 1} --ip-address=${ipOnly(t.cloudInside)} --mask-length=30`,
          `gcloud compute routers add-bgp-peer ${lower}-cr --region=REGION --peer-name=${lower}-peer${t.k + 1} --interface=${lower}-if${t.k + 1} --peer-ip-address=${ipOnly(t.peerInside)} --peer-asn=${A}`]),
        `# Cipher flags pin the tunnel to one cipher per role (Google recommends a single cipher on both sides). Lifetimes are fixed by Google: Phase 1 36000 s, Phase 2 10800 s; this tool sets the peer to the same values.`,
        `gcloud compute firewall-rules create ${lower}-onprem --network=VPC --allow=all --source-ranges=${cidrList(P.on.localNets).join(",")}`];
    const gui = classic ? [`Hybrid Connectivity > VPN > Create VPN connection > Classic VPN: network VPC, region, new IP; Tunnel: remote peer IP ${ipOnly(tunnels[0].onpremIp)}, IKE v2, shared secret ${PSK_PLACEHOLDER}, Routing options Route-based, Remote network IP ranges ${cidrList(P.on.localNets).join(", ")}.`, `Hybrid Connectivity > VPN > Cloud VPN Tunnels: status Established.`]
      : [`Hybrid Connectivity > VPN > Create VPN connection > High-availability (HA) VPN: name ${lower}-havpn, network VPC, region REGION, IPv4.`,
        `Peer VPN gateway > On-prem or Non Google Cloud > Create new: ${lower}-peer with ${onIps.length} interface(s): ${onIps.join(", ")} (${red}).`,
        `High availability: ${tunnels.length === 1 ? "Create a single VPN tunnel (no 99.99% SLA)" : tunnels.length === 4 ? "Create four VPN tunnels" : "Create a pair of VPN tunnels"}; Cloud Router: create ${lower}-cr, Google ASN ${B}.`,
        ...tunnels.map((t) => `Tunnel ${t.k + 1}: HA VPN interface ${ifOf(t)} -> peer interface ${peerIf(t)}, IKE version IKEv2, IKE pre-shared key ${PSK_PLACEHOLDER}; Cipher: Phase 1 ${GCN.enc[eff.ike.enc]} / ${GCN.prf[eff.ike.integ]} / ${GCN.dh(eff.ike.dh)}, Phase 2 ${GCN.enc[eff.esp.enc]} / ${GCN.dh(eff.esp.pfs)}.`),
        ...tunnels.map((t) => `Configure BGP session for tunnel ${t.k + 1}: Peer ASN ${A}, Allocate BGP IPv4 address Manually: Cloud Router BGP IP ${ipOnly(t.cloudInside)}, BGP peer IP ${ipOnly(t.peerInside)}; Advertised routes: subnets of the VPC (${cidrList(P.cs.localNets).join(", ")}).`),
        `VPC network > Firewall: allow ${cidrList(P.on.localNets).join(", ")} to the workloads. Check Hybrid Connectivity > VPN: tunnels Established, BGP sessions BGP established.`];
    const S = lower.replace(/-/g, "_");
    const tf = classic ? hcl([`# Classic VPN is not rendered as Terraform; use HA VPN.`]) : hcl([...tfHead("hashicorp/google", ">= 6.0", [["network", "string"], ["region", "string"], ["psk", "string", true]]),
      `resource "google_compute_ha_vpn_gateway" "${S}" {`, `name = "${lower}-havpn"`, `network = var.network`, `region = var.region`, `}`, ``,
      `resource "google_compute_external_vpn_gateway" "${S}_peer" {`, `name = "${lower}-peer"`, `redundancy_type = "${red}"`, ...onIps.flatMap((ip, j) => [`interface {`, `id = ${j}`, `ip_address = "${ip}"`, `}`]), `}`, ``,
      `resource "google_compute_router" "${S}" {`, `name = "${lower}-cr"`, `network = var.network`, `region = var.region`, `bgp {`, `asn = ${B}`, `}`, `}`, ``,
      ...tunnels.flatMap((t) => [`resource "google_compute_vpn_tunnel" "${S}_t${t.k + 1}" {`, `name = "${lower}-t${t.k + 1}"`, `region = var.region`, `vpn_gateway = google_compute_ha_vpn_gateway.${S}.id`, `vpn_gateway_interface = ${ifOf(t)}`,
        `peer_external_gateway = google_compute_external_vpn_gateway.${S}_peer.id`, `peer_external_gateway_interface = ${peerIf(t)}`, `shared_secret = var.psk`, `router = google_compute_router.${S}.id`, `ike_version = 2`,
        `cipher_suite {`, `phase1 {`, `encryption = ["${GCN.enc[eff.ike.enc]}"]`, ...(isGcm(eff.ike.enc) ? [] : [`integrity = ["${GCN.integ[eff.ike.integ]}"]`]), `prf = ["${GCN.prf[eff.ike.integ]}"]`, `dh = ["${GCN.dh(eff.ike.dh)}"]`, `}`,
        `phase2 {`, `encryption = ["${GCN.enc[eff.esp.enc]}"]`, ...(isGcm(eff.esp.enc) ? [] : [`integrity = ["${GCN.integ[eff.esp.integ]}"]`]), `pfs = ["${GCN.dh(eff.esp.pfs)}"]`, `}`, `}`, `}`, ``,
        `resource "google_compute_router_interface" "${S}_if${t.k + 1}" {`, `name = "${lower}-if${t.k + 1}"`, `router = google_compute_router.${S}.name`, `region = var.region`, `ip_range = "${t.cloudInside}"`, `vpn_tunnel = google_compute_vpn_tunnel.${S}_t${t.k + 1}.name`, `}`, ``,
        `resource "google_compute_router_peer" "${S}_peer${t.k + 1}" {`, `name = "${lower}-peer${t.k + 1}"`, `router = google_compute_router.${S}.name`, `region = var.region`, `peer_ip_address = "${ipOnly(t.peerInside)}"`, `peer_asn = ${A}`, `interface = google_compute_router_interface.${S}_if${t.k + 1}.name`, `}`, ``])]);
    const verify = [`gcloud compute vpn-tunnels list --filter="name~^${lower}" --format="table(name,status,detailedStatus)"`, `gcloud compute routers get-status ${lower}-cr --region=REGION --format="yaml(result.bgpPeerStatus)"`,
      `gcloud compute vpn-tunnels describe ${lower}-t1 --region=REGION`, `# Troubleshooting: Logs Explorer, resource "Cloud VPN Gateway" (vpn_gateway), filter on the peer IP for IKE messages.`];
    const rollback = classic ? [`gcloud compute vpn-tunnels delete ${lower}-t1 --region=REGION`, `gcloud compute target-vpn-gateways delete ${lower}-gw --region=REGION`]
      : [...tunnels.map((t) => `gcloud compute routers remove-bgp-peer ${lower}-cr --region=REGION --peer-name=${lower}-peer${t.k + 1}`), ...tunnels.map((t) => `gcloud compute vpn-tunnels delete ${lower}-t${t.k + 1} --region=REGION --quiet`),
        `gcloud compute routers delete ${lower}-cr --region=REGION --quiet`, `gcloud compute external-vpn-gateways delete ${lower}-peer --quiet`, `gcloud compute vpn-gateways delete ${lower}-havpn --region=REGION --quiet`];
    return { cli: cli.join("\n"), gui, terraform: tf, api: "", verify: verify.join("\n"), rollback: rollback.join("\n") };
  }

  // ---------------------------------------------------------------- Oracle Cloud
  function renderOci(P, opts) {
    const { eff, tunnels, stem } = P, A = P.asOn, bgp = P.bgp, onNets = cidrList(P.on.localNets);
    const p1 = { isCustomPhaseOneConfig: true, encryptionAlgorithm: OCN.enc[eff.ike.enc], authenticationAlgorithm: OCN.ike[eff.ike.integ], diffieHelmanGroup: OCN.dh(eff.ike.dh), lifetimeInSeconds: eff.ike.life };
    const p2 = Object.assign({ isCustomPhaseTwoConfig: true, encryptionAlgorithm: OCN.enc[eff.esp.enc] }, isGcm(eff.esp.enc) ? {} : { authenticationAlgorithm: OCN.esp.sha256 }, { isPfsEnabled: true, pfsDhGroup: OCN.dh(eff.esp.pfs), lifetimeInSeconds: eff.esp.life });
    const tcfg = tunnels.map((t) => Object.assign({ displayName: `${stem}-T${t.k + 1}`, ikeVersion: "V2", routing: bgp ? "BGP" : "STATIC", sharedSecret: pskOf(t, opts) },
      bgp ? { bgpSessionConfig: { customerBgpAsn: String(A), customerInterfaceIp: t.peerInside, oracleInterfaceIp: t.cloudInside } } : {},
      { phaseOneConfig: p1, phaseTwoConfig: p2, dpdConfig: { dpdMode: "INITIATE_AND_RESPOND", dpdTimeoutInSec: 20 } }));
    const cli = [`# OCI CLI. Compartment <compartment-ocid>, DRG <drg-ocid> attached to the VCN. Oracle BGP ASN ${P.asCloud}.`,
      `oci network cpe create --compartment-id <compartment-ocid> --ip-address ${ipOnly(P.on.underlayIp)} --display-name ${stem}-CPE`,
      `oci network ip-sec-connection create --compartment-id <compartment-ocid> --cpe-id <cpe-ocid> --drg-id <drg-ocid> --display-name ${stem} --static-routes '${JSON.stringify(bgp ? ["0.0.0.0/0"] : onNets)}' --tunnel-configuration '${JSON.stringify(tcfg)}'`,
      `# Static routes are required by the API even with BGP (Oracle ignores them when the tunnel uses BGP).`,
      `oci network ip-sec-connection get-config --ipsc-id <ipsc-ocid>   # Oracle VPN public IPs for each tunnel (this design uses ${tunnels.map((t) => t.publicIp).join(", ")})`,
      `# VCN route table: route ${onNets.join(", ")} to the DRG; security list / NSG: allow ${onNets.join(", ")}.`,
      `oci network route-table update --rt-id <rt-ocid> --route-rules '${JSON.stringify(onNets.map((n) => ({ destination: n, destinationType: "CIDR_BLOCK", networkEntityId: "<drg-ocid>" })))}'`];
    const gui = [`Networking > Customer connectivity > Customer-premises equipment > Create CPE: IP ${ipOnly(P.on.underlayIp)}, vendor Other.`,
      `Networking > Dynamic routing gateways > (DRG) > attach the VCN; Site-to-Site VPN > Create IPSec connection: CPE ${stem}-CPE, DRG, ${bgp ? "routing BGP per tunnel" : "static route CIDRs " + onNets.join(", ")}.`,
      ...tunnels.map((t) => `Tunnel ${t.k + 1}: IKE version IKEv2, shared secret ${PSK_PLACEHOLDER} (letters, numbers and spaces only), ${bgp ? `Routing BGP: your ASN ${A}, IPv4 inside tunnel interface CPE ${t.peerInside}, Oracle ${t.cloudInside}` : "Routing Static"}; Advanced options > Phase one: custom ${p1.encryptionAlgorithm} / ${p1.authenticationAlgorithm} / ${p1.diffieHelmanGroup}, lifetime ${p1.lifetimeInSeconds}; Phase two: custom ${p2.encryptionAlgorithm}${p2.authenticationAlgorithm ? " / " + p2.authenticationAlgorithm : ""}, PFS ${p2.pfsDhGroup}, lifetime ${p2.lifetimeInSeconds}; DPD initiate and respond, 20 s.`),
      `VCN > Route tables: ${onNets.join(", ")} -> DRG; Security lists / NSGs: allow the on-prem networks. Oracle routes asymmetrically over both tunnels: allow traffic on both.`,
      `IPSec connection > Tunnels: IPSec status Up${bgp ? ", IPv4 BGP status Up" : ""}.`];
    const S = stem.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const tf = hcl([...tfHead("oracle/oci", ">= 6.0", [["compartment_id", "string"], ["drg_id", "string"], ["psk", "string", true]]),
      `resource "oci_core_cpe" "${S}" {`, `compartment_id = var.compartment_id`, `ip_address = "${ipOnly(P.on.underlayIp)}"`, `display_name = "${stem}-CPE"`, `}`, ``,
      `resource "oci_core_ipsec" "${S}" {`, `compartment_id = var.compartment_id`, `cpe_id = oci_core_cpe.${S}.id`, `drg_id = var.drg_id`, `display_name = "${stem}"`, `static_routes = [${(bgp ? ["0.0.0.0/0"] : onNets).map((n) => `"${n}"`).join(", ")}]`, `}`, ``,
      `data "oci_core_ipsec_connection_tunnels" "${S}" {`, `ipsec_id = oci_core_ipsec.${S}.id`, `}`, ``,
      ...tunnels.flatMap((t) => [`resource "oci_core_ipsec_connection_tunnel_management" "${S}_t${t.k + 1}" {`, `ipsec_id = oci_core_ipsec.${S}.id`, `tunnel_id = data.oci_core_ipsec_connection_tunnels.${S}.ip_sec_connection_tunnels[${t.k}].id`,
        `display_name = "${stem}-T${t.k + 1}"`, `routing = "${bgp ? "BGP" : "STATIC"}"`, `ike_version = "V2"`, `shared_secret = var.psk`,
        ...(bgp ? [`bgp_session_info {`, `customer_bgp_asn = "${A}"`, `customer_interface_ip = "${t.peerInside}"`, `oracle_interface_ip = "${t.cloudInside}"`, `}`] : []),
        `phase_one_details {`, `is_custom_phase_one_config = true`, `custom_encryption_algorithm = "${p1.encryptionAlgorithm}"`, `custom_authentication_algorithm = "${p1.authenticationAlgorithm}"`, `custom_dh_group = "${p1.diffieHelmanGroup}"`, `lifetime = ${p1.lifetimeInSeconds}`, `}`,
        `phase_two_details {`, `is_custom_phase_two_config = true`, `custom_encryption_algorithm = "${p2.encryptionAlgorithm}"`, ...(p2.authenticationAlgorithm ? [`custom_authentication_algorithm = "${p2.authenticationAlgorithm}"`] : []), `is_pfs_enabled = true`, `dh_group = "${p2.pfsDhGroup}"`, `lifetime = ${p2.lifetimeInSeconds}`, `}`,
        `dpd_config {`, `dpd_mode = "INITIATE_AND_RESPOND"`, `dpd_timeout_in_sec = 20`, `}`, `}`, ``])]);
    const verify = [`oci network ip-sec-tunnel list --ipsc-id <ipsc-ocid> --query 'data[].{name:"display-name",status:status,bgp:"bgp-session-info"."bgp-state",ip:"vpn-ip"}' --output table`,
      `oci network ip-sec-connection get-status --ipsc-id <ipsc-ocid>`, `# Troubleshooting: Observability > Logging > enable Site-to-Site VPN logs for the IPSec connection (IKE negotiation messages).`, `oci network drg-route-table list --drg-id <drg-ocid>`];
    const rollback = [`oci network ip-sec-connection delete --ipsc-id <ipsc-ocid> --force`, `oci network cpe delete --cpe-id <cpe-ocid> --force`, `# Remove the route-table rules for ${onNets.join(", ")}.`];
    return { cli: cli.join("\n"), gui, terraform: tf, api: "", verify: verify.join("\n"), rollback: rollback.join("\n") };
  }

  // ---------------------------------------------------------------- IBM Cloud
  function renderIbm(P, opts) {
    const { eff, tunnels, stem } = P, bgp = P.bgp, A = P.asOn, B = P.asCloud, onNets = cidrList(P.on.localNets), lower = stem.toLowerCase().replace(/[^a-z0-9-]/g, "-");
    const ikeAuth = eff.ike.integ, espEnc = IBN.enc[eff.esp.enc], espAuth = isGcm(eff.esp.enc) ? "disabled" : eff.esp.integ;
    const cli = [`# ibmcloud is (VPC infrastructure plugin). Subnet <subnet-id> in the VPC; region set with ibmcloud target -r.`,
      `ibmcloud is ike-policy-create ${lower}-ike ${ikeAuth} ${eff.ike.dh} ${IBN.enc[eff.ike.enc]} 2 --key-lifetime ${eff.ike.life}`,
      `ibmcloud is ipsec-policy-create ${lower}-ipsec ${espAuth} ${espEnc} group_${eff.esp.pfs} --key-lifetime ${eff.esp.life}`,
      `ibmcloud is vpn-gateway-create ${lower}-gw <subnet-id> --mode ${P.variant === "policy" ? "policy" : "route"}`,
      `ibmcloud is vpn-gateway-connection-create ${lower}-conn ${lower}-gw ${ipOnly(P.on.underlayIp)} "${pskOf(tunnels[0], opts)}" --ike-policy ${lower}-ike --ipsec-policy ${lower}-ipsec --dead-peer-detection-action restart --dead-peer-detection-interval 2 --dead-peer-detection-timeout 10${P.variant === "policy" ? ` --local-cidr ${cidrList(P.cs.localNets).join(" --local-cidr ")} --peer-cidr ${onNets.join(" --peer-cidr ")}` : ""}`,
      `ibmcloud is vpn-gateway ${lower}-gw   # member public IPs (this design: ${tunnels.map((t) => t.publicIp).join(", ")}) and tunnel status`,
      ...(bgp ? [`# Dynamic route-based (BGP): the gateway must be attached to a Transit Gateway; local ASN ${B} (default 64520), peer ASN ${A}; tunnel interface IPs per member: ${tunnels.map((t) => `IBM ${t.cloudInside} / peer ${t.peerInside}`).join("; ")}. Set them in the console (Connection > Routing protocol BGP) or the VPC API.`]
        : onNets.map((n, j) => `ibmcloud is vpc-routing-table-route-create <vpc-id> <routing-table-id> --name ${lower}-r${j + 1} --zone <zone> --destination ${n} --action deliver --next-hop <vpn-connection-id>`)),
      `# Security groups / ACLs: allow ${onNets.join(", ")}.`];
    const gui = [`VPC Infrastructure > VPNs > Site-to-site gateways > IKE policies > Create ${lower}-ike: IKEv2, encryption ${IBN.enc[eff.ike.enc]}, authentication ${ikeAuth}, DH group ${eff.ike.dh}, key lifetime ${eff.ike.life}.`,
      `IPsec policies > Create ${lower}-ipsec: encryption ${espEnc}, authentication ${espAuth}, PFS group_${eff.esp.pfs}, key lifetime ${eff.esp.life}.`,
      `VPN gateways > Create: ${P.variant === "policy" ? "Policy-based" : "Route-based"} mode, subnet, ${bgp ? "dynamic route (BGP), local ASN " + B + ", attach to a Transit Gateway" : "static route"}.`,
      `Add connection ${lower}-conn: peer gateway address ${ipOnly(P.on.underlayIp)}, pre-shared key ${PSK_PLACEHOLDER}, IKE/IPsec policies above, DPD restart 2 s / 10 s${bgp ? `, BGP peer ASN ${A}, tunnel interface IPs ${tunnels.map((t) => t.cloudInside + " <-> " + t.peerInside).join(", ")}` : ""}.`,
      ...(bgp ? [] : [`VPC > Routing tables > (table) > Create route: ${onNets.join(", ")} next hop the VPN connection (action deliver).`]),
      `VPN gateway > Connections: status Up on both members' tunnels.`];
    const S = lower.replace(/-/g, "_");
    const tf = hcl([...tfHead("IBM-Cloud/ibm", ">= 1.70", [["subnet_id", "string"], ["psk", "string", true]]),
      `resource "ibm_is_ike_policy" "${S}" {`, `name = "${lower}-ike"`, `authentication_algorithm = "${ikeAuth}"`, `encryption_algorithm = "${IBN.enc[eff.ike.enc]}"`, `dh_group = ${eff.ike.dh}`, `ike_version = 2`, `key_lifetime = ${eff.ike.life}`, `}`, ``,
      `resource "ibm_is_ipsec_policy" "${S}" {`, `name = "${lower}-ipsec"`, `authentication_algorithm = "${espAuth}"`, `encryption_algorithm = "${espEnc}"`, `pfs = "group_${eff.esp.pfs}"`, `key_lifetime = ${eff.esp.life}`, `}`, ``,
      `resource "ibm_is_vpn_gateway" "${S}" {`, `name = "${lower}-gw"`, `subnet = var.subnet_id`, `mode = "${P.variant === "policy" ? "policy" : "route"}"`, `}`, ``,
      `resource "ibm_is_vpn_gateway_connection" "${S}" {`, `name = "${lower}-conn"`, `vpn_gateway = ibm_is_vpn_gateway.${S}.id`, `peer_address = "${ipOnly(P.on.underlayIp)}"`, `preshared_key = var.psk`, `ike_policy = ibm_is_ike_policy.${S}.id`, `ipsec_policy = ibm_is_ipsec_policy.${S}.id`, `action = "restart"`, `interval = 2`, `timeout = 10`,
      ...(P.variant === "policy" ? [`local_cidrs = [${cidrList(P.cs.localNets).map((n) => `"${n}"`).join(", ")}]`, `peer_cidrs = [${onNets.map((n) => `"${n}"`).join(", ")}]`] : []), `}`, ``]);
    const verify = [`ibmcloud is vpn-gateway-connection ${lower}-gw ${lower}-conn`, `ibmcloud is vpn-gateway ${lower}-gw --output json`, `# Troubleshooting: IBM Cloud Logs (VPN gateway logs) shows IKE negotiation; ibmcloud is vpn-gateway-connection-peer-cidrs for policy mode.`, bgp ? `ibmcloud tg connections <transit-gateway-id>   # BGP learned routes via Transit Gateway` : `ibmcloud is vpc-routing-table-routes <vpc-id> <routing-table-id>`];
    const rollback = [`ibmcloud is vpn-gateway-connection-delete ${lower}-gw ${lower}-conn -f`, `ibmcloud is vpn-gateway-delete ${lower}-gw -f`, `ibmcloud is ipsec-policy-delete ${lower}-ipsec -f`, `ibmcloud is ike-policy-delete ${lower}-ike -f`];
    return { cli: cli.join("\n"), gui, terraform: tf, api: "", verify: verify.join("\n"), rollback: rollback.join("\n") };
  }

  // ---------------------------------------------------------------- Zscaler ZIA (internet forwarding)
  function renderZscaler(P, opts) {
    const { eff, tunnels, stem } = P, ip = ipOnly(P.on.underlayIp), cred = P.cs.credentialType === "UFQDN" ? "UFQDN" : "IP", fqdn = P.cs.ufqdn || `${stem.toLowerCase()}@example.com`;
    const api = [`# ZIA API (https://zsapi.<cloud>.net/api/v1), session cookie or OAuth via ZIdentity. Changes need POST /status/activate.`,
      ...(cred === "IP" ? [`POST /api/v1/staticIP\n${JSON.stringify({ ipAddress: ip, comment: stem }, null, 2)}`] : []),
      `POST /api/v1/vpnCredentials\n${JSON.stringify(cred === "IP" ? { type: "IP", ipAddress: ip, preSharedKey: pskOf(tunnels[0], opts), comments: stem } : { type: "UFQDN", fqdn, preSharedKey: pskOf(tunnels[0], opts), comments: stem }, null, 2)}`,
      `GET /api/v1/vips/recommendedList?sourceIp=${ip}   # pick the primary and secondary ZEN VIPs (this design: ${tunnels.map((t) => t.publicIp).join(", ")})`,
      `POST /api/v1/locations\n${JSON.stringify({ name: stem, ...(cred === "IP" ? { ipAddresses: [ip] } : {}), vpnCredentials: [{ id: "<vpn-credential-id>", type: cred }], authRequired: false, xffForwardEnabled: false, surrogateIP: false, ofwEnabled: true }, null, 2)}`,
      `POST /api/v1/status/activate`];
    const cli = [`# Zscaler ZIA has no CLI. Use the Admin Portal steps (GUI tab), the ZIA API calls (API tab) or Terraform (zscaler/zia).`,
      `# Tunnel parameters to match on the device: IKEv2, ${cred === "IP" ? "local ID = public IP " + ip : "local ID UFQDN " + fqdn}, remote ID = ZEN IP,`,
      `#   Phase 1 ${ZSN.enc[eff.ike.enc]} / ${ZSN.integ[eff.ike.integ]} / DH ${eff.ike.dh} / 86400 s; Phase 2 ESP ${ZSN.enc[eff.esp.enc]}${isGcm(eff.esp.enc) ? "" : " / " + ZSN.integ[eff.esp.integ]} / PFS ${eff.esp.pfs} / 28800 s; DPD 20 s; NAT-T if behind NAT.`,
      `# ESP ${isGcm(eff.esp.enc) ? "AES-GCM needs the Zscaler encryption subscription" : "AES-CBC needs the Zscaler encryption subscription"}. Zscaler's no-cost option is NULL ESP encryption, which this tool does not render: it gives no confidentiality and fails the Best practice and FIPS profiles.`];
    const gui = [`ZIA Admin Portal > Administration > Resources > Traffic Forwarding > ${cred === "IP" ? `Static IPs & GRE Tunnels > Add Static IP: ${ip}` : "VPN Credentials (UFQDN does not need a static IP)"}.`,
      `Traffic Forwarding > VPN Credentials > Add: Authentication type ${cred === "IP" ? "IP Address " + ip : "FQDN " + fqdn}, Pre-Shared Key ${PSK_PLACEHOLDER}. Save.`,
      `Administration > Resources > Location Management > Add Location: Name ${stem}, ${cred === "IP" ? "Public IP Addresses " + ip + ", " : ""}VPN Credentials (the one above); Gateway Options: Enable Firewall, (optional) Enforce Authentication, Enable SSL Inspection per policy. Save.`,
      `Look up the closest data centers (ZIA Admin Portal > Traffic Forwarding > ... or the Cloud Enforcement Node Ranges page for your cloud) and use them as primary ZEN ${tunnels[0].publicIp} and secondary ZEN ${(tunnels[1] || tunnels[0]).publicIp} (different data centers).`,
      `Activation > Activate. Then on the device bring up both tunnels; verify at https://ip.zscaler.com from a LAN host ("You are accessing the Internet via Zscaler ... GRE/IPsec tunnel").`,
      `Zscaler per-vendor guides: FortiGate, Palo Alto Networks, Cisco ASA/ISR, and others under help.zscaler.com > ZIA > Traffic Forwarding > IPSec VPN Configuration Guides.`];
    const S = stem.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const tf = hcl([...tfHead("zscaler/zia", ">= 4.0", [["psk", "string", true]]),
      ...(cred === "IP" ? [`resource "zia_traffic_forwarding_static_ip" "${S}" {`, `ip_address = "${ip}"`, `comment = "${stem}"`, `}`, ``] : []),
      `resource "zia_traffic_forwarding_vpn_credentials" "${S}" {`, `type = "${cred}"`, cred === "IP" ? `ip_address = zia_traffic_forwarding_static_ip.${S}.ip_address` : `fqdn = "${fqdn}"`, `pre_shared_key = var.psk`, `comments = "${stem}"`, `}`, ``,
      `resource "zia_location_management" "${S}" {`, `name = "${stem}"`, ...(cred === "IP" ? [`ip_addresses = [zia_traffic_forwarding_static_ip.${S}.ip_address]`] : []), `ofw_enabled = true`, `vpn_credentials {`, `id = zia_traffic_forwarding_vpn_credentials.${S}.vpn_id`, `type = zia_traffic_forwarding_vpn_credentials.${S}.type`, `}`, `}`, ``]);
    const verify = [`GET /api/v1/vpnCredentials?search=${stem}`, `GET /api/v1/locations?search=${stem}`, `# From a LAN host: curl -s https://ip.zscaler.com | grep -i "zscaler"   (shows the ZEN and the tunnel type)`, `# Troubleshooting: ZIA Admin Portal > Analytics > Tunnel Insights / Web Insights filtered by location ${stem}.`];
    const rollback = [`DELETE /api/v1/locations/<location-id>`, `DELETE /api/v1/vpnCredentials/<vpn-credential-id>`, ...(cred === "IP" ? [`DELETE /api/v1/staticIP/<static-ip-id>`] : []), `POST /api/v1/status/activate`];
    return { cli: cli.join("\n"), gui, terraform: tf, api: api.join("\n\n"), verify: verify.join("\n"), rollback: rollback.join("\n") };
  }

  // ---------------------------------------------------------------- Prisma Access
  function renderPrisma(P, opts) {
    const { eff, tunnels, stem } = P, sc = P.variant === "sc", bgp = P.bgp, A = P.asOn, B = P.asCloud, onNets = cidrList(P.on.localNets);
    const ecmp = bgp && tunnels.length > 2 && !sc, tpl = sc ? "Service_Conn_Template" : "Remote_Network_Template", folder = sc ? "Service Connections" : "Remote Networks";
    const life = (s) => (s % 3600 === 0 ? `hours ${s / 3600}` : `seconds ${s}`);
    const cli = [`# Panorama-managed Prisma Access (Cloud Services plugin): IKE/IPsec objects live in the ${tpl} template; onboarding is in Panorama > Cloud Services > Configuration > ${sc ? "Service Setup / Service Connection" : "Remote Networks"}.`,
      "configure",
      `set template ${tpl} config network ike crypto-profiles ike-crypto-profiles ${stem}-IKE encryption ${eff.ike.enc}`, `set template ${tpl} config network ike crypto-profiles ike-crypto-profiles ${stem}-IKE hash ${eff.ike.integ}`,
      `set template ${tpl} config network ike crypto-profiles ike-crypto-profiles ${stem}-IKE dh-group group${eff.ike.dh}`, `set template ${tpl} config network ike crypto-profiles ike-crypto-profiles ${stem}-IKE lifetime ${life(eff.ike.life)}`,
      `set template ${tpl} config network ike crypto-profiles ipsec-crypto-profiles ${stem}-IPSEC esp encryption ${eff.esp.enc}`, `set template ${tpl} config network ike crypto-profiles ipsec-crypto-profiles ${stem}-IPSEC esp authentication ${isGcm(eff.esp.enc) ? "none" : eff.esp.integ}`,
      `set template ${tpl} config network ike crypto-profiles ipsec-crypto-profiles ${stem}-IPSEC dh-group group${eff.esp.pfs}`, `set template ${tpl} config network ike crypto-profiles ipsec-crypto-profiles ${stem}-IPSEC lifetime ${life(eff.esp.life)}`,
      ...tunnels.flatMap((t) => [`set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} authentication pre-shared-key key ${pskOf(t, opts)}`, `set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} protocol version ikev2`,
        `set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} protocol ikev2 ike-crypto-profile ${stem}-IKE`, `set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} protocol ikev2 dpd enable yes`,
        `set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} peer-address ip ${ipOnly(t.onpremIp)}`, `set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} local-address interface vlan`,
        `set template ${tpl} config network ike gateway ${stem}-GW${t.k + 1} protocol-common nat-traversal enable ${P.m.natT ? "yes" : "no"}`,
        `set template ${tpl} config network tunnel ipsec ${stem}-TUN${t.k + 1} auto-key ike-gateway ${stem}-GW${t.k + 1}`, `set template ${tpl} config network tunnel ipsec ${stem}-TUN${t.k + 1} auto-key ipsec-crypto-profile ${stem}-IPSEC`, `set template ${tpl} config network tunnel ipsec ${stem}-TUN${t.k + 1} tunnel-monitor enable no`]),
      "commit",
      `# Then onboard in the plugin (no CLI for the onboarding itself) and Commit > Commit and Push to Prisma Access.`,
      `# Peer IKE ID: Prisma Access uses its Service IP as the IKE peer; read it after commit (Panorama > Cloud Services > Status > Network Details > ${sc ? "Service Connection" : "Remote Networks"} > Service IP). This design uses ${tunnels.map((t) => t.publicIp).join(", ")} as placeholders.`];
    const scm = [`Strata Cloud Manager > Configuration > NGFW and Prisma Access > Configuration Scope Prisma Access > ${folder} > Add ${sc ? "Service Connection" : "Remote Network"}: name ${stem}, Prisma Access location, ${sc ? "" : "IPSec termination node, "}${ecmp ? "ECMP Load Balancing Enabled with Symmetric Return (BGP required, up to four tunnels)" : sc ? "primary + secondary tunnel" : "ECMP None (one tunnel + optional secondary WAN)"}.`,
      `IPSec tunnel > Add (Branch Device Type Other Devices): IKE Gateway ${stem}-GW1 peer address ${ipOnly(tunnels[0].onpremIp)}, pre-shared key ${PSK_PLACEHOLDER}, IKE Protocol IKEv2 only, IKE Crypto Profile ${stem}-IKE (${eff.ike.enc}, ${eff.ike.integ}, group${eff.ike.dh}, ${eff.ike.life} s); IPSec Crypto Profile ${stem}-IPSEC (ESP ${eff.esp.enc}${isGcm(eff.esp.enc) ? "" : "/" + eff.esp.integ}, group${eff.esp.pfs}, ${eff.esp.life} s). Replace the default profile: Others-IKE-Crypto-Default is group2 / aes-128-cbc / sha1.`,
      ...tunnels.slice(1).map((t) => `${ecmp ? "ECMP tunnel" : "Secondary tunnel (Enable Secondary WAN)"} ${t.k + 1}: IKE Gateway ${stem}-GW${t.k + 1} peer ${ipOnly(t.onpremIp)}, same crypto profiles.`),
      bgp ? `Routing > Dynamic (BGP): Peer IP Address ${ipOnly(tunnels[0].peerInside)} (your BGP router), Peer AS ${A}, Local IP Address ${ipOnly(tunnels[0].cloudInside)}${ecmp ? " (per tunnel: " + tunnels.map((t) => ipOnly(t.cloudInside) + " <-> " + ipOnly(t.peerInside)).join(", ") + ")" : ""}; ${sc ? "optional Summarize Mobile User Routes (only without remote networks), " : ""}Don't Advertise Prisma Access Routes off. Infrastructure BGP AS ${B} (Infrastructure Settings).`
        : `Routing > Static: Branch subnets ${onNets.join(", ")}.`,
      `Infrastructure Settings: infrastructure subnet (a /24 that overlaps nothing, not in 169.254.0.0/16 or 100.64.0.0/10), Infrastructure BGP AS ${B}. Push Config > Push. Monitor > Data Centers / Remote Networks: tunnel and BGP status.`];
    const pano = [`Panorama (Cloud Services plugin) > Network > Network Profiles > IKE Crypto (template ${tpl}) > Add ${stem}-IKE; IPSec Crypto > Add ${stem}-IPSEC; Network > IKE Gateways > Add ${stem}-GW1..${tunnels.length}; Network > IPSec Tunnels > Add ${stem}-TUN1..${tunnels.length}.`,
      `Panorama > Cloud Services > Configuration > ${sc ? "Service Connection > Add" : "Remote Networks > Add"}: Primary tunnel ${stem}-TUN1${tunnels[1] ? `, Secondary tunnel ${stem}-TUN2` : ""}${bgp ? `, Enable BGP: Peer AS ${A}, Peer IP ${ipOnly(tunnels[0].peerInside)}, Local IP ${ipOnly(tunnels[0].cloudInside)}` : `, Static routes ${onNets.join(", ")}`}. Commit > Commit and Push.`];
    const api = [`# Strata Cloud Manager API (https://api.sase.paloaltonetworks.com/sse/config/v1, OAuth2 client credentials, TSG scope). folder="${folder}".`,
      `POST /sse/config/v1/ike-crypto-profiles?folder=${folder}\n${JSON.stringify({ name: `${stem}-IKE`, encryption: [eff.ike.enc], hash: [eff.ike.integ], dh_group: [`group${eff.ike.dh}`], lifetime: { seconds: eff.ike.life } }, null, 2)}`,
      `POST /sse/config/v1/ipsec-crypto-profiles?folder=${folder}\n${JSON.stringify({ name: `${stem}-IPSEC`, esp: { encryption: [eff.esp.enc], authentication: [isGcm(eff.esp.enc) ? "none" : eff.esp.integ] }, dh_group: `group${eff.esp.pfs}`, lifetime: { seconds: eff.esp.life } }, null, 2)}`,
      `POST /sse/config/v1/ike-gateways?folder=${folder}   (one per tunnel: peer_address.ip, authentication.pre_shared_key.key = ${PSK_PLACEHOLDER}, protocol.ikev2.ike_crypto_profile)`,
      `POST /sse/config/v1/ipsec-tunnels?folder=${folder}   (auto_key.ike_gateway[], auto_key.ipsec_crypto_profile)`,
      `POST /sse/config/v1/${sc ? "service-connections" : "remote-networks"}?folder=${folder}   (region, ipsec_tunnel, secondary_ipsec_tunnel${bgp ? ", protocol.bgp {enable, peer_as " + A + ", peer_ip_address, local_ip_address}" : ", subnets"})`,
      `POST /sse/config/v1/config-versions/candidate:push   {"folders": ["${folder}"]}`];
    const S = stem.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const tf = hcl([...tfHead("PaloAltoNetworks/scm", ">= 1.0", [["psk", "string", true]]),
      `resource "scm_ike_crypto_profile" "${S}" {`, `folder = "${folder}"`, `name = "${stem}-IKE"`, `encryption = ["${eff.ike.enc}"]`, `hash = ["${eff.ike.integ}"]`, `dh_group = ["group${eff.ike.dh}"]`, `lifetime = {`, `seconds = ${eff.ike.life}`, `}`, `}`, ``,
      `resource "scm_ipsec_crypto_profile" "${S}" {`, `folder = "${folder}"`, `name = "${stem}-IPSEC"`, `dh_group = "group${eff.esp.pfs}"`, `esp = {`, `encryption = ["${eff.esp.enc}"]`, `authentication = ["${isGcm(eff.esp.enc) ? "none" : eff.esp.integ}"]`, `}`, `lifetime = {`, `seconds = ${eff.esp.life}`, `}`, `}`, ``,
      ...tunnels.flatMap((t) => [`resource "scm_ike_gateway" "${S}_${t.k + 1}" {`, `folder = "${folder}"`, `name = "${stem}-GW${t.k + 1}"`, `peer_address = {`, `ip = "${ipOnly(t.onpremIp)}"`, `}`, `authentication = {`, `pre_shared_key = {`, `key = var.psk`, `}`, `}`,
        `protocol = {`, `version = "ikev2"`, `ikev2 = {`, `ike_crypto_profile = scm_ike_crypto_profile.${S}.name`, `dpd = {`, `enable = true`, `}`, `}`, `}`, `}`, ``,
        `resource "scm_ipsec_tunnel" "${S}_${t.k + 1}" {`, `folder = "${folder}"`, `name = "${stem}-TUN${t.k + 1}"`, `auto_key = {`, `ike_gateway = [{`, `name = scm_ike_gateway.${S}_${t.k + 1}.name`, `}]`, `ipsec_crypto_profile = scm_ipsec_crypto_profile.${S}.name`, `}`, `}`, ``]),
      `# The ${sc ? "service connection" : "remote network"} itself (scm_${sc ? "service_connection" : "remote_network"}) references the tunnels above; add it with your Prisma Access region/termination node.`]);
    const verify = [`Panorama: show plugins cloud_services prisma-access remote-network-status   (or Strata Cloud Manager > Monitor > Remote Networks)`, `Strata Cloud Manager > Monitor > Data Centers / Remote Networks > ${stem}: tunnel status, BGP status, routes learned`,
      `Panorama: show plugins cloud_services prisma-access ${sc ? "service-connection" : "remote-network"}-bgp-status`, `# Troubleshooting: Strata Logging Service / Cortex Data Lake system logs (subtype vpn) filtered on ${stem}; Prisma Access Insights > Remote Networks.`];
    const rollback = [`Strata Cloud Manager > ${folder} > ${stem} > Delete; delete ${stem}-TUN*, ${stem}-GW*, ${stem}-IPSEC, ${stem}-IKE; Push Config.`, "configure", ...tunnels.map((t) => `delete template ${tpl} config network tunnel ipsec ${stem}-TUN${t.k + 1}`), ...tunnels.map((t) => `delete template ${tpl} config network ike gateway ${stem}-GW${t.k + 1}`),
      `delete template ${tpl} config network ike crypto-profiles ipsec-crypto-profiles ${stem}-IPSEC`, `delete template ${tpl} config network ike crypto-profiles ike-crypto-profiles ${stem}-IKE`, "commit"];
    return { cli: cli.join("\n"), gui: [...scm, ...pano], terraform: tf, api: api.join("\n\n"), verify: verify.join("\n"), rollback: rollback.join("\n") };
  }

  const CLOUD_RENDER = { aws: renderAws, azure: renderAzure, gcp: renderGcp, oci: renderOci, ibm: renderIbm, zscaler: renderZscaler, prisma: renderPrisma };

  // ---------------------------------------------------------------- pre-checks for cloud designs
  // range is a CIDR or "first-last"; true when every address of cidr is inside it.
  function rangeHas(range, cidr) {
    const c = parseCidr(cidr); if (!c) return false;
    const [a, b] = range.includes("-") ? range.split("-").map((x) => parseCidr(x).ip) : [parseCidr(range).net, parseCidr(range).last];
    return c.net >= a && c.last <= b;
  }
  function inRange(n, ranges) { return (ranges || []).some(([a, b]) => n >= a && n <= b); }
  function cloudPrecheck(m, ctx, P) {
    P = P || plan(m);
    const { prov, cs, on, tunnels, eff } = P, out = [], seen = new Set();
    const add = (level, code, msg, fix) => { const k = code + "|" + msg; if (!seen.has(k)) { seen.add(k); out.push({ level, code, msg, fix: fix || "" }); } };
    const tag = `${prov.short}`;
    P.models.forEach((tm) => basePrecheck(tm, ctx).forEach((c) => {
      if (prov.kind === "internet-forwarding" && ["nets-overlap", "mgmt-overlap", "nets-tunnel"].includes(c.code) && /0\.0\.0\.0\/1|128\.0\.0\.0\/1/.test(c.msg)) return;
      if (["crypto-degrade"].includes(c.code)) return;
      add(c.level, c.code, c.msg, c.fix);
    }));
    eff.notes.forEach((n) => add("info", "cloud-crypto", n));
    if (m.profile === "fips") {
      const g = [eff.ike.dh, eff.esp.pfs];
      if (g.some((x) => [1, 2, 5, 22, 23, 24].includes(+x))) add("error", "fips-dh", "FIPS profile: DH groups 1, 2, 5 and 22-24 are not allowed.");
      if (bits(eff.esp.enc) > bits(eff.ike.enc)) add("error", "fips-strength", "FIPS: the child SA must not be stronger than the IKE SA (FortiOS FIPS-CC enforces this).");
      add("info", "fips-cloud", `${tag}: the provider endpoint's FIPS status is the provider's (check the provider's FIPS / compliance documentation); this tool only aligns the algorithms.`);
    }
    const routes = cs.provider === "gcp" && P.variant === "classic" ? ["static"] : prov.routing;
    if (!routes.includes(m.routing.type)) add("error", "cloud-routing", `${tag}${cs.provider === "gcp" ? (P.variant === "classic" ? " Classic VPN" : " HA VPN") : ""}: ${m.routing.type} routing is not supported (${routes.join(" / ")} only).`, routes[0] === "bgp" ? "Switch routing to BGP." : "Switch routing to static.");
    if (!prov.tunnels.allowed.includes(tunnels.length)) add("error", "cloud-tunnels", `${tag}: ${tunnels.length} tunnel(s) is not a supported topology. ${prov.tunnels.note}`);
    else add("info", "cloud-tunnels", `${tag}: ${tunnels.length} tunnel(s). ${prov.tunnels.note}`);
    tunnels.forEach((t) => {
      const c = parseCidr(t.inside);
      if (!c || c.len !== prov.inside.len) { add("error", "cloud-inside", `${tag}: tunnel ${t.k + 1} inside CIDR "${t.inside}" must be a /${prov.inside.len}.`); return; }
      if (prov.inside.range !== "0.0.0.0/0" && !rangeHas(prov.inside.range, c.cidr)) add("error", "cloud-inside", `${tag}: tunnel ${t.k + 1} inside CIDR ${c.cidr} is outside ${prov.inside.range}. ${prov.inside.note}`);
      (prov.inside.reserved || []).forEach((r) => { if (overlaps(r, c.cidr)) add("error", "cloud-inside-reserved", `${tag}: tunnel ${t.k + 1} inside CIDR ${c.cidr} is reserved by the provider (${prov.inside.reserved.join(", ")}).`); });
      tunnels.forEach((u) => { if (u.k > t.k && overlaps(u.inside, c.cidr)) add("error", "cloud-inside-dup", `${tag}: tunnels ${t.k + 1} and ${u.k + 1} use overlapping inside CIDRs.`); });
      if (cs.provider === "prisma" && (overlaps(c.cidr, "169.254.0.0/16") || overlaps(c.cidr, "100.64.0.0/10"))) add("warn", "prisma-inside", `${tag}: Prisma Access reserves 169.254.0.0/16 and 100.64.0.0/10 internally; use another range for the BGP Local/Peer IP addresses (tunnel ${t.k + 1}: ${c.cidr}).`);
    });
    uniq(tunnels.map((t) => t.publicIp)).length < tunnels.length && add("error", "cloud-public-dup", `${tag}: two tunnels use the same provider public IP.`);
    if (P.bgp && prov.asn) {
      const A = P.asOn, B = P.asCloud;
      if (prov.asn.cloudFixed && !inRange(B, prov.asn.cloudRanges)) add("error", "cloud-asn", `${tag}: the provider ASN is fixed at ${prov.asn.cloudDefault}; set the cloud-side ASN to ${prov.asn.cloudDefault}.`);
      else if (!inRange(B, prov.asn.cloudRanges)) add("error", "cloud-asn", `${tag}: cloud-side ASN ${B} is outside ${prov.asn.cloudRanges.map((r) => r.join("-")).join(", ")}.`);
      if ((prov.asn.peerReserved || []).includes(A) || inRange(A, prov.asn.peerReservedRanges)) add("error", "cloud-peer-asn", `${tag}: your ASN ${A} is reserved. ${prov.asn.peerNote}`);
      if (cs.provider === "aws" && A >= 4200000000) add("error", "cloud-peer-asn", `${tag}: AWS does not support the 32-bit private range for the customer gateway ASN. ${prov.asn.peerNote}`);
      if (cs.provider === "prisma" && !inRange(A, [[64512, 65534], [4200000000, 4294967294]])) add("warn", "cloud-peer-asn", `${tag}: Prisma Access asks for an RFC 6996 private AS for your peer.`);
      add("info", "cloud-asn", `${tag}: ${prov.asn.peerNote}`);
    }
    if (cs.provider === "aws" && tunnels.length > 2 && P.variant !== "tgw") add("error", "aws-tgw", "AWS: more than one VPN connection with ECMP needs a transit gateway (a VGW does not do ECMP).");
    if (cs.provider === "aws" && P.variant === "vgw" && P.bgp) add("info", "aws-vgw", "AWS VGW: traffic from AWS prefers one tunnel (no ECMP towards you); your side may use both tunnels (BGP multipath is rendered).");
    if (cs.provider === "azure") {
      if (P.variant === "active-standby" && tunnels.length > 1 && uniq(tunnels.map((t) => ipOnly(t.onpremIp))).length === 1) add("error", "azure-as", "Azure active-standby has one public IP: use one tunnel, or switch the gateway to active-active.");
      if (P.azureLoop && on.vendor === "routeros") add("error", "azure-aa-ros", "Azure active-active BGP from one device needs loopback-sourced BGP, which this tool does not render for RouterOS (policy-based). Use one tunnel (active-standby) or static routing.");
      if (P.azureLoop) add("info", "azure-aa-bgp", `Azure accepts BGP only from the one BgpPeerIpAddress of the local network gateway, so the device peers from loopback ${ipOnly(cs.bgpLoopback || "169.254.21.250/32")} over both tunnels (eBGP multihop). Azure does not initiate BGP to APIPA peers; your side does.`);
      
    }
    if (cs.provider === "gcp") { if (P.variant === "ha" && tunnels.length < 2) add("warn", "gcp-sla", "Google Cloud HA VPN: the 99.99% SLA needs tunnels on both HA VPN interfaces."); add("info", "gcp-life", "Google Cloud: Phase 1 lifetime 36000 s and Phase 2 10800 s are fixed on Google's side; the peer is set to match."); }
    if (cs.provider === "oci") add("info", "oci-psk", "Oracle Cloud: the pre-shared key may contain only letters, numbers and spaces. Oracle routes asymmetrically over both tunnels; allow traffic on both.");
    if (cs.provider === "ibm" && P.variant === "policy") add("warn", "ibm-policy", "IBM Cloud policy-based gateway: the on-prem output here is route-based; set the traffic selectors to the local/peer CIDRs (PAN-OS proxy IDs, FortiGate phase 2 selectors) or use a route-based IBM gateway.");
    if (cs.provider === "ibm" && P.bgp) add("info", "ibm-tgw", "IBM Cloud dynamic route-based VPN must be attached to a Transit Gateway for BGP routes to reach the VPC.");
    if (cs.provider === "zscaler") {
      add("info", "zia-kind", "Zscaler ZIA is internet forwarding, not site-to-site: there is no BGP and no cloud network behind it. Internet-bound traffic is steered into the primary tunnel (0.0.0.0/1 + 128.0.0.0/1), the secondary is a floating standby, and the ZEN IPs stay on the WAN.");
      if (cs.nullEsp) add("error", "zia-null", "Zscaler NULL ESP encryption was requested: it provides no confidentiality and does not meet the Best practice or FIPS profiles, so it is not rendered.", "Use AES-GCM ESP (Zscaler encryption subscription) or accept a custom profile outside this tool.");
      add("info", "zia-pfs", "Zscaler PFS: kept on (DH " + eff.esp.pfs + "). Zscaler recommends PFS off but supports both; see docs/CLOUD.md for why the tool keeps it.");
      add("warn", "zia-subscription", `Zscaler: ESP ${eff.esp.enc} requires the Zscaler encryption subscription; without it Zscaler only offers NULL ESP, which this tool will not render.`);
      if (cs.credentialType === "UFQDN") add("info", "zia-ufqdn", "Zscaler UFQDN credential: set the device's IKE local ID to the UFQDN (FortiGate: set localid + localid-type ufqdn? use 'set localid <fqdn>'; PAN-OS: Local Identification User FQDN; IOS XE: identity local email; VyOS: local-id; pfSense: My identifier User distinguished name). The renderers use the public IP as the local ID.");
      if (on.vendor === "routeros") add("warn", "zia-sa", "Zscaler allows at most 8 child SAs per tunnel; RouterOS creates one SA per policy (protected network x 2 /1 routes + tunnel /30).");
    }
    if (cs.provider === "prisma") {
      if (!P.bgp && tunnels.length > 2) add("error", "prisma-ecmp", "Prisma Access ECMP load balancing (up to four tunnels) needs BGP; static routing allows one tunnel plus a secondary.");
      if (P.variant === "sc" && P.bgp) add("info", "prisma-summary", "Prisma Access service connection: 'Summarize Mobile User Routes' is for mobile-user-only deployments; with remote networks Palo Alto does not recommend summarizing on service connections.");
      add("info", "prisma-defaults", "Prisma Access default crypto (Others-IKE-Crypto-Default: group2/aes-128-cbc/sha1) is weaker than both profiles; the output replaces it with the profile's crypto.");
    }
    if (on.vendor === "routeros" && tunnels.length > 1) add("warn", "ros-multi", `RouterOS is policy-based: with ${tunnels.length} tunnels to the same networks the first matching policy wins, so data uses tunnel 1 and the others carry BGP only.${cs.provider === "aws" ? " AWS also supports only one SA pair per tunnel: keep RouterOS to one policy per tunnel (summarize the protected networks)." : ""}`);
    const [mtu, mss] = prov.mtu(eff, m.natT); add("info", "cloud-mtu", `${tag}: tunnel MTU ${mtu}, TCP MSS ${mss} (rendered on the on-prem side).`);
    add("info", "cloud-docs", `${tag} references: ${prov.docs.join(" , ")}`);
    const order = { error: 0, warn: 1, info: 2 };
    return out.sort((x, y) => order[x.level] - order[y.level]);
  }

  // ---------------------------------------------------------------- entry points
  const isCloud = (m) => !!(m && Array.isArray(m.sides) && m.sides[1] && m.sides[1].vendor === "cloud");
  function renderCloud(m, opts) {
    const P = plan(m);
    const side = CLOUD_RENDER[P.cs.provider](P, opts || {});
    const cloudSide = Object.assign({ title: `${P.cs.siteName ? P.cs.siteName + " - " : ""}${P.prov.label} (${P.prov.variants[P.variant] || P.variant})`, notes: [`${P.prov.kind === "internet-forwarding" ? "Internet forwarding (not site-to-site). " : ""}${P.prov.policyBased}`, P.prov.dpd, P.prov.natT, `IKE versions: ${P.prov.ikeVersions}.`] }, side);
    return { crypto: P.eff, sides: [renderOnprem(P, opts || {}), cloudSide], checks: cloudPrecheck(m, opts && opts.ctx, P), cloud: { provider: P.cs.provider, variant: P.variant, tunnels: P.tunnels, kind: P.prov.kind } };
  }
  ITM.renderAll = (m, opts) => (isCloud(m) ? renderCloud(m, opts) : baseRenderAll(m, opts));
  ITM.precheck = (m, ctx) => (isCloud(m) ? cloudPrecheck(m, ctx) : basePrecheck(m, ctx));
  ITM.cryptoSummary = (m) => (isCloud(m) ? ITM.cryptoSummaryOf(cloudCrypto(ITM.applySiteNames(m))) : baseSummary(m));
  const baseExport = ITM.exportModel;
  ITM.exportModel = (m) => { const c = JSON.parse(baseExport(m)); (c.sides || []).forEach((s) => (s.tunnels || []).forEach((t) => delete t.psk)); return JSON.stringify(c, null, 2); };

  // A cloud side with the provider's defaults (synthetic documentation addresses).
  function cloudSide(provider, variant) {
    const p = PROVIDERS[provider]; if (!p) throw new Error("Unknown cloud provider " + provider);
    const v = variant || p.variant;
    const n = provider === "azure" ? (v === "active-standby" ? 1 : 2) : provider === "gcp" && v === "classic" ? 1 : p.tunnels.default;
    const tunnels = Array.from({ length: n }, (_, k) => cloudTunnelDefault(provider, k));
    return { vendor: "cloud", provider, variant: v, caps: "cloud-" + provider, label: p.label, siteName: "", localNets: provider === "zscaler" ? [] : ["10.100.0.0/16"], tunnels,
      underlayIp: `${tunnels[0].publicIp}/32`, tunnelIp: tunnels[0].inside, testLoopback: null, ...(provider === "zscaler" ? { credentialType: "IP" } : {}) };
  }
  // Synthetic default addressing for tunnel k (documentation ranges only).
  function cloudTunnelDefault(provider, k) {
    const inside = provider === "azure" ? `169.254.${21 + (k % 2)}.${k < 2 ? 0 : 4}/30` : provider === "oci" ? `10.255.250.${4 * k}/30` : provider === "prisma" ? `10.255.251.${4 * k}/30` : `169.254.${100 + k}.0/30`;
    return { publicIp: `203.0.113.${10 + k}`, inside };
  }
  function cloudAsn(provider) { const p = PROVIDERS[provider]; return p.asn ? p.asn.cloudDefault : 65000; }

  // ---------------------------------------------------------------- AWS downloaded-configuration import
  // Formats: Generic (vendor-agnostic text), FortiGate CLI, PAN-OS CLI, Cisco IOS / IOS XE. PSKs are returned to the
  // caller (kept in memory, masked by the UI) and never written to the model export.
  const IPV4 = String.raw`(\d{1,3}(?:\.\d{1,3}){3})`;
  function maskToLen(mask) { const c = parseCidr(mask); return c ? c.ip.toString(2).replace(/0+$/, "").length : 32; }
  function awsFormat(t) {
    if (!/Amazon Web Services|\bvpn-[0-9a-f]{8,17}\b/.test(t)) return null;
    if (/config vpn ipsec phase1-interface/.test(t)) return "fortigate";
    if (/set network ike gateway/.test(t)) return "panos";
    if (/crypto (?:keyring|ikev2 keyring|isakmp profile)|^interface Tunnel\d+/m.test(t)) return "cisco";
    if (/IPSec Tunnel #\d/i.test(t)) return "generic";
    return null;
  }
  function parseAwsConfig(text) {
    const t = String(text || "").replace(/\r/g, ""), fmt = awsFormat(t);
    if (!fmt) throw new Error("Not an AWS Site-to-Site VPN configuration download (Generic, FortiGate, PAN-OS or Cisco IOS format).");
    const tunnels = [], weak = [];
    let cgwIp = "", asOn = null, asCloud = null, connId = (t.match(/\bvpn-[0-9a-f]{8,17}\b/) || [""])[0];
    const grab = (re, s) => { const x = (s || t).match(re); return x ? x[1] : ""; };
    if (fmt === "generic") {
      t.split(/IPSec Tunnel #\d+/i).slice(1).forEach((sec) => {
        const psk = grab(/Pre-Shared Key\s*:\s*(\S+)/i, sec);
        const out = sec.match(new RegExp(String.raw`Outside IP Addresses:?[\s\S]*?Customer Gateway\s*:?\s*${IPV4}[\s\S]*?(?:Virtual Private|Transit) Gateway\s*:?\s*${IPV4}`, "i"));
        const ins = sec.match(new RegExp(String.raw`Inside IP Addresses:?[\s\S]*?Customer Gateway\s*:?\s*${IPV4}/(\d+)[\s\S]*?(?:Virtual Private|Transit) Gateway\s*:?\s*${IPV4}/(\d+)`, "i"));
        if (out) cgwIp = cgwIp || out[1];
        asOn = asOn || +grab(/Customer Gateway ASN\s*:\s*(\d+)/i, sec) || null;
        asCloud = asCloud || +grab(/(?:Virtual\s+Private|Transit)\s+Gateway\s+ASN\s*:\s*(\d+)/i, sec) || null;
        const enc = grab(/Encryption Algorithm\s*:\s*(\S+)/i, sec), au = grab(/Authentication Algorithm\s*:\s*(\S+)/i, sec), pfs = grab(/Diffie-Hellman Group\s*(\d+)/i, sec);
        if (enc) weak.push(`tunnel ${tunnels.length + 1}: downloaded config proposes ${enc}/${au}/DH${pfs}`);
        if (out && ins) tunnels.push({ publicIp: out[2], inside: `${parseCidr(ins[3] + "/" + ins[4]).cidr}`, onpremInside: `${ins[1]}/${ins[2]}`, cloudInside: ins[3], psk });
      });
    } else if (fmt === "fortigate") {
      const p1 = [...t.matchAll(/edit "?([^"\n]+)"?\n((?:\s+set [^\n]+\n)+)/g)].filter((x) => /set remote-gw/.test(x[2]));
      p1.forEach((x) => {
        const name = x[1].trim(), body = x[2];
        const ifb = (t.match(new RegExp(`edit "?${name.replace(/[-.]/g, "\\$&")}"?\\n((?:\\s+set [^\\n]+\\n)+)`, "g")) || []).find((b) => /set ip /.test(b) && /remote-ip/.test(b)) || "";
        const ip = ifb.match(new RegExp(`set ip ${IPV4} ${IPV4}`)), rip = ifb.match(new RegExp(`set remote-ip ${IPV4}\\s*${IPV4}?`));
        const len = rip && rip[2] ? maskToLen(rip[2]) : 30;
        if (ip && rip) tunnels.push({ publicIp: grab(new RegExp(`set remote-gw ${IPV4}`), body), inside: parseCidr(`${rip[1]}/${len}`).cidr, onpremInside: `${ip[1]}/${len}`, cloudInside: rip[1], psk: grab(/set psksecret (\S+)/, body) });
        const lgw = grab(new RegExp(`set local-gw ${IPV4}`), body); if (lgw) cgwIp = cgwIp || lgw;
      });
      asOn = +grab(/config router bgp[\s\S]*?set as (\d+)/) || null; asCloud = +grab(/set remote-as (\d+)/) || null;
      if (!cgwIp) cgwIp = grab(new RegExp(`Customer Gateway[^\\n]*?${IPV4}`, "i"));
    } else if (fmt === "panos") {
      const gws = uniq([...t.matchAll(/set network ike gateway (\S+)/g)].map((x) => x[1]));
      const tuIps = [...t.matchAll(new RegExp(`set network interface tunnel units (tunnel\\.\\d+) ip ${IPV4}/(\\d+)`, "g"))];
      const peers = [...t.matchAll(new RegExp(`peer-address ip ${IPV4}`, "g"))].map((x) => x[1]).filter((ip) => !ip.startsWith("169.254."));
      const nbrs = [...t.matchAll(new RegExp(`protocol bgp peer-group \\S+ peer \\S+ peer-address ip ${IPV4}`, "g"))].map((x) => x[1]);
      gws.forEach((g, k) => {
        const e = (s) => g.replace(/[-.]/g, "\\$&") + s;
        const psk = grab(new RegExp(e(` authentication pre-shared-key key (\\S+)`))), pub = grab(new RegExp(e(` peer-address ip ${IPV4}`))) || peers[k];
        const ti = tuIps[k]; if (!ti || !pub) return;
        const cloud = nbrs[k] || intToIp(parseCidr(`${ti[2]}/${ti[3]}`).net + 1);
        tunnels.push({ publicIp: pub, inside: parseCidr(`${ti[2]}/${ti[3]}`).cidr, onpremInside: `${ti[2]}/${ti[3]}`, cloudInside: cloud, psk });
        cgwIp = cgwIp || grab(new RegExp(e(` local-address ip ${IPV4}`)));
      });
      asOn = +grab(/protocol bgp local-as (\d+)/) || null; asCloud = +grab(/peer-as (\d+)/) || null;
    } else {
      const krs = [...t.matchAll(new RegExp(`pre-shared-key address ${IPV4} key (\\S+)`, "g"))];
      const tus = [...t.matchAll(new RegExp(`interface Tunnel\\d+\\n((?:\\s+[^\\n]+\\n)+)`, "g"))];
      tus.forEach((x) => {
        const b = x[1], ip = b.match(new RegExp(`ip address ${IPV4} ${IPV4}`)), dst = grab(new RegExp(`tunnel destination ${IPV4}`), b);
        if (!ip || !dst) return;
        const len = maskToLen(ip[2]), net = parseCidr(`${ip[1]}/${len}`);
        const cloudIn = intToIp(net.net + 1) === ip[1] ? intToIp(net.net + 2) : intToIp(net.net + 1);
        tunnels.push({ publicIp: dst, inside: net.cidr, onpremInside: `${ip[1]}/${len}`, cloudInside: cloudIn, psk: (krs.find((k) => k[1] === dst) || [])[2] || "" });
      });
      cgwIp = grab(new RegExp(`local-address ${IPV4}`)) || grab(new RegExp(`tunnel source ${IPV4}`));
      asOn = +grab(/router bgp (\d+)/) || null; asCloud = +grab(/remote-as (\d+)/) || null;
    }
    if (!tunnels.length) throw new Error(`AWS ${fmt} configuration: no tunnels found.`);
    const variant = /Transit Gateway/i.test(t) || /tgw-[0-9a-f]/.test(t) ? "tgw" : "vgw";
    return { provider: "aws", variant, format: fmt, connectionId: connId, cgwIp, asOn, asCloud, tunnels, notes: weak };
  }
  // Applies a parsed import to a model (returns a new model). PSKs go in sides[1].tunnels[].psk, which exportModel strips.
  function applyCloudImport(m, imp) {
    const n = clone(m), on = n.sides[0];
    const cs = Object.assign(cloudSide(imp.provider, imp.variant), { localNets: (n.sides[1] && n.sides[1].vendor === "cloud" && n.sides[1].localNets) || ["10.100.0.0/16"] });
    cs.tunnels = imp.tunnels.map((t) => ({ publicIp: t.publicIp, inside: t.inside, ...(t.psk ? { psk: t.psk } : {}) }));
    cs.underlayIp = `${cs.tunnels[0].publicIp}/32`; cs.tunnelIp = cs.tunnels[0].inside;
    if (imp.connectionId) cs.connectionId = imp.connectionId;
    n.sides[1] = cs;
    if (imp.cgwIp) { const c = parseCidr(on.underlayIp); on.underlayIp = `${imp.cgwIp}/${c ? c.len : 32}`; }
    if (imp.asOn && imp.asCloud) { n.routing = { type: "bgp", bgp: Object.assign({}, n.routing.bgp, { asA: imp.asOn, asB: imp.asCloud }) }; }
    else n.routing = Object.assign({}, n.routing, { type: "static" });
    return n;
  }
  // The AWS CLI that moves an existing connection's tunnels onto the selected profile.
  function awsAlignCli(m) {
    const P = plan(m);
    const id = P.cs.connectionId || "<vpn-connection-id>";
    return P.tunnels.map((t) => `aws ec2 modify-vpn-tunnel-options --vpn-connection-id ${id} --vpn-tunnel-outside-ip-address ${t.publicIp} --tunnel-options '${JSON.stringify(awsTunnelOptions(P, t, {}, false))}'`).join("\n");
  }

  const CLOUD_DOWNLOADS = {
    aws: { supported: true, how: "VPN connection > Download configuration (Generic, Fortinet, Palo Alto Networks, Cisco and others); also aws ec2 get-vpn-connection-device-sample-configuration.", parsed: "Generic, FortiGate, PAN-OS, Cisco IOS" },
    azure: { supported: false, how: "Connection > Download configuration (Azure generates device scripts for a short list of device families) and Microsoft's sample device scripts on GitHub.", parsed: "no (scripts vary by device template; values are better copied from the gateway and connection)" },
    gcp: { supported: false, how: "Google Cloud publishes peer configuration templates per vendor (cloud.google.com/network-connectivity/docs/vpn/how-to/interop-guides) and the console's 'Download configuration' for HA VPN peer templates.", parsed: "no" },
    oci: { supported: false, how: "Site-to-Site VPN > CPE configuration helper produces vendor-specific CPE configs (and oci network ip-sec-connection get-cpe-device-config-content).", parsed: "no" },
    ibm: { supported: false, how: "No downloadable peer configuration; IBM documents per-vendor peer examples.", parsed: "no" },
    zscaler: { supported: false, how: "No downloadable configuration; Zscaler publishes per-vendor configuration guides.", parsed: "no" },
    prisma: { supported: false, how: "No downloadable peer configuration; Prisma Access shows the Service IP and BGP details under Status > Network Details.", parsed: "no" },
  };

  Object.assign(ITM, { PROVIDERS, cloudCrypto, plan, cloudPrecheck, renderCloud, isCloud, cloudSide, cloudAsn, cloudTunnelDefault, tfFmt, hcl, parseAwsConfig, applyCloudImport, awsAlignCli, awsFormat, CLOUD_DOWNLOADS });
  return ITM;
});
