// Pairwise interoperability model for every tunnel end the tool knows (on-prem vendors, Palo Alto management modes and
// cloud providers). Pure functions; used by tests/interop.test.mjs, tools/sim/run-sim.mjs and tools/testing-matrix.mjs.
// IKEv2 does not negotiate lifetimes (each end rekeys on its own timer), so lifetime findings are advice, not failures.
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
export const I = require("../src/core.js");

const ALL_ENC = ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"], CBC = ["aes-256-cbc", "aes-128-cbc"];
const INTEG = ["sha256", "sha384", "sha512"];
// Cloud facts (provider docs, a subset of ITM.PROVIDERS in src/cloud.js, checked by tests/cloud.test.mjs). Kept here on purpose so the
// matrix does not change when that module loads; update both together.
export const CLOUDS = {
  aws: { label: "AWS Site-to-Site VPN", ikeEnc: ALL_ENC, espEnc: ALL_ENC, ikeInteg: INTEG, espInteg: INTEG, dh: [14, 15, 16, 19, 20, 21], ikeLife: [900, 28800], espLife: [900, 3600], bgp: true, static: true, narrow: "one selector pair", id: "IPv4 address" },
  azure: { label: "Azure VPN Gateway", ikeEnc: ALL_ENC, espEnc: ALL_ENC, ikeInteg: ["sha256", "sha384"], espInteg: ["sha256"], dh: [14, 19, 20], ikeLife: [28800, 28800], espLife: [300, 172799], bgp: true, static: true, narrow: "UsePolicyBasedTrafficSelectors", id: "IPv4 address" },
  gcp: { label: "Google Cloud HA VPN", ikeEnc: ALL_ENC, espEnc: ALL_ENC, ikeInteg: INTEG, espInteg: ["sha256", "sha512"], dh: [14, 15, 16, 19, 20, 21], ikeLife: [36000, 36000], espLife: [10800, 10800], bgp: true, static: false, narrow: false, id: "IPv4 address" },
  oci: { label: "Oracle Cloud Site-to-Site VPN", ikeEnc: CBC, espEnc: ALL_ENC, ikeInteg: ["sha256", "sha384"], espInteg: ["sha256"], dh: [14, 19, 20], ikeLife: [28800, 28800], espLife: [3600, 3600], bgp: true, static: true, narrow: "encryption domain", id: "IPv4 address" },
  ibm: { label: "IBM Cloud VPC VPN gateway", ikeEnc: CBC, espEnc: ALL_ENC, ikeInteg: INTEG, espInteg: INTEG, dh: [14, 15, 16, 19, 20, 21], ikeLife: [1800, 86400], espLife: [1800, 86400], bgp: true, static: true, narrow: "policy-based gateway", id: "IPv4 address" },
  zscaler: { label: "Zscaler ZIA IPsec", ikeEnc: CBC, espEnc: ALL_ENC, espInteg: INTEG, dh: [14, 19, 20, 21], ikeInteg: ["sha256"], ikeLife: [86400, 86400], espLife: [28800, 28800], bgp: false, static: true, narrow: "policy-based (8 child SAs)", id: "UFQDN or IPv4 address (static IP)", note: "AES-GCM in phase 2 needs the Zscaler encryption subscription (NULL otherwise, which this tool never renders); SHA-384/512 in phase 1 only with DH 14." },
  prisma: { label: "Palo Alto Prisma Access", ikeEnc: CBC, espEnc: ALL_ENC, ikeInteg: INTEG, espInteg: INTEG, dh: [14, 19, 20], ikeLife: [180, 230400], espLife: [180, 28800], bgp: true, static: true, narrow: "proxy IDs", id: "IPv4 address / FQDN" },
};
const capOf = (k) => I.CAPS[I.DEFAULT_CAPS[k]];
const LIFE = { fortigate: [120, 172800], panos: [180, 235926000], ftd: [120, 2147483647], iosxe: [120, 86400], routeros: [60, 86400], vyos: [30, 86400], pfsense: [60, 86400] };
const BGP_NO = { "asa-policy": "a crypto-map ASA has no tunnel interface to peer on", "unifi-policy": "a policy-based UniFi tunnel has no VTI to peer on", "edgerouter-policy": "a policy-based EdgeOS tunnel has no VTI to peer on" };
// Tunnel ends. vendor = model vendor key; extra = side fields that select a variant.
export function ends() {
  const v = [["fortigate"], ["panos"], ["panorama"], ["scm"], ["ftd"], ["iosxe"], ["routeros"], ["vyos"], ["pfsense"], ["junos"], ["asa"], ["asa-policy", "asa", { policyBased: true }], ["checkpoint"], ["sophos"], ["sonicwall"], ["forcepoint"], ["barracuda"], ["unifi"], ["unifi-policy", "unifi", { policyBased: true }], ["edgerouter"], ["edgerouter-policy", "edgerouter", { policyBased: true }], ["bigip"]];
  const label = Object.fromEntries([["fortigate", "FortiGate"], ["panos", "PAN-OS (standalone)"], ["panorama", "PAN-OS via Panorama"], ["scm", "PAN-OS via Strata Cloud Manager"], ["ftd", "Cisco FTD"], ["iosxe", "Cisco IOS XE"], ["routeros", "MikroTik RouterOS"], ["vyos", "VyOS"], ["pfsense", "pfSense"],
    ["junos", "Juniper SRX"], ["asa", "Cisco ASA (VTI)"], ["asa-policy", "Cisco ASA (crypto map)"], ["checkpoint", "Check Point"], ["sophos", "Sophos Firewall"], ["sonicwall", "SonicWall"], ["forcepoint", "Forcepoint NGFW"], ["barracuda", "Barracuda CloudGen"], ["unifi", "UniFi Gateway"], ["unifi-policy", "UniFi Gateway (policy-based)"], ["edgerouter", "Ubiquiti EdgeRouter"], ["edgerouter-policy", "Ubiquiti EdgeRouter (policy-based)"], ["bigip", "F5 BIG-IP"]]);
  const out = v.map(([key, vendor, extra]) => {
    const vk = vendor || key, cap = capOf(vk === "panorama" || vk === "scm" ? "panos" : vk) || capOf(vk);
    const io = cap.interop || {};
    return { key, kind: "vendor", vendor: vk, extra: extra || {}, label: label[key], caps: I.DEFAULT_CAPS[vk], ikeEnc: cap.ikeEnc, espEnc: cap.espEnc, ikeInteg: cap.ikeInteg || INTEG, espInteg: cap.espInteg || INTEG, dh: cap.dh,
      ikeLife: io.ikeLife || LIFE[vk === "panorama" || vk === "scm" ? "panos" : vk] || [120, 86400], espLife: io.espLife || LIFE[vk === "panorama" || vk === "scm" ? "panos" : vk] || [120, 86400],
      bgp: !BGP_NO[key], bgpWhy: BGP_NO[key], static: true, narrow: (key === "asa-policy" || key === "unifi-policy" || key === "edgerouter-policy") ? "required" : ["panos", "panorama", "scm"].includes(key) ? "proxy IDs" : key === "ftd" ? "policy-based connection profile" : false, id: "IPv4 address", policyBased: key === "asa-policy" || key === "unifi-policy" || key === "edgerouter-policy" };
  });
  for (const [k, c] of Object.entries(CLOUDS)) {
    out.push({ key: k, kind: "cloud", label: c.label, ...c });
  }
  return out;
}
const PREF_IKE = { "best-practice": ["aes-256-gcm", "aes-256-cbc", "aes-128-gcm", "aes-128-cbc"], fips: ["aes-256-cbc", "aes-128-cbc"] };
const PREF_ESP = { "best-practice": ["aes-256-gcm", "aes-128-gcm", "aes-256-cbc", "aes-128-cbc"], fips: ["aes-256-gcm", "aes-256-cbc", "aes-128-gcm", "aes-128-cbc"] };
const PREF_DH = [20, 19, 21, 14, 15, 16];
const both = (a, b, k) => a[k].filter((x) => b[k].includes(x));
// Negotiate one profile between two ends: the suite both accept, closest to the profile.
export function negotiate(a, b, profile = "best-practice") {
  const P = I.PROFILES[profile];
  const issues = [], notes = [];
  const ikeEnc = PREF_IKE[profile].find((e) => a.ikeEnc.includes(e) && b.ikeEnc.includes(e));
  const espEnc = PREF_ESP[profile].find((e) => a.espEnc.includes(e) && b.espEnc.includes(e));
  const dhs = both(a, b, "dh"), dh = PREF_DH.find((g) => dhs.includes(g));
  if (!ikeEnc) issues.push("no common IKE encryption");
  if (!espEnc) issues.push("no common ESP encryption");
  if (!dh) issues.push("no common DH group");
  const ii = both(a, b, "ikeInteg"), ei = both(a, b, "espInteg");
  const ikeInteg = ii.includes(P.ike.integ) ? P.ike.integ : ii.includes("sha384") ? "sha384" : ii[0];
  const espInteg = espEnc && /gcm/.test(espEnc) ? "none" : (ei.includes("sha384") ? "sha384" : ei[0]);
  if (!ikeInteg) issues.push("no common IKE integrity / PRF");
  if (ikeEnc && ikeEnc !== P.ike.enc) notes.push(`IKE ${ikeEnc} (profile wants ${P.ike.enc})`);
  if (espEnc && espEnc !== P.esp.enc) notes.push(`ESP ${espEnc} (profile wants ${P.esp.enc})`);
  if (dh && dh !== P.ike.dh) notes.push(`DH ${dh} (profile wants ${P.ike.dh})`);
  // lifetimes: pick the profile value, clipped into the fixed / allowed range of either end
  const pick = (want, r1, r2) => { const lo = Math.max(r1[0], r2[0]), hi = Math.min(r1[1], r2[1]); return lo <= hi ? Math.min(Math.max(want, lo), hi) : null; };
  const ikeLife = pick(P.ike.life, a.ikeLife, b.ikeLife), espLife = pick(P.esp.life, a.espLife, b.espLife);
  if (ikeLife === null) notes.push(`IKE lifetime ranges do not overlap (${a.ikeLife} / ${b.ikeLife}); each end rekeys on its own timer`);
  else if (ikeLife !== P.ike.life) notes.push(`IKE lifetime ${ikeLife} s on both ends`);
  if (espLife === null) notes.push(`ESP lifetime ranges do not overlap (${a.espLife} / ${b.espLife}); each end rekeys on its own timer`);
  else if (espLife !== P.esp.life) notes.push(`ESP lifetime ${espLife} s on both ends`);
  // traffic selectors
  let ts = "0.0.0.0/0 <-> 0.0.0.0/0 (route-based)";
  if (a.policyBased || b.policyBased) {
    const other = a.policyBased ? b : a;
    if (a.policyBased && b.policyBased) ts = "protected networks, mirrored";
    else if (other.narrow) ts = `protected networks, mirrored (${other.label}: ${other.narrow})`;
    else issues.push(`policy-based peer needs narrowed selectors; the tool renders ${other.label} route-based only`);
  }
  // identity
  const id = [a.id, b.id].every((x) => /IPv4/.test(x)) ? "IPv4 address (ID_IPV4_ADDR) both ends" : "check IDs";
  for (const e of [a, b]) if (e.note) notes.push(e.note);
  if (profile === "fips") for (const e of [a, b]) if (e.caps && !Object.entries(I.CAPS).some(([k, c]) => c.vendor === (e.vendor === "panorama" || e.vendor === "scm" ? "panos" : e.vendor) && /fips/i.test(k + c.label))) notes.push(`${e.label}: no FIPS-mode capability table in the tool`);
  const ok = !issues.length;
  return { ok, issues, notes, ts, id, ike: ok ? { enc: ikeEnc, integ: ikeInteg, dh, life: ikeLife } : null, esp: ok ? { enc: espEnc, integ: espInteg, pfs: dh, life: espLife } : null };
}
const WHY = { gcp: { static: "HA VPN supports BGP routing only" }, zscaler: { bgp: "ZIA IPsec forwarding is static only (no BGP)" } };
export function routing(a, b) {
  const why = (rt) => { const e = !a[rt] ? a : b; return `${e.label}: ${(WHY[e.key] || {})[rt] || e.bgpWhy || "not available"}`; };
  return { static: a.static && b.static ? "yes" : `no (${why("static")})`, bgp: a.bgp && b.bgp ? "yes" : `no (${why("bgp")})` };
}
// strongSwan proposal strings for a negotiated suite (used by the netns simulation)
const SW_ENC = { "aes-256-gcm": "aes256gcm16", "aes-128-gcm": "aes128gcm16", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" };
const SW_DH = { 14: "modp2048", 15: "modp3072", 16: "modp4096", 19: "ecp256", 20: "ecp384", 21: "ecp521" };
export function swProposals(n) {
  const ike = /gcm/.test(n.ike.enc) ? `${SW_ENC[n.ike.enc]}-prf${n.ike.integ}-${SW_DH[n.ike.dh]}` : `${SW_ENC[n.ike.enc]}-${n.ike.integ}-${SW_DH[n.ike.dh]}`;
  const esp = /gcm/.test(n.esp.enc) ? `${SW_ENC[n.esp.enc]}-${SW_DH[n.esp.pfs]}` : `${SW_ENC[n.esp.enc]}-${n.esp.integ}-${SW_DH[n.esp.pfs]}`;
  return { ike, esp, ikeLife: n.ike.life, espLife: n.esp.life, key: `${ike}|${esp}|${n.ike.life}|${n.esp.life}` };
}
export function pairs() {
  const E = ends(), out = [];
  for (let x = 0; x < E.length; x++) for (let y = x; y < E.length; y++) {
    if (E[x].kind === "cloud" && E[y].kind === "cloud") continue;
    out.push([E[x], E[y]]);
  }
  return out;
}
