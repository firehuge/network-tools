// Forcepoint NGFW (SMC) source parser: the "Export elements" XML (exported_data.xml inside the SMC export .zip,
// root <generic_import_export>). Inferred from Forcepoint SMC documentation and published export readers; there is
// no Forcepoint in the lab, and the NAT / VPN element layout is the least certain part. Model notes:
// - Interfaces belong to optional zones; rules have no zone columns. Zones in a Source / Destination cell restrict the
//   rule to that zone; otherwise the zones come from a route lookup on the rule's addresses (pre-NAT destination).
// - Access rules are ordered, first match; Jump rules call a sub-policy (inlined here), Continue rules only set
//   options for later rules (dropped).
// - NAT rules are ordered; static / dynamic source NAT and static destination NAT (with port). "$$ Interface ID N.ip"
//   aliases resolve to the interface address.
// - Policy-based VPNs become one route-based tunnel per satellite gateway (zone VPN); route-based tunnels use their
//   tunnel interface. Pre-shared keys are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";
// namespace import: the single-file build wraps xml.js as X
import * as X from "../core/xml.js";

const { parseXml, kids, kid } = X;

export const id = "forcepoint";
export const label = "Forcepoint NGFW (SMC exported_data.xml)";

export function detect(text) {
  return /<generic_import_export\b/.test(text) && /<(fw_policy|single_fw|fw_cluster|host|network)\b/.test(text);
}

const ENC = { aes128: "aes128", aes192: "aes192", aes256: "aes256", "aes-gcm-128": "aes128gcm", "aes-gcm-256": "aes256gcm", "aes-128": "aes128", "aes-256": "aes256", "3des": "3des", des: "des" };
const HASH = { md5: "md5", sha1: "sha1", "sha2-256": "sha256", "sha2-384": "sha384", "sha2-512": "sha512" };
// Forcepoint default services, used when the export references them without defining them
const BUILTIN_SVC = {
  HTTP: [["tcp", "80"]], HTTPS: [["tcp", "443"]], SSH: [["tcp", "22"]], Telnet: [["tcp", "23"]], FTP: [["tcp", "21"]], SMTP: [["tcp", "25"]], SMTPS: [["tcp", "465"]],
  POP3: [["tcp", "110"]], IMAP: [["tcp", "143"]], "DNS (UDP)": [["udp", "53"]], "DNS (TCP)": [["tcp", "53"]], "NTP (UDP)": [["udp", "123"]], "Syslog (UDP)": [["udp", "514"]],
  "SNMP (UDP)": [["udp", "161"]], LDAP: [["tcp", "389"]], LDAPS: [["tcp", "636"]], RDP: [["tcp", "3389"]], "MS-SQL": [["tcp", "1433"]], MySQL: [["tcp", "3306"]], TFTP: [["udp", "69"]],
  "IKE (UDP)": [["udp", "500"]], BGP: [["tcp", "179"]], "RADIUS (Authentication)": [["udp", "1812"]], "Microsoft-ds": [["tcp", "445"]], Kerberos: [["tcp", "88"], ["udp", "88"]],
};
const ANYV = new Set(["ANY", "Any", "any", "Any network", "ANY network", ""]);

export function parse(text) {
  const doc = parseXml(text); const root = kid(doc, "generic_import_export") || doc;
  const all = (tag) => kids(root, tag);
  const fwN = all("single_fw")[0] || all("fw_cluster")[0] || null;
  const hostname = fwN ? fwN.attrs.name : null;
  const ir = emptyIR({ vendor: "forcepoint", format: "smc-xml", version: root.attrs.build ? `SMC build ${root.attrs.build}` : null, hostname });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const VX = { forcepoint: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: null });
  if (hostname) ctx.system.push({ key: "hostname", value: hostname, vendorExt: VX });
  if (all("single_fw").length + all("fw_cluster").length > 1) finding("system", "engines", "export contains several engines: only the first is converted");
  if (fwN && fwN.tag === "fw_cluster") finding("interfaces", hostname, "firewall cluster: CVI addresses are used, node (NDI) addresses are not converted", "info");

  // ---------- interfaces ----------
  const zoneOf = new Map(); const nic = new Map(); // nicid -> interface name
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: VX, ...o });
  const addrOf = (n) => { const a = kid(n, "single_node_interface") || kid(n, "cluster_virtual_interface"); if (!a || !a.attrs.address) return null; const len = String(a.attrs.network_value || "").split("/")[1]; return `${a.attrs.address}/${len || 32}`; };
  const ifZone = (name, z, id) => { if (z) zoneOf.set(name, z); else { zoneOf.set(name, `Interface ${id}`); finding("zones", name, `interface without a zone: put in zone "Interface ${id}"`, "info"); } };
  for (const p of kids(fwN, "physical_interface")) {
    const id = p.attrs.interface_id; const name = `Interface ${id}`; nic.set(id, name);
    const ip = addrOf(p); const vl = kids(p, "vlan_interface");
    const m = /single_node_interface|cluster_virtual_interface/;
    const mgmt = p.children.some((c) => m.test(c.tag) && c.attrs.primary_mgt === "true");
    ctx.interfaces.push(mkIf({ name, kind: "physical", description: p.attrs.comment || "", ip, mtu: Number(p.attrs.mtu) && Number(p.attrs.mtu) !== 1500 ? Number(p.attrs.mtu) : null, allowaccess: mgmt ? ["https", "ssh", "ping"] : [] }));
    if (ip || !vl.length) ifZone(name, p.attrs.zone_ref, id);
    for (const v of vl) {
      const vid = v.attrs.vlan_id; const vname = `Interface ${vid}`; nic.set(vid, vname);
      ctx.interfaces.push(mkIf({ name: vname, kind: "vlan", vlanId: Number(String(vid).split(".")[1]), parent: name, ip: addrOf(v), description: v.attrs.comment || "" }));
      ifZone(vname, v.attrs.zone_ref, vid);
    }
    if (kids(p, "node_interface").length) finding("interfaces", name, "node dedicated (NDI) addresses not converted", "info");
  }
  for (const t of kids(fwN, "tunnel_interface")) {
    const id = t.attrs.interface_id; const name = `Tunnel ${id}`; nic.set(id, name);
    ctx.interfaces.push(mkIf({ name, kind: "tunnel", ip: addrOf(t), description: t.attrs.comment || "" }));
    zoneOf.set(name, t.attrs.zone_ref || "VPN");
  }
  for (const k of ["modem_interface", "wireless_interface", "adsl_interface", "switch_physical_interface"]) if (kids(fwN, k).length) finding("interfaces", k, `${k} entries are not converted`);
  const ifByName = (n) => ctx.interfaces.find((i) => i.name === n);
  const subnetOf = (it) => { const r = A.cidrRange(it.ip); return `${A.n2ip(r[0])}/${it.ip.split("/")[1]}`; };

  // ---------- addresses ----------
  const addrNames = new Set(); const grpNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: VX, ...a }); } return a.name; };
  for (const h of [...all("host"), ...all("router")]) {
    const ips = [kid(h, "mvia_address")?.attrs.address, ...kids(h, "secondary").map((s) => s.attrs.value)].filter(Boolean);
    if (!ips.length) { newAddr({ name: h.attrs.name, type: "unsupported", value: "", reason: "host without an IPv4 address" }); continue; }
    if (ips.length === 1) newAddr({ name: h.attrs.name, type: "ip-netmask", value: `${ips[0]}/32`, description: h.attrs.comment || "" });
    else { const mem = ips.map((ip) => newAddr({ name: `${h.attrs.name}_${ip}`, type: "ip-netmask", value: `${ip}/32`, description: `${h.attrs.name} address` })); grpNames.add(h.attrs.name); ctx.addressGroups.push({ name: h.attrs.name, members: mem, exclude: [], description: `${h.attrs.comment || ""}${h.attrs.comment ? " | " : ""}host with secondary addresses`, vendorExt: VX }); }
  }
  for (const n of all("network")) {
    if (n.attrs.ipv4_network) newAddr({ name: n.attrs.name, type: "ip-netmask", value: n.attrs.ipv4_network, description: n.attrs.comment || "" });
    else newAddr({ name: n.attrs.name, type: "unsupported", value: n.attrs.ipv6_network || "", reason: "IPv6 network (IPv6 is not converted)" });
  }
  for (const r of all("address_range")) newAddr({ name: r.attrs.name, type: "ip-range", value: r.attrs.ip_range, description: r.attrs.comment || "" });
  for (const d of all("domain_name")) {
    let v = d.attrs.name; let desc = d.attrs.comment || "";
    if (v.startsWith("*.")) { v = v.slice(2); desc = `${desc ? `${desc} | ` : ""}Forcepoint wildcard domain *.${v}: converted to ${v} (sub-domains not matched)`; finding("addresses", d.attrs.name, `wildcard domain converted to ${v}`); }
    newAddr({ name: d.attrs.name, type: "fqdn", value: v, description: desc });
  }
  for (const c of all("country")) newAddr({ name: c.attrs.name, type: "geo", value: c.attrs.country_code || c.attrs.name, description: c.attrs.comment || "" });
  for (const k of ["ip_list", "url_list_application", "zone_group", "alias"]) for (const o of all(k)) newAddr({ name: o.attrs.name, type: "unsupported", value: "", reason: `Forcepoint ${k} element` });
  for (const g of all("group")) { grpNames.add(g.attrs.name); ctx.addressGroups.push({ name: g.attrs.name, members: kids(g, "ne_list").map((m) => m.attrs.ref), exclude: [], description: g.attrs.comment || "", vendorExt: VX }); }
  for (const e of all("expression")) {
    const vals = kids(e, "expression_value").map((v) => v.attrs.ne_ref); const op = e.attrs.operator;
    if (op === "exclusion" && vals.length >= 2) { grpNames.add(e.attrs.name); ctx.addressGroups.push({ name: e.attrs.name, members: [vals[0]], exclude: vals.slice(1), description: `${e.attrs.comment || ""}${e.attrs.comment ? " | " : ""}Forcepoint expression (exclusion)`, vendorExt: VX }); }
    else if (op === "union") { grpNames.add(e.attrs.name); ctx.addressGroups.push({ name: e.attrs.name, members: vals, exclude: [], description: "Forcepoint expression (union)", vendorExt: VX }); }
    else newAddr({ name: e.attrs.name, type: "unsupported", value: "", reason: `Forcepoint expression (${op}) not converted` });
  }
  // aliases for interface addresses: "$$ Interface ID 1.ip" / ".net"
  const addrRef = (n) => {
    if (!n || ANYV.has(n)) return "any";
    if (addrNames.has(n) || grpNames.has(n)) return n;
    const m = /^\$\$ Interface ID (\S+)\.(ip|net)$/.exec(n);
    if (m && nic.has(m[1]) && ifByName(nic.get(m[1])).ip) { const it = ifByName(nic.get(m[1])); return newAddr({ name: `${it.name.replace(/ /g, "-")}-${m[2]}`, type: "ip-netmask", value: m[2] === "ip" ? `${it.ip.split("/")[0]}/32` : subnetOf(it), description: `Forcepoint alias ${n}` }); }
    finding("addresses", n, "referenced element not found in the export"); return newAddr({ name: n, type: "unsupported", value: "", reason: "element not in the export" });
  };

  // ---------- services ----------
  const svcNames = new Set(); const sgNames = new Set();
  const newSvc = (s) => { if (!svcNames.has(s.name)) { svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: VX, ...s }); } return s.name; };
  const rng = (a, b) => (!b || a === b ? String(a) : `${a}-${b}`);
  for (const p of ["tcp", "udp"]) for (const s of all(`service_${p}`)) {
    const a = s.attrs; newSvc({ name: a.name, protocol: "ports", [p]: [{ dst: a.min_dst_port ? rng(a.min_dst_port, a.max_dst_port) : "1-65535", src: a.min_src_port ? rng(a.min_src_port, a.max_src_port) : null }], description: a.comment || "" });
  }
  for (const s of all("service_ip")) newSvc({ name: s.attrs.name, protocol: "ip", ipProtocol: Number(s.attrs.protocol_number), description: s.attrs.comment || "" });
  for (const s of all("icmp_service")) newSvc({ name: s.attrs.name, protocol: "icmp", icmpType: s.attrs.icmp_type !== undefined ? Number(s.attrs.icmp_type) : null, icmpCode: s.attrs.icmp_code !== undefined ? Number(s.attrs.icmp_code) : null, description: s.attrs.comment || "" });
  const sgTags = ["tcp_service_group", "udp_service_group", "icmp_service_group", "ip_service_group", "service_group"];
  for (const t of sgTags) for (const g of all(t)) sgNames.add(g.attrs.name);
  const svcRef = (n) => {
    if (!n || ANYV.has(n)) return "any";
    if (svcNames.has(n) || sgNames.has(n)) return n;
    const b = BUILTIN_SVC[n]; if (b) { const o = { name: n, protocol: "ports", tcp: [], udp: [], sctp: [], description: "Forcepoint default service" }; for (const [pr, d] of b) o[pr].push({ dst: d, src: null }); return newSvc(o); }
    if (n === "Ping") return newSvc({ name: n, protocol: "icmp", icmpType: 8, icmpCode: null, description: "Forcepoint default service" });
    finding("services", n, "referenced service not in the export and not a known Forcepoint default"); return newSvc({ name: n, protocol: "unsupported", raw: n, reason: "unknown Forcepoint service" });
  };
  for (const t of sgTags) for (const g of all(t)) ctx.serviceGroups.push({ name: g.attrs.name, members: kids(g, "service_ref").map((m) => svcRef(m.attrs.ref)), description: g.attrs.comment || "", vendorExt: VX });
  for (const k of ["protocol", "application_situation", "url_situation"]) if (all(k).length) finding("services", k, `${k} elements not converted`, "info");

  // ---------- routes ----------
  const cidrsOf = (names) => { const sp = A.expand(ctx, names); if (!sp) return null; const out = []; for (const [s, e] of sp) { let a = s; while (a <= e) { let len = 32; while (len > 0) { const size = 2 ** (32 - (len - 1)); if (a % size !== 0 || a + size - 1 > e) break; len--; } out.push(`${A.n2ip(a)}/${len}`); a += 2 ** (32 - len); } } return out; };
  const rnode = all("routing_node").find((r) => r.attrs.name === hostname) || all("routing_node")[0];
  for (const il of kids(rnode, "interface_rn_level")) {
    const ifn = nic.get(il.attrs.nicid); if (!ifn) { finding("routes", il.attrs.nicid, "routing for an unknown interface"); continue; }
    for (const nl of kids(il, "network_rn_level")) for (const gl of kids(nl, "gateway_rn_level")) for (const d of kids(gl, "any_rn_level")) {
      const ref = d.attrs.ne_ref; const dests = ANYV.has(ref) ? ["0.0.0.0/0"] : cidrsOf([addrRef(ref)]) || [];
      if (!dests.length) finding("routes", ref, "route destination not resolvable");
      for (const dst of dests) ctx.routes.push({ name: dst === "0.0.0.0/0" ? `default-${ifn.replace(/ /g, "")}` : `${ref}${dests.length > 1 ? `-${dst}` : ""}`.replace(/ /g, "-"), vr: "default", destination: dst, gateway: gl.attrs.ipaddress || null, interface: ifn, distance: 1, priority: 0, blackhole: false, enabled: true, comment: gl.attrs.ne_ref ? `via ${gl.attrs.ne_ref}` : "", vendorExt: VX });
    }
  }
  for (const k of ["dynamic_routing", "bgp_profile", "ospfv2_area"]) if (all(k).length) finding("routes", k, "dynamic routing not converted");

  // ---------- VPN ----------
  const profiles = new Map(all("vpn_profile").map((p) => [p.attrs.name, p]));
  const ext = new Map(all("external_gateway").map((g) => [g.attrs.name, g]));
  const intGw = kids(fwN, "internal_gateway")[0] || null;
  const sites = (gw) => kids(gw, "vpn_site").flatMap((s) => kids(s, "site_element").map((e) => addrRef(e.attrs.ne_ref)));
  const wanIf = (ctx.routes.find((r) => r.destination === "0.0.0.0/0") || {}).interface || null;
  const localIf = (() => { const ep = kid(intGw, "internal_endpoint"); return ep && nic.get(ep.attrs.nicid) ? nic.get(ep.attrs.nicid) : wanIf; })();
  const vpnIfs = new Map(); // vpn name -> tunnel interface
  const prop = (p) => {
    const ike = kid(p, "ike_settings")?.attrs || {}, ips = kid(p, "ipsec_settings")?.attrs || {};
    const e1 = ENC[ike.encryption], h1 = HASH[ike.integrity] || "sha256", e2 = ENC[ips.encryption], h2 = HASH[ips.integrity];
    return { ver: p?.attrs.ike_version === "1" ? "1" : "2", p1: e1 ? `${e1}-${h1}` : `unsupported:${ike.encryption}`, dh: [ike.dh_group || "14"], life1: Number(ike.lifetime) || 86400,
      p2: e2 ? (/gcm/.test(e2) ? e2 : `${e2}-${h2 || "sha256"}`) : `unsupported:${ips.encryption}`, pfs: ips.pfs_dh_group ? [ips.pfs_dh_group] : [], life2: Number(ips.lifetime) || 3600 };
  };
  const gwPush = (name, peer, tif, pr, extra = {}) => {
    const ep = kid(peer, "external_endpoint");
    ctx.vpn.push({ kind: "ike-gateway", name, interface: localIf, localIp: null, remoteGw: ep ? ep.attrs.address : null, type: ep && ep.attrs.address ? "static" : "dynamic", ikeVersion: pr.ver, ikeVersionRaw: `ikev${pr.ver}`, mode: "main",
      proposals: [pr.p1], dhGroups: pr.dh, lifetime: pr.life1, localId: null, peerId: null, authmethod: "psk", hasPsk: true, natTraversal: "enable", dpd: "on-idle", passive: false, tunnelInterface: tif, profileName: null, vendorExt: { forcepoint: extra } });
  };
  for (const v of all("vpn")) {
    const pr = prop(profiles.get(v.attrs.vpn_profile_ref)); if (!profiles.has(v.attrs.vpn_profile_ref)) finding("vpn", v.attrs.name, `VPN profile ${v.attrs.vpn_profile_ref} not in the export: defaults assumed`);
    const nodes = kids(v, "gateway_tree_node"); const peers = nodes.map((n) => n.attrs.gateway_ref).filter((g) => ext.has(g));
    if (!nodes.some((n) => intGw && n.attrs.gateway_ref === intGw.attrs.name)) { finding("vpn", v.attrs.name, "this engine is not a gateway of the VPN: skipped", "info"); continue; }
    const L = intGw ? sites(intGw) : []; let k = 0;
    for (const g of peers) {
      const name = (peers.length > 1 ? `${v.attrs.name}-${g}` : v.attrs.name).replace(/ /g, "-").slice(0, 31); const tif = `vpn-${name}`.slice(0, 31);
      ctx.interfaces.push(mkIf({ name: tif, kind: "tunnel", description: `Forcepoint policy-based VPN ${v.attrs.name} to ${g}`, synthetic: true })); zoneOf.set(tif, "VPN"); vpnIfs.set(v.attrs.name, tif);
      gwPush(name, ext.get(g), tif, pr, { policyVpn: v.attrs.name });
      const R = sites(ext.get(g));
      const Lc = L.flatMap((x) => cidrsOf([x]) || []), Rc = R.flatMap((x) => cidrsOf([x]) || []);
      if (!Lc.length || !Rc.length) finding("vpn", name, "VPN sites missing: selectors 0.0.0.0/0");
      for (const l of Lc.length ? Lc : ["0.0.0.0/0"]) for (const r of Rc.length ? Rc : ["0.0.0.0/0"]) ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`.slice(0, 35), phase1: name, proposals: [pr.p2], pfs: pr.pfs.length > 0, dhGroups: pr.pfs, lifetime: pr.life2, local: l, remote: r, protocol: null, autoNegotiate: true, tunnel: tif, vendorExt: VX });
      for (const r of Rc) ctx.routes.push({ name: `vpn-${name}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote site of ${v.attrs.name}`, synthetic: true, vendorExt: VX });
    }
  }
  for (const t of all("rbvpn_tunnel")) {
    const a = kid(t, "tunnel_side_a")?.attrs || {}, b = kid(t, "tunnel_side_b")?.attrs || {};
    const mine = intGw && a.gateway_ref === intGw.attrs.name ? a : intGw && b.gateway_ref === intGw.attrs.name ? b : null; const other = mine === a ? b : a;
    if (!mine) { finding("vpn", t.attrs.name, "this engine is not an end of the tunnel: skipped", "info"); continue; }
    const tif = nic.get(mine.tunnel_interface_ref) || null; const name = t.attrs.name.replace(/ /g, "-").slice(0, 31);
    if (!tif) finding("vpn", name, "tunnel interface not found");
    const pr = prop(profiles.get(t.attrs.vpn_profile_ref)); const en = t.attrs.enabled !== "false";
    gwPush(name, ext.get(other.gateway_ref), tif, pr, { routeBased: true, enabled: en });
    ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-1`, phase1: name, proposals: [pr.p2], pfs: pr.pfs.length > 0, dhGroups: pr.pfs, lifetime: pr.life2, local: "0.0.0.0/0", remote: "0.0.0.0/0", protocol: null, autoNegotiate: en, tunnel: tif, vendorExt: VX });
  }
  for (const c of all("client_gateway")) ctx.vpn.push({ kind: "unsupported", name: c.attrs.name, reason: "Forcepoint mobile / client VPN gateway: rebuild with the target's remote access VPN", vendorExt: VX });

  // ---------- zones and route lookup ----------
  const zoneNames = [...new Set(zoneOf.values())];
  const declared = new Map(all("interface_zone").map((z) => [z.attrs.name, z.attrs.comment || ""]));
  for (const z of zoneNames) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k), intrazone: "deny", description: declared.get(z) || `Forcepoint zone ${z}`, mode: "layer3", vendorExt: VX });
  for (const [z] of declared) if (!zoneNames.includes(z)) finding("zones", z, "zone has no interfaces on this engine", "info");
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.map((i) => i.name), vendorExt: VX });
  const table = [];
  for (const it of ctx.interfaces) if (it.ip) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), ifn: it.name }); }
  for (const r of ctx.routes) if (!r.blackhole) { const c = A.cidrRange(r.destination); if (c) table.push({ r: c, len: Number(r.destination.split("/")[1]), ifn: r.interface }); }
  const lookup = (span) => { let best = null; for (const x of table) if (span[0] >= x.r[0] && span[1] <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? zoneOf.get(best.ifn) : null; };
  const zonesFor = (names) => { if (!names.length || names.includes("any")) return null; const sp = A.expand(ctx, names); if (!sp || !sp.length || A.isAny(sp)) return null; const out = new Set(); for (const s of sp) { const z = lookup(s); if (!z) return null; out.add(z); } return [...out]; };

  // ---------- rule cells ----------
  const cell = (mp, tag, ref) => { const c = kid(mp, tag); const out = { zones: [], addrs: [], users: [], any: true }; if (!c) return out; for (const r of kids(c, ref)) { const t = r.attrs.type || "", v = r.attrs.value; if (t === "any" || ANYV.has(v)) continue; out.any = false; if (t === "interface_zone" || t === "zone") out.zones.push(v); else if (/user/.test(t)) out.users.push(v); else out.addrs.push(addrRef(v)); } return out; };
  const svcCell = (mp) => { const c = kid(mp, "match_services"); const s = c ? kids(c, "match_service_ref").filter((r) => r.attrs.type !== "any" && !ANYV.has(r.attrs.value)).map((r) => svcRef(r.attrs.value)) : []; return s.length ? s : ["any"]; };
  const ruleCells = (r, inner) => { const n = kid(r, inner); const mp = kid(n, "match_part"); return { n, S: cell(mp, "match_sources", "match_source_ref"), D: cell(mp, "match_destinations", "match_destination_ref"), V: svcCell(mp) }; };

  // ---------- NAT ----------
  const dnats = []; let natN = 0;
  const fwp = all("fw_policy")[0]; if (all("fw_policy").length > 1) finding("securityPolicies", "fw_policy", "several firewall policies in the export: only the first is converted");
  const portOf = (svcName) => { const so = ctx.services.find((s) => s.name === svcName); if (!so || so.protocol !== "ports") return null; for (const p of ["tcp", "udp"]) if ((so[p] || []).length === 1 && /^\d+$/.test(so[p][0].dst) && !(so[p === "tcp" ? "udp" : "tcp"] || []).length) return { proto: p, port: Number(so[p][0].dst) }; return null; };
  for (const r of kids(kid(fwp, "nat_entry"), "rule_entry")) {
    if (kid(r, "comment_rule")) continue;
    const { n, S, D, V } = ruleCells(r, "nat_rule"); if (!n) continue;
    const name = r.attrs.name || `nat-${++natN}`; const notes = []; const enabled = r.attrs.is_disabled !== "true";
    const opt = kid(n, "option"); const ssn = kid(opt, "static_src_nat"), dsn = kid(opt, "dynamic_src_nat"), sdn = kid(opt, "static_dst_nat");
    const tv = (x) => kid(x, "translation_values")?.attrs || {};
    let snat = null, dnat = null;
    if (ssn) snat = { type: "static", address: addrRef(tv(ssn).ne_ref), bidirectional: false };
    if (dsn) { const ref = tv(dsn).ne_ref || ""; const m = /^\$\$ Interface ID (\S+)\.ip$/.exec(ref); snat = m && nic.has(m[1]) ? { type: "interface", interface: nic.get(m[1]), ip: null } : { type: "pool", addresses: [addrRef(ref)], pat: true, fallback: false }; }
    if (sdn) { const t = tv(sdn); dnat = { address: addrRef(t.ne_ref), port: t.port ? Number(t.port) : null }; }
    const srcs = S.addrs.length ? S.addrs : ["any"], dsts = D.addrs.length ? D.addrs : ["any"];
    if (S.users.length || D.users.length) notes.push("user match in NAT rule ignored");
    if (V.length > 1) notes.push(`several services (${V.join(", ")}): only ${V[0]} kept`);
    if (dnat) for (const d of dsts) if (d !== "any") { const pp = V[0] !== "any" ? portOf(V[0]) : null; dnats.push({ pre: d, real: dnat.address, prePort: pp ? pp.port : null }); }
    const from = S.zones.length ? S.zones : zonesFor(srcs) || ["any"];
    const to = D.zones.length ? D.zones : zonesFor(dsts) || ["any"];
    const toIf = snat && snat.type === "interface" ? snat.interface : null;
    ctx.natPolicies.push({ kind: "rule", name, enabled, description: [r.attrs.comment || "", ...notes].filter(Boolean).join(" | "), toInterface: toIf, service: V[0], natType: "ipv4", from, to, sources: srcs, destinations: dsts, snat, dnat, vendorExt: { forcepoint: { tag: r.attrs.tag } } });
    if (notes.length) finding("natPolicies", name, notes.join("; "));
  }

  // ---------- access rules ----------
  const same = (x, y) => { if (x === y) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [y]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };
  const LOG = { none: "disable", undefined: "disable" };
  const seen = new Set(); let ruleN = 0;
  const subs = new Map(all("sub_ipv4_fw_policy").map((s) => [s.attrs.name, s]));
  const emit = (r, parent) => {
    if (kid(r, "comment_rule")) return;
    const { n, S, D, V } = ruleCells(r, "access_rule"); if (!n) return;
    const act = kid(n, "action")?.attrs.type || "discard"; const tag = r.attrs.tag || "";
    let name = r.attrs.name || `rule-${tag.replace(/^@/, "") || ++ruleN}`; if (parent) name = r.attrs.name ? r.attrs.name : `${parent.name}-${tag.replace(/^@/, "")}`;
    const b = name; let q = 1; while (seen.has(name)) name = `${b}-${++q}`;
    const notes = []; let enabled = r.attrs.is_disabled !== "true" && (!parent || parent.enabled);
    if (act === "continue") { finding("securityPolicies", name, "Continue rule (sets options for later rules) not converted", "info"); return; }
    let srcs = S.addrs.length ? S.addrs : ["any"], dsts = D.addrs.length ? D.addrs : ["any"], svcs = V;
    let fromZ = S.zones, toZ = D.zones;
    if (parent) {
      // a sub-policy rule only sees traffic that matched the Jump rule: inherit the Jump rule's cells where this rule is any
      if (srcs[0] === "any") srcs = parent.srcs; else if (parent.srcs[0] !== "any") notes.push(`inside Jump rule ${parent.name} (source ${parent.srcs.join(",")}): the narrower match is not intersected`);
      if (dsts[0] === "any") dsts = parent.dsts; else if (parent.dsts[0] !== "any") notes.push(`inside Jump rule ${parent.name} (destination ${parent.dsts.join(",")}): not intersected`);
      if (svcs[0] === "any") svcs = parent.svcs;
      if (!fromZ.length) fromZ = parent.fromZ; if (!toZ.length) toZ = parent.toZ;
      notes.push(`from sub-policy ${parent.sub} (Jump rule ${parent.name})`);
    }
    if (act === "jump") {
      const sp = kid(kid(n, "action"), "jump_policy")?.attrs.ref; const sub = subs.get(sp);
      if (!sub) { finding("securityPolicies", name, `Jump to sub-policy ${sp} not in the export: rule dropped`); return; }
      const ctxJ = { name, enabled, srcs, dsts, svcs, fromZ, toZ, sub: sp };
      for (const sr of kids(kid(sub, "access_entry"), "rule_entry")) emit(sr, ctxJ);
      return;
    }
    seen.add(name);
    if (!fromZ.length) fromZ = zonesFor(srcs) || [];
    if (!toZ.length) {
      toZ = zonesFor(dsts) || [];
      if (dsts[0] !== "any" && dnats.some((d) => dsts.some((x) => same(x, d.pre)))) notes.push("destination is published by a NAT rule: zone of the pre-NAT destination");
    }
    const vpnA = kid(n, "vpn_action"); if (vpnA) { const vn = kid(vpnA, "vpn_ref")?.attrs.ref; const tif = vpnIfs.get(vn); if (tif && vpnA.attrs.type !== "forward") { if (!D.zones.length) toZ = ["VPN"]; notes.push(`VPN action ${vpnA.attrs.type} ${vn}: allowed into zone VPN`); } }
    const users = [...S.users, ...D.users]; if (users.length) { enabled = false; notes.push(`FCT-REVIEW: user match ${users.join(",")} not converted`); }
    for (const a of [...srcs, ...dsts]) { const o = ctx.addresses.find((x) => x.name === a); if (o && o.type === "unsupported") { enabled = false; notes.push(`FCT-REVIEW: ${a} is ${o.reason}`); } }
    for (const s of svcs) { const o = ctx.services.find((x) => x.name === s); if (o && (o.tcp || []).concat(o.udp || []).some((p) => p.src)) notes.push(`service ${s} has a source port match`); }
    const lvl = kid(kid(n, "option"), "log_policy")?.attrs.log_level;
    ctx.securityPolicies.push({ id: name, name, uuid: null, enabled, fromInterfaces: fromZ, toInterfaces: toZ, sources: srcs, destinations: dsts, sourceNegate: false, destinationNegate: false, serviceNegate: false, services: svcs,
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action: act === "allow" ? "accept" : "deny", sourceAction: act === "refuse" ? "reset-both" : act === "allow" ? "allow" : "drop", schedule: "always", users, fsso: [], internetService: false, internetServiceNames: [],
      log: LOG[lvl] || "all", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [r.attrs.comment || "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { forcepoint: { tag } } });
  };
  for (const r of kids(kid(fwp, "access_entry"), "rule_entry")) emit(r, null);
  if (fwp && fwp.attrs.template_ref) finding("securityPolicies", fwp.attrs.template_ref, `policy template ${fwp.attrs.template_ref} rules (not in the export) are not converted; check its default rules`, "info");
  if (!ctx.securityPolicies.length) finding("securityPolicies", "fw_policy", "no access rules found");
  return ir;
}
