// Netgate pfSense (CE 2.6+ / Plus) source parser. Input is the config.xml backup (Diagnostics > Backup & Restore).
// Lab-checked against the pfSense CE 2.9.2 config.xml layout on the lab VM. Model notes:
// - Zones: each assigned interface (wan, lan, optN) becomes a zone named after its description (WAN, LAN, DMZ ...).
// - Filter rules are per interface, inbound, first match (quick): from = that interface's zone, to = zone of the
//   destination by route lookup. Interface network macros (lan, lanip, wanip, optN) become address objects.
//   Rules to "This Firewall" (self) are management access. Floating rules are not converted (finding).
// - pfSense filter rules match the translated address of port forwards (NAT before filter): such destinations are
//   rewritten to the pre-NAT address and port, the IR / PAN-OS convention.
// - Aliases: host / network -> address groups (nested aliases kept), port -> service groups, url / urltable -> not
//   converted. NAT: port forwards -> DNAT; outbound (manual / hybrid rules; automatic mode -> one interface SNAT per
//   internal subnet out of each gateway interface) and 1:1 -> static.
// - IPsec phase 1 / 2 -> IKE gateways and tunnels (VTI mode -> route-based, tunnel mode -> route-based per peer,
//   zone VPN). Pre-shared keys are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";
// namespace import: the single-file build wraps xml.js as X
import * as X from "../core/xml.js";

export const id = "pfsense";
export const label = "Netgate pfSense (config.xml)";

export function detect(text) { return /<pfsense>/.test(String(text).slice(0, 2000)); }

const ICMP = { echoreq: [8, null], echorep: [0, null], unreach: [3, null], timex: [11, null], any: [null, null] };
const IPPROTO = { gre: 47, esp: 50, ah: 51, ospf: 89, igmp: 2, pim: 103, carp: 112, ipv6: 41, sctp: 132 };
const HASH = { sha1: "sha1", sha256: "sha256", sha384: "sha384", sha512: "sha512", md5: "md5", hmac_sha1: "sha1", hmac_sha256: "sha256", hmac_sha384: "sha384", hmac_sha512: "sha512", hmac_md5: "md5", aesxcbc: "sha1" };

export function parse(text) {
  const root = X.at(X.parseXml(text), "pfsense") || X.parseXml(text);
  const T = (n, p) => X.txt(n, p);
  const sys = X.kid(root, "system");
  const ir = emptyIR({ vendor: "pfsense", format: "config-xml", version: T(root, "version"), hostname: T(sys, "hostname") });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const VX = { pfsense: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: null });
  const exists = (n, p) => !!X.at(n, p);

  // ---------- system ----------
  if (T(sys, "hostname")) ctx.system.push({ key: "hostname", value: T(sys, "hostname"), vendorExt: VX });
  const dns = X.kids(sys, "dnsserver").map((d) => d.text.trim()).filter(Boolean); if (dns.length) ctx.system.push({ key: "dns", servers: dns, domain: T(sys, "domain"), vendorExt: VX });
  if (T(sys, "timeservers")) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: T(sys, "timeservers").split(/\s+/), vendorExt: VX });
  if (T(sys, "timezone")) ctx.system.push({ key: "timezone", value: T(sys, "timezone"), vendorExt: VX });
  const wg = X.kid(sys, "webgui"); if (wg) ctx.management.push({ key: "webgui", value: `${T(wg, "protocol") || "https"}${T(wg, "port") ? ` port ${T(wg, "port")}` : ""}${exists(wg, "noantilockout") ? "" : ", LAN anti-lockout rule"}`, vendorExt: VX });
  if (exists(sys, "ssh/enable") || exists(sys, "enablesshd")) ctx.management.push({ key: "ssh", value: "enabled", vendorExt: VX });

  // ---------- interfaces ----------
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: VX, ...o });
  const vlans = new Map(X.kids(X.kid(root, "vlans"), "vlan").map((v) => [T(v, "vlanif") || `${T(v, "if")}.${T(v, "tag")}`, v]));
  const lagg = new Map(X.kids(X.kid(root, "laggs"), "lagg").map((l) => [T(l, "laggif"), l]));
  const ifKey = new Map(); // wan -> { name: vtnet0, zone: WAN }
  const zoneOf = new Map();
  for (const n of (X.kid(root, "interfaces") || { children: [] }).children) {
    const key = n.tag; const dev = T(n, "if"); if (!dev) continue; const zone = (T(n, "descr") || key.toUpperCase()).replace(/[^A-Za-z0-9_-]/g, "_");
    const v = vlans.get(dev); const lg = lagg.get(dev);
    const kind = v ? "vlan" : lg ? "aggregate" : /^(ipsec|ovpn|gre|gif|wg|tun)/.test(dev) ? "tunnel" : /^lo/.test(dev) ? "loopback" : /^bridge/.test(dev) ? "switch" : "physical";
    const ipa = T(n, "ipaddr"); const i = mkIf({ name: dev, kind, description: T(n, "descr") || key, alias: key, status: exists(n, "enable") ? "up" : "down", vlanId: v ? Number(T(v, "tag")) : null, parent: v ? T(v, "if") : null, members: lg ? (T(lg, "members") || "").split(",") : [], mtu: Number(T(n, "mtu")) && Number(T(n, "mtu")) !== 1500 ? Number(T(n, "mtu")) : null });
    if (ipa === "dhcp") i.mode = "dhcp"; else if (ipa === "pppoe") { i.mode = "pppoe"; finding("interfaces", dev, "PPPoE: set the target's PPPoE client by hand"); } else if (ipa && A.ip2n(ipa) !== null) i.ip = `${ipa}/${T(n, "subnet") || 32}`;
    if (kind === "tunnel" && !/^ipsec/.test(dev)) { i.unsupportedMode = `${dev.replace(/\d+$/, "")} interface`; finding("interfaces", dev, `${dev} (OpenVPN / GRE / gif / WireGuard) interface not converted`); }
    if (exists(n, "blockpriv") || exists(n, "blockbogons")) finding("interfaces", zone, `interface option ${exists(n, "blockpriv") ? "Block private networks" : ""}${exists(n, "blockbogons") ? " Block bogon networks" : ""}: add explicit deny rules on the target`, "info");
    if (!exists(n, "enable")) { finding("interfaces", dev, `interface ${key} is disabled`, "info"); }
    ctx.interfaces.push(i); ifKey.set(key, { name: dev, zone, i, gw: T(n, "gateway") || (ipa === "dhcp" || ipa === "pppoe" ? "dynamic" : null) }); zoneOf.set(dev, zone);
  }
  for (const [dev] of vlans) if (!ctx.interfaces.some((i) => i.name === dev)) { const v = vlans.get(dev); ctx.interfaces.push(mkIf({ name: dev, kind: "vlan", vlanId: Number(T(v, "tag")), parent: T(v, "if"), description: "unassigned VLAN" })); }
  for (const p of new Set(ctx.interfaces.filter((i) => i.kind === "vlan").map((i) => i.parent))) if (p && !ctx.interfaces.some((i) => i.name === p)) ctx.interfaces.push(mkIf({ name: p, kind: "physical", description: "VLAN parent" }));
  for (const v of X.kids(X.kid(root, "virtualip"), "vip")) {
    const k = ifKey.get(T(v, "interface")); const ip = `${T(v, "subnet")}/${T(v, "subnet_bits") || 32}`;
    if (!k) continue; if (T(v, "mode") === "carp") { finding("ha", ip, "CARP VIP: HA addresses are not converted; configure the target's HA"); ctx.ha.push({ key: "carp", value: ip, vendorExt: VX }); continue; }
    k.i.secondary.push({ ip, allowaccess: [] });
  }

  // ---------- gateways / routes ----------
  const gws = new Map(); const gw = X.kid(root, "gateways");
  for (const g of X.kids(gw, "gateway_item")) gws.set(T(g, "name"), { ip: T(g, "gateway"), key: T(g, "interface"), def: exists(g, "defaultgw") });
  for (const [key, k] of ifKey) if (k.i.mode === "dhcp" && !gws.has(`${key.toUpperCase()}_DHCP`)) gws.set(`${key.toUpperCase()}_DHCP`, { ip: "dynamic", key, def: false });
  const defName = T(gw, "defaultgw4") || [...gws].find(([, g]) => g.def)?.[0] || (ifKey.get("wan") ? (ifKey.get("wan").i.mode === "dhcp" ? "WAN_DHCP" : [...gws].find(([, g]) => g.key === "wan")?.[0]) : null);
  const route = (dst, gname, comment, enabled = true) => {
    if (gname === "Null4" || gname === "Null6") { ctx.routes.push({ name: `route-${dst}-blackhole`, vr: "default", destination: dst, gateway: null, interface: null, distance: 1, priority: 0, blackhole: true, enabled, comment, vendorExt: VX }); return; }
    const g = gws.get(gname); if (!g) { finding("routes", dst, `gateway ${gname} not found (gateway group?): not converted`); return; }
    const k = ifKey.get(g.key); ctx.routes.push({ name: dst === "0.0.0.0/0" ? "default" : `route-${dst}`, vr: "default", destination: dst, gateway: g.ip && g.ip !== "dynamic" ? g.ip : null, interface: k ? k.name : null, distance: 1, priority: 0, blackhole: false, enabled, comment, vendorExt: VX });
  };
  if (defName) route("0.0.0.0/0", defName, "default gateway");
  for (const r of X.kids(X.kid(root, "staticroutes"), "route")) { const net = T(r, "network"); if (!net || net.includes(":")) continue; if (/^[A-Za-z]/.test(net)) { finding("routes", net, "route to an alias network not converted"); continue; } route(net, T(r, "gateway"), T(r, "descr") || "", !exists(r, "disabled")); }
  if (X.kids(gw, "gateway_group").length) finding("routes", "gateway groups", "gateway groups (multi-WAN failover / load balance) are not converted");
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.map((i) => i.name), vendorExt: VX });
  const frr = X.at(root, "installedpackages/frrbgp") || X.at(root, "installedpackages/frrospfd"); if (frr) finding("dynamicRouting", "frr", "FRR dynamic routing (package) not converted");

  // ---------- aliases ----------
  const addrNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: VX, ...a }); } return a.name; };
  const aliases = new Map(X.kids(X.kid(root, "aliases"), "alias").map((a) => [T(a, "name"), a]));
  const lit = (v) => {
    if (/^\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+$/.test(v)) return newAddr({ name: `R-${v}`, type: "ip-range", value: v });
    if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) { const c = v.includes("/") ? v : `${v}/32`; const r = A.cidrRange(c); const norm = r ? `${A.n2ip(r[0])}/${c.split("/")[1]}` : c; if (norm === "0.0.0.0/0") return "any"; return newAddr({ name: norm.endsWith("/32") ? `H-${norm.slice(0, -3)}` : `N-${norm}`, type: "ip-netmask", value: norm }); }
    if (v.includes(":")) return newAddr({ name: `V6-${v}`, type: "unsupported", value: v, reason: "IPv6 address (IPv6 is not converted)" });
    return newAddr({ name: v, type: "fqdn", value: v });
  };
  const svcNames = new Set();
  const newSvc = (s) => { if (!svcNames.has(s.name)) { svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: VX, ...s }); } return s.name; };
  const portAliases = new Map();
  for (const [name, a] of aliases) {
    const type = T(a, "type"); const ents = (T(a, "address") || "").split(/\s+/).filter(Boolean);
    if (type === "host" || type === "network") ctx.addressGroups.push({ name, members: ents.map((e) => (aliases.has(e) ? e : lit(e))).filter((x) => x !== "any"), exclude: [], description: T(a, "descr") || "", vendorExt: VX });
    else if (type === "port") portAliases.set(name, ents);
    else { ctx.addresses.push({ name, type: "unsupported", value: (T(a, "url") || ents.join(" ")).slice(0, 200), reason: `${type} alias (downloaded table)`, description: T(a, "descr") || "", vendorExt: VX }); addrNames.add(name); finding("addresses", name, `${type} alias (URL table) not converted`); }
  }
  const flatPorts = (name, d = 0) => (portAliases.get(name) || []).flatMap((p) => (portAliases.has(p) && d < 8 ? flatPorts(p, d + 1) : [p.replace(":", "-")]));

  // ---------- interface macros ----------
  const macro = (n) => {
    if (n === "(self)" || n === "This Firewall") return { self: true };
    const ip = /^(.+)ip$/.exec(n); const k = ifKey.get(ip ? ip[1] : n);
    if (!k) return null; if (!k.i.ip) return { dyn: `${n} (${k.i.mode} address)` };
    return ip ? lit(k.i.ip.split("/")[0]) : lit(`${A.n2ip(A.cidrRange(k.i.ip)[0])}/${k.i.ip.split("/")[1]}`);
  };
  const side = (n, notes, dir) => {
    if (!n || exists(n, "any")) return { list: ["any"], neg: exists(n || { children: [] }, "not") };
    const neg = exists(n, "not"); const net = T(n, "network"); const ad = T(n, "address");
    if (net && /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(net)) return { list: [lit(net)], neg };
    if (net) { const m = macro(net); if (m && m.self) return { self: true, list: ["any"], neg }; if (m && m.dyn) { notes.push(`FCT-REVIEW: ${dir} ${m.dyn}`); return { list: ["any"], neg, bad: true }; } if (!m) { notes.push(`FCT-REVIEW: ${dir} network ${net} unknown`); return { list: ["any"], neg, bad: true }; } return { list: [m], neg }; }
    if (ad) return { list: [aliases.has(ad) ? ad : lit(ad)], neg };
    return { list: ["any"], neg };
  };
  const svcOf = (r, dstNode, srcNode) => {
    const proto = T(r, "protocol"); const dp = T(dstNode || { children: [] }, "port"); const sp = T(srcNode || { children: [] }, "port");
    if (!proto) return "any";
    const prs = proto === "tcp/udp" ? ["tcp", "udp"] : [proto];
    if (prs.every((p) => p === "tcp" || p === "udp")) {
      const d = dp ? (portAliases.has(dp) ? flatPorts(dp) : [dp.replace(":", "-")]) : null; const s = sp ? (portAliases.has(sp) ? flatPorts(sp) : [sp.replace(":", "-")]) : null;
      if (dp && portAliases.has(dp) && !sp) { const gn = `${dp}-${proto.replace("/", "_")}`; if (!ctx.serviceGroups.some((g) => g.name === gn)) ctx.serviceGroups.push({ name: gn, members: d.map((p) => newSvc({ name: `${proto.replace("/", "_")}-${p}`, protocol: "ports", tcp: prs.includes("tcp") ? [{ dst: p, src: null }] : [], udp: prs.includes("udp") ? [{ dst: p, src: null }] : [] })), description: `port alias ${dp} (${proto})`, vendorExt: VX }); return gn; }
      const name = `${proto.replace("/", "_")}-${d ? d.join("_") : "all"}${s ? `-src${s.join("_")}` : ""}`.slice(0, 63); const e = (d || ["1-65535"]).map((x) => ({ dst: x, src: s ? s.join(",") : null }));
      return newSvc({ name, protocol: "ports", tcp: prs.includes("tcp") ? e : [], udp: prs.includes("udp") ? e : [] });
    }
    if (proto === "icmp") { const types = (T(r, "icmptype") || "any").split(","); if (types.length > 1) return { bad: `several ICMP types ${types.join(",")}` }; const [t, c] = ICMP[types[0]] || [null, null]; return newSvc({ name: `icmp${t != null ? `-${t}` : ""}`, protocol: "icmp", icmpType: t, icmpCode: c }); }
    const num = IPPROTO[proto]; if (num == null) return { bad: `protocol ${proto}` };
    return newSvc({ name: `proto-${proto}`, protocol: "ip", ipProtocol: num });
  };

  // ---------- IPsec ----------
  const ipsec = X.kid(root, "ipsec"); const p1s = X.kids(ipsec, "phase1"); const p2s = X.kids(ipsec, "phase2");
  for (const p1 of p1s) {
    if (exists(p1, "disabled")) { finding("vpn", T(p1, "descr") || T(p1, "ikeid"), "disabled phase 1 not converted", "info"); continue; }
    if (exists(p1, "mobile")) { ctx.vpn.push({ kind: "unsupported", name: T(p1, "descr") || "mobile", reason: "mobile client (remote access) IPsec: rebuild with the target's remote access VPN", vendorExt: VX }); continue; }
    const id = T(p1, "ikeid"); const name = (T(p1, "descr") || `p1-${id}`).replace(/[^A-Za-z0-9_.-]/g, "_");
    const it = X.at(p1, "encryption/item"); const ea = X.at(it, "encryption-algorithm"); const en = T(ea, "name") || "aes"; const kl = T(ea, "keylen") || "128";
    const enc = en === "aes" ? `aes${kl}` : en === "aes128gcm" ? "aes128gcm" : en === "aes256gcm" ? "aes256gcm" : /gcm/.test(en) ? `aes${kl === "128" ? "128" : "256"}gcm` : en === "3des" ? "3des" : `unsupported:${en}`;
    const vtis = p2s.filter((p) => T(p, "ikeid") === id && T(p, "mode") === "vti" && !exists(p, "disabled"));
    let tif = null; if (vtis.length) tif = `ipsec${T(vtis[0], "reqid") || id}`; else tif = `ipsec-${name}`.slice(0, 15);
    let ti = ctx.interfaces.find((i) => i.name === tif); if (!ti) { ti = mkIf({ name: tif, kind: "tunnel", description: vtis.length ? `pfSense VTI of ${name}` : `pfSense policy-based phase 1 ${name}`, synthetic: !vtis.length }); ctx.interfaces.push(ti); }
    if (!zoneOf.has(tif)) zoneOf.set(tif, "VPN");
    const k = ifKey.get(T(p1, "interface"));
    ctx.vpn.push({ kind: "ike-gateway", name, interface: k ? k.name : null, localIp: null, remoteGw: T(p1, "remote-gateway"), type: /^\d/.test(T(p1, "remote-gateway") || "") ? "static" : "dynamic", ikeVersion: T(p1, "iketype") === "ikev2" ? "2" : "1", ikeVersionRaw: T(p1, "iketype") || "ikev1", mode: T(p1, "mode") === "aggressive" ? "aggressive" : "main",
      proposals: [/gcm/.test(enc) ? `${enc}-${HASH[T(it, "hash-algorithm")] || "sha256"}` : `${enc}-${HASH[T(it, "hash-algorithm")] || "sha1"}`], dhGroups: [T(it, "dhgroup") || "14"], lifetime: Number(T(p1, "lifetime")) || 28800, localId: null, peerId: null, authmethod: /pre_shared_key|psk/i.test(T(p1, "authentication_method") || "pre_shared_key") ? "psk" : "signature", hasPsk: true, natTraversal: T(p1, "nat_traversal") === "off" ? "disable" : "enable", dpd: exists(p1, "dpd_delay") ? "on-idle" : "disable", passive: T(p1, "startaction") === "none", tunnelInterface: tif, profileName: null, vendorExt: VX });
    let n = 0;
    for (const p2 of p2s.filter((p) => T(p, "ikeid") === id)) {
      if (exists(p2, "disabled")) continue;
      const sel = (node) => { const t = T(node, "type"); if (t === "network") return `${T(node, "address")}/${T(node, "netbits")}`; if (t === "address") return `${T(node, "address")}/32`; const m = ifKey.get(t); return m && m.i.ip ? `${A.n2ip(A.cidrRange(m.i.ip)[0])}/${m.i.ip.split("/")[1]}` : "0.0.0.0/0"; };
      const vti = T(p2, "mode") === "vti";
      const e2 = X.at(p2, "encryption-algorithm-option"); const e2n = T(e2, "name") || "aes"; const e2k = T(e2, "keylen") || "128"; const h2 = T(p2, "hash-algorithm-option");
      const enc2 = e2n === "aes" ? `aes${e2k}` : /gcm/.test(e2n) ? (e2n === "aes256gcm" || e2k === "256" ? "aes256gcm" : "aes128gcm") : e2n === "3des" ? "3des" : `unsupported:${e2n}`;
      const pfs = T(p2, "pfsgroup") && T(p2, "pfsgroup") !== "0" ? [T(p2, "pfsgroup")] : [];
      const local = vti ? "0.0.0.0/0" : sel(X.kid(p2, "localid")); const remote = vti ? "0.0.0.0/0" : sel(X.kid(p2, "remoteid"));
      ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++n}`, phase1: name, proposals: [/gcm/.test(enc2) ? enc2 : `${enc2}-${HASH[h2] || "sha1"}`], pfs: pfs.length > 0, dhGroups: pfs, lifetime: Number(T(p2, "lifetime")) || 3600, local, remote, protocol: null, autoNegotiate: true, tunnel: tif, vendorExt: VX });
      if (vti) { const l = X.kid(p2, "localid"); if (T(l, "address") && !ti.ip) ti.ip = `${T(l, "address")}/${T(l, "netbits") || 30}`; }
      else if (remote !== "0.0.0.0/0" && !ctx.routes.some((r) => r.destination === remote && r.interface === tif)) ctx.routes.push({ name: `vpn-${name}-${remote}`, vr: "default", destination: remote, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote network of ${name}`, synthetic: true, vendorExt: VX });
    }
  }
  if (ctx.vpn.some((v) => v.kind === "ike-gateway")) finding("vpn", "ipsec", "IPsec phase 1 / 2 become route-based tunnels in zone VPN; filter rules on the IPsec tab become rules from zone VPN", "info");

  // ---------- route lookup ----------
  const zonesFor = (names) => {
    const r = A.expand(ctx, names); if (!r || A.isAny(r)) return null; const z = new Set();
    for (const [s, e] of r) {
      let best = null, bl = -1;
      for (const i of ctx.interfaces) for (const ip of [i.ip, ...i.secondary.map((x) => x.ip)].filter(Boolean)) { const c = A.cidrRange(ip); const pl = Number(ip.split("/")[1]); if (c && s >= c[0] && e <= c[1] && pl > bl) { best = i.name; bl = pl; } }
      for (const rt of ctx.routes) { if (!rt.interface) continue; const c = A.cidrRange(rt.destination); const pl = Number(rt.destination.split("/")[1]); if (c && s >= c[0] && e <= c[1] && pl > bl) { best = rt.interface; bl = pl; } }
      if (!best || !zoneOf.has(best)) return null; z.add(zoneOf.get(best));
    }
    return [...z];
  };

  // ---------- NAT ----------
  const nat = X.kid(root, "nat"); let nn = 0;
  const natName = (d, pre) => { const b = (d || "").replace(/[^A-Za-z0-9 _.-]/g, "").trim().replace(/\s+/g, "-").slice(0, 50) || `${pre}-${++nn}`; let n = b; let k = 2; while (ctx.natPolicies.some((x) => x.name === n)) n = `${b}-${k++}`; return n; };
  for (const r of X.kids(nat, "rule")) {
    const notes = []; const k = ifKey.get(T(r, "interface")); const dn = X.kid(r, "destination"); const sn = X.kid(r, "source");
    const D = side(dn, notes, "destination"); const S = side(sn, notes, "source"); const sv = svcOf(r, dn, sn);
    if (sv && sv.bad) notes.push(`FCT-REVIEW: ${sv.bad}`);
    const tgt = T(r, "target"); const lp = T(r, "local-port");
    const name = natName(T(r, "descr"), "rdr");
    const dnat = tgt ? { address: aliases.has(tgt) ? tgt : lit(tgt), port: lp && /^\d+$/.test(lp) ? Number(lp) : null } : null;
    if (lp && !/^\d+$/.test(lp)) notes.push(`local port ${lp} (range / alias) not converted`);
    if (exists(r, "nordr")) { finding("natPolicies", name, "no-RDR rule not converted", "info"); continue; }
    ctx.natPolicies.push({ kind: "rule", name, enabled: !exists(r, "disabled") && !(sv && sv.bad) && !D.bad, description: [T(r, "descr") || "", ...notes].filter(Boolean).join(" | "), toInterface: null, service: sv && !sv.bad ? sv : "any", natType: "ipv4", from: k ? [k.zone] : ["any"], to: k ? [k.zone] : zonesFor(D.list) || ["any"], sources: S.list, destinations: D.list, snat: null, dnat, vendorExt: { pfsense: { type: "port-forward" } } });
  }
  const ob = X.kid(nat, "outbound"); const mode = T(ob, "mode") || "automatic";
  if (mode !== "disabled") {
    if (mode === "advanced" || mode === "hybrid") for (const r of X.kids(ob, "rule")) {
      const notes = []; const k = ifKey.get(T(r, "interface")); const sn = X.kid(r, "source"); const dn = X.kid(r, "destination");
      const S = side(sn, notes, "source"); const D = side(dn, notes, "destination"); const name = natName(T(r, "descr"), "snat");
      if (exists(r, "nonat")) { finding("natPolicies", name, "do-not-NAT outbound rule not converted: check the order on the target", "info"); continue; }
      const tgt = T(r, "target") === "other-subnet" ? `${T(r, "targetip")}/${T(r, "targetip_subnet")}` : T(r, "target");
      const snat = !tgt ? { type: "interface", interface: k ? k.name : null, ip: null } : { type: "pool", addresses: [aliases.has(tgt) ? tgt : lit(tgt)], pat: !exists(r, "staticnatport"), fallback: false };
      ctx.natPolicies.push({ kind: "rule", name, enabled: !exists(r, "disabled"), description: [T(r, "descr") || "", ...notes].filter(Boolean).join(" | "), toInterface: k ? k.name : null, service: svcOf(r, dn, sn), natType: "ipv4", from: zonesFor(S.list) || ["any"], to: k ? [k.zone] : ["any"], sources: S.list, destinations: D.list, snat, dnat: null, vendorExt: { pfsense: { type: "outbound" } } });
    }
    if (mode === "automatic" || mode === "hybrid") {
      const outs = [...ifKey.values()].filter((k) => k.gw && k.i.status === "up");
      const ins = [...ifKey.values()].filter((k) => !outs.includes(k) && k.i.ip && k.i.kind !== "tunnel");
      for (const o of outs) for (const i of ins) { const net = lit(`${A.n2ip(A.cidrRange(i.i.ip)[0])}/${i.i.ip.split("/")[1]}`); ctx.natPolicies.push({ kind: "rule", name: natName(`auto-${i.zone}-${o.zone}`, "auto"), enabled: true, description: `pfSense automatic outbound NAT (${mode})`, toInterface: o.name, service: "any", natType: "ipv4", from: [i.zone], to: [o.zone], sources: [net], destinations: ["any"], snat: { type: "interface", interface: o.name, ip: null }, dnat: null, vendorExt: { pfsense: { type: "automatic" } } }); }
      finding("natPolicies", "outbound", `outbound NAT mode ${mode}: automatic rules were generated for each internal subnet out of each gateway interface`, "info");
    }
  }
  for (const r of X.kids(nat, "onetoone")) {
    const k = ifKey.get(T(r, "interface")); const ext = T(r, "external"); const notes = []; const S = side(X.kid(r, "source"), notes, "source"); if (!ext) continue;
    const name = natName(T(r, "descr"), "1to1"); const pub = lit(ext);
    ctx.natPolicies.push({ kind: "rule", name, enabled: !exists(r, "disabled"), description: [T(r, "descr") || "", "1:1 NAT (both directions)", ...notes].join(" | "), toInterface: k ? k.name : null, service: "any", natType: "ipv4", from: zonesFor(S.list) || ["any"], to: k ? [k.zone] : ["any"], sources: S.list, destinations: ["any"], snat: { type: "static", address: pub, bidirectional: true }, dnat: null, vendorExt: { pfsense: { type: "1:1" } } });
  }

  // ---------- filter rules ----------
  const used = new Set(); let fn = 0;
  for (const r of X.kids(X.kid(root, "filter"), "rule")) {
    const notes = []; let enabled = !exists(r, "disabled"); const type = T(r, "type") || "pass";
    const desc = T(r, "descr") || "";
    if (T(r, "ipprotocol") === "inet6") { finding("securityPolicies", desc || `rule ${T(r, "tracker")}`, "IPv6 rule not converted", "info"); continue; }
    if (T(r, "floating") === "yes") { finding("securityPolicies", desc || `floating ${T(r, "tracker")}`, "floating rule not converted (applies to several interfaces / directions): rebuild on the target"); continue; }
    const ifs = (T(r, "interface") || "").split(","); const key = ifs[0];
    const k = key === "enc0" || key === "ipsec" ? { zone: "VPN", name: "enc0" } : ifKey.get(key);
    if (!k) { finding("securityPolicies", desc || `rule ${T(r, "tracker")}`, `interface ${key} not assigned: not converted`); continue; }
    if (T(r, "ipprotocol") === "inet46") notes.push("IPv4+IPv6 rule: IPv4 part only");
    const dn = X.kid(r, "destination"), sn = X.kid(r, "source");
    const S = side(sn, notes, "source"), D = side(dn, notes, "destination");
    if (D.self) { ctx.management.push({ key: "rule-to-firewall", value: `${type} on ${k.zone}: ${desc}`.trim(), vendorExt: VX }); continue; }
    if (S.bad || D.bad) enabled = false;
    const sv = svcOf(r, dn, sn); if (sv && sv.bad) { notes.push(`FCT-REVIEW: ${sv.bad}`); enabled = false; }
    for (const kk of ["gateway", "sched", "tag", "tagged", "max", "max-src-nodes", "dnpipe", "pdnpipe", "ackqueue", "defaultqueue", "os"]) { const v = T(r, kk); if (v) { if (kk === "sched") { notes.push(`FCT-REVIEW: schedule ${v} not converted`); enabled = false; } else if (kk === "gateway") notes.push(`policy route via ${v} not converted`); else notes.push(`${kk}=${v} not converted`); } }
    if (exists(r, "statetype") && !/keep state/.test(T(r, "statetype"))) notes.push(`state type ${T(r, "statetype")} ignored`);
    const to = (!D.neg && zonesFor(D.list)) || ["any"];
    let base = desc.replace(/[^A-Za-z0-9 _.-]/g, "").trim().replace(/\s+/g, "-").slice(0, 50) || `${k.zone}-${++fn}`; let name = base; let n = 2; while (used.has(name)) name = `${base}-${n++}`; used.add(name);
    if (ifs.length > 1) notes.push(`interface group ${ifs.join(",")}: first interface used`);
    ctx.securityPolicies.push({ id: name, name, uuid: T(r, "tracker"), enabled, fromInterfaces: [k.zone], toInterfaces: to, sources: S.list, destinations: D.list, sourceNegate: S.neg, destinationNegate: D.neg, serviceNegate: false, services: [sv && !sv.bad ? sv : "any"],
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action: type === "pass" ? "accept" : "deny", sourceAction: type === "reject" ? "reset-both" : type === "block" ? "drop" : "allow", schedule: "always", users: [], fsso: [], internetService: false, internetServiceNames: [],
      log: exists(r, "log") ? "all" : "disable", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [desc, ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { pfsense: { interface: key, tracker: T(r, "tracker") } } });
  }
  // filter rules see the translated address of port forwards
  const same = (x, y) => { if (x === y) return true; const p = A.expand(ctx, [x]), q = A.expand(ctx, [y]); return !!p && !!q && A.covers(p, q) && A.covers(q, p); };
  for (const p of ctx.securityPolicies) {
    if (p.destinations.includes("any")) continue;
    for (const d of ctx.natPolicies.filter((x) => x.dnat && x.enabled)) {
      if (!(d.from.includes("any") || p.fromInterfaces.some((z) => d.from.includes(z)))) continue;
      if (p.destinations.some((x) => same(x, d.dnat.address))) {
        p.destinations = p.destinations.map((x) => (same(x, d.dnat.address) ? d.destinations[0] : x)); p.comment = [p.comment, `destination ${d.dnat.address} -> pre-NAT ${d.destinations[0]} (pfSense rules match the translated address)`].filter(Boolean).join(" | ");
        if (d.dnat.port && d.service !== "any") p.services = p.services.map((sv) => { const o = ctx.services.find((x) => x.name === sv); return o && o.protocol === "ports" && [...o.tcp, ...o.udp].length === 1 && [...o.tcp, ...o.udp][0].dst === String(d.dnat.port) ? d.service : sv; });
      } else if (p.destinations.some((x) => { const g = A.expand(ctx, [x]), t = A.expand(ctx, [d.dnat.address]); return g && t && A.covers(g, t); })) p.comment = [p.comment, `FCT-REVIEW: destination contains port-forward target ${d.dnat.address} (pre-NAT ${d.destinations[0]})`].filter(Boolean).join(" | ");
    }
  }
  finding("securityPolicies", "default", "pfSense blocks everything not passed (default deny); the targets' default deny keeps that", "info");

  // ---------- zones / logging ----------
  for (const z of new Set(zoneOf.values())) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([kk]) => kk), intrazone: "allow", description: z === "VPN" ? "FCT: IPsec tunnels" : `pfSense interface ${z}`, mode: "layer3", vendorExt: VX });
  const sl = X.kid(root, "syslog"); if (sl && exists(sl, "enable")) for (const t of ["remoteserver", "remoteserver2", "remoteserver3"]) { const v = T(sl, t); if (v) { const [h, p] = v.split(":"); ctx.logging.push({ key: "syslog", server: h, port: Number(p) || 514, mode: "udp", facility: null, vendorExt: VX }); } }
  if (X.at(root, "openvpn/openvpn-server")) finding("vpn", "openvpn", "OpenVPN servers / clients are not converted");
  if (X.at(root, "installedpackages/haproxy") || X.at(root, "installedpackages/squid") || X.at(root, "installedpackages/suricata") || X.at(root, "installedpackages/snortglobal")) finding("profiles", "packages", "packages (HAProxy, Squid, Suricata / Snort, pfBlockerNG ...) are not converted");
  if (exists(root, "hasync")) { ctx.ha.push({ key: "hasync", value: "XMLRPC / pfsync", vendorExt: VX }); finding("ha", "hasync", "HA sync (CARP / pfsync / XMLRPC) not converted"); }
  return ir;
}
