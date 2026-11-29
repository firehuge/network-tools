// Barracuda CloudGen Firewall (CGF 8.x / 9.x) source parser. Input is the FCT bundle written by
// tools/barracuda-export.sh: the forwarding-firewall objects and rules from the REST API (v1, expanded), the box
// addresses and routes from `ip -j addr` / `ip -j route` on the box shell, and an optional FCT-shaped `vpn` list.
// Inferred from Barracuda documentation and Barracuda's published REST automation; there is no Barracuda in the lab.
// Model notes:
// - There are no zones: each interface becomes a zone named after it; rule zones come from a route lookup.
// - Rules are ordered, first match. NAT lives in the rule: Pass + connection object (Dynamic NAT = egress interface
//   address, custom connection = translated source IP, No SNAT / Original Source IP = none), Dst NAT (targets, port),
//   Map (1:1 network, not converted). Bidirectional rules get a mirrored rule. Cascade rule lists are inlined.
// - "Internet" (any minus private ranges) becomes any towards / from the default-route interface.
// - Shared secrets are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "barracuda";
export const label = "Barracuda CloudGen Firewall (FCT bundle)";

export function detect(text) {
  const t = String(text).trimStart(); if (!t.startsWith("{")) return false;
  try { const j = JSON.parse(t); return j.fct_bundle === "barracuda-cgf" || !!(j.firewall && j.firewall.objects && Array.isArray(j.firewall.rules)); } catch { return false; }
}

const ENC = { AES128: "aes128", AES192: "aes192", AES256: "aes256", "AES128-GCM": "aes128gcm", "AES256-GCM": "aes256gcm", "3DES": "3des", DES: "des" };
const HASH = { MD5: "md5", SHA1: "sha1", SHA256: "sha256", SHA384: "sha384", SHA512: "sha512" };
const IPPROTO = { ICMP: 1, IGMP: 2, GRE: 47, ESP: 50, AH: 51, OSPF: 89, PIM: 103, VRRP: 112, SCTP: 132 };
const BUILTIN_SVC = {
  HTTP: [["tcp", "80"]], HTTPS: [["tcp", "443"]], "HTTP+S": [["tcp", "80"], ["tcp", "443"]], SSH: [["tcp", "22"]], Telnet: [["tcp", "23"]], FTP: [["tcp", "21"]],
  SMTP: [["tcp", "25"]], POP3: [["tcp", "110"]], IMAP: [["tcp", "143"]], DNS: [["udp", "53"], ["tcp", "53"]], NTP: [["udp", "123"]], SNMP: [["udp", "161"]],
  LDAP: [["tcp", "389"]], LDAPS: [["tcp", "636"]], RDP: [["tcp", "3389"]], "MS-SQL": [["tcp", "1433"]], Syslog: [["udp", "514"]], TFTP: [["udp", "69"]], BGP: [["tcp", "179"]],
};
const COUNTRY = { "north korea": "KP", russia: "RU", china: "CN", iran: "IR", "united states": "US", germany: "DE", austria: "AT", "united kingdom": "GB", france: "FR", brazil: "BR", india: "IN" };
const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

export function parse(text) {
  const j = JSON.parse(text); const box = j.box || {}; const fw = j.firewall || {}; const ob = fw.objects || {};
  const ir = emptyIR({ vendor: "barracuda", format: "fct-bundle", version: box.firmware || null, hostname: box.hostname || null });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const X = { barracuda: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: null });
  if (box.hostname) ctx.system.push({ key: "hostname", value: box.hostname, vendorExt: X });

  // ---------- interfaces / zones / routes ----------
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X, ...o });
  const zoneOf = new Map();
  for (const a of box.addresses || []) {
    const n = a.ifname; if (!n || n === "lo" || /^(tap|tun|dummy|bond_\d+\.?|ha)/.test(n)) continue;
    const v4 = (a.addr_info || []).filter((x) => x.family === "inet");
    const prim = v4.find((x) => !/:/.test(x.label || "")) || v4[0];
    const vm = /^(.+)\.(\d+)$/.exec(n);
    const kind = /^tvpn|^tina/.test(n) ? "tunnel" : vm ? "vlan" : "physical";
    ctx.interfaces.push(mkIf({ name: n, kind, ip: prim ? `${prim.local}/${prim.prefixlen}` : null, secondary: v4.filter((x) => x !== prim).map((x) => ({ ip: `${x.local}/${x.prefixlen}`, allowaccess: [] })), vlanId: vm ? Number(vm[2]) : null, parent: vm ? a.link || vm[1] : null, status: a.operstate === "DOWN" ? "down" : "up", mtu: a.mtu && a.mtu !== 1500 ? a.mtu : null }));
    if (prim || kind === "tunnel") zoneOf.set(n, n);
    if (v4.some((x) => x !== prim)) finding("interfaces", n, "additional addresses (management / server IPs) kept as secondary", "info");
  }
  const ifByName = (n) => ctx.interfaces.find((i) => i.name === n);
  for (const r of box.routes || []) {
    if (r.protocol === "kernel" || r.scope === "link") continue;
    if (r.protocol && !["static", "boot"].includes(r.protocol)) { finding("routes", r.dst, `${r.protocol} route (dynamic routing) not converted`); continue; }
    const dst = r.dst === "default" ? "0.0.0.0/0" : r.dst.includes("/") ? r.dst : `${r.dst}/32`;
    const bh = r.type === "blackhole" || r.type === "unreachable";
    ctx.routes.push({ name: dst === "0.0.0.0/0" ? "default" : `route-${dst}`, vr: "default", destination: dst, gateway: r.gateway || null, interface: bh ? null : r.dev || null, distance: r.metric || 1, priority: 0, blackhole: bh, enabled: true, comment: "", vendorExt: X });
  }
  const wanIf = (ctx.routes.find((r) => r.destination === "0.0.0.0/0" && r.interface) || {}).interface || null;

  // ---------- network objects ----------
  const addrNames = new Set(); const grpNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: X, ...a }); } return a.name; };
  const raw = new Map((ob.networks || []).map((o) => [o.name, o]));
  const ipObj = (ip, hint) => { if (/^\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+$/.test(ip)) return newAddr({ name: hint || `R-${ip}`, type: "ip-range", value: ip }); if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(ip)) { const v = ip.includes("/") ? ip : `${ip}/32`; return newAddr({ name: hint || (v.endsWith("/32") ? `H-${ip}` : `N-${v}`), type: "ip-netmask", value: v }); } return null; };
  const entryAddr = (e, hint) => {
    if (e.references) return netRef(e.references);
    const x = e.entry || {};
    if (x.ip && x.ip.includes(":")) return newAddr({ name: hint || `V6-${x.ip}`, type: "unsupported", value: x.ip, reason: "IPv6 address (IPv6 is not converted)" });
    if (x.ip) return ipObj(x.ip, hint) || newAddr({ name: hint || x.ip, type: "unsupported", value: x.ip, reason: "address not understood" });
    if (x.hostname) return newAddr({ name: hint || x.hostname, type: "fqdn", value: x.hostname });
    if (x.mac) return newAddr({ name: hint || `MAC-${x.mac}`, type: "unsupported", value: x.mac, reason: "MAC address (layer 2 match)" });
    return newAddr({ name: hint || "unknown", type: "unsupported", value: "", reason: "network entry not understood" });
  };
  const built = new Set(); const SPECIAL = { Any: "any", "Any-IPv4": "any", Internet: "any" };
  const netRef = (n) => {
    if (!n || SPECIAL[n]) return SPECIAL[n] || "any";
    if (addrNames.has(n) || grpNames.has(n)) return n;
    const o = raw.get(n);
    if (!o) {
      const priv = { "Private 10": "10.0.0.0/8", "Private 172": "172.16.0.0/12", "Private 192.168": "192.168.0.0/16" }[n];
      if (priv) return newAddr({ name: n, type: "ip-netmask", value: priv, description: "Barracuda default object" });
      finding("addresses", n, "network object not in the bundle and not a known Barracuda default"); return newAddr({ name: n, type: "unsupported", value: "", reason: "object not in the bundle" });
    }
    if (built.has(n)) return n; built.add(n);
    const inc = o.included || [], exc = o.excluded || []; const geo = (o.geo && o.geo.included) || [];
    if (inc.length === 1 && !exc.length && !geo.length && inc[0].entry) {
      const k = entryAddr(inc[0], n); const a = ctx.addresses.find((x) => x.name === k); if (a && o.comment) a.description = o.comment; return k;
    }
    if (!inc.length && geo.length === 1 && !exc.length) { const cc = COUNTRY[String(geo[0]).toLowerCase()] || (String(geo[0]).length === 2 ? geo[0] : null); return cc ? newAddr({ name: n, type: "geo", value: cc, description: o.comment || "" }) : newAddr({ name: n, type: "unsupported", value: geo[0], reason: `geo region ${geo[0]}` }); }
    grpNames.add(n);
    const mem = inc.map((e, i) => entryAddr(e, e.entry ? `${n}-${i + 1}` : undefined));
    for (const g of geo) { const cc = COUNTRY[String(g).toLowerCase()]; mem.push(cc ? newAddr({ name: `${n}-geo-${cc}`, type: "geo", value: cc }) : newAddr({ name: `${n}-geo-${g}`, type: "unsupported", value: g, reason: `geo region ${g}` })); }
    ctx.addressGroups.push({ name: n, members: mem, exclude: exc.map((e, i) => entryAddr(e, e.entry ? `${n}-excl-${i + 1}` : undefined)), description: o.comment || "", vendorExt: X });
    return n;
  };
  for (const o of ob.networks || []) netRef(o.name);

  // ---------- services ----------
  const svcNames = new Set(); const sgNames = new Set();
  const newSvc = (s) => { if (!svcNames.has(s.name)) { svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: X, ...s }); } return s.name; };
  const rawSvc = new Map((ob.services || []).map((o) => [o.name, o]));
  const svcEntry = (name, x) => {
    const p = String(x.protocol || "").toUpperCase(); const body = x[p.toLowerCase()] || {};
    if (p === "TCP" || p === "UDP") {
      const cp = body.clientPortUsed; const src = cp && !(cp.from <= 1024 && cp.to >= 65535) && !(cp.from === 0 && cp.to === 65535) ? (cp.from === cp.to ? String(cp.from) : `${cp.from}-${cp.to}`) : null;
      return { protocol: "ports", [p.toLowerCase()]: (body.ports || ["1-65535"]).map((d) => ({ dst: String(d), src })) };
    }
    if (p === "ICMP") return { protocol: "icmp", icmpType: body.type !== undefined ? Number(body.type) : null, icmpCode: null };
    if (IPPROTO[p] !== undefined) return { protocol: "ip", ipProtocol: IPPROTO[p] };
    if (/^\d+$/.test(p)) return { protocol: "ip", ipProtocol: Number(p) };
    return { protocol: "unsupported", raw: p, reason: `${p || "?"} service entry` };
  };
  const svcRef = (n) => {
    if (!n || n === "Any" || n === "any") return "any";
    if (svcNames.has(n) || sgNames.has(n)) return n;
    const o = rawSvc.get(n);
    if (o) {
      const ents = o.entries || []; const refs = ents.filter((e) => e.references); const ex = ents.filter((e) => e.entry);
      const parts = ex.map((e) => svcEntry(n, e.entry));
      const merged = parts.length && parts.every((p) => p.protocol === "ports") ? { protocol: "ports", tcp: parts.flatMap((p) => p.tcp || []), udp: parts.flatMap((p) => p.udp || []) } : null;
      if (!refs.length && parts.length === 1) return newSvc({ name: n, ...parts[0], description: o.comments || "" });
      if (!refs.length && merged) return newSvc({ name: n, ...merged, description: o.comments || "" });
      sgNames.add(n);
      const mem = [...refs.map((e) => svcRef(e.references)), ...parts.map((p, i) => newSvc({ name: `${n}-${i + 1}`, ...p }))];
      ctx.serviceGroups.push({ name: n, members: mem, description: o.comments || "", vendorExt: X }); return n;
    }
    const b = BUILTIN_SVC[n]; if (b) { const s = { name: n, protocol: "ports", tcp: [], udp: [], sctp: [], description: "Barracuda default service" }; for (const [pr, d] of b) s[pr].push({ dst: d, src: null }); return newSvc(s); }
    if (n === "ICMP" || n === "Ping") return newSvc({ name: n, protocol: "icmp", icmpType: null, icmpCode: null, description: "Barracuda default service" });
    finding("services", n, "service not in the bundle and not a known Barracuda default"); return newSvc({ name: n, protocol: "unsupported", raw: n, reason: "unknown Barracuda service" });
  };
  for (const o of ob.services || []) svcRef(o.name);

  // ---------- VPN ----------
  const cidrsOf = (names) => { const sp = A.expand(ctx, names); if (!sp) return null; const out = []; for (const [s, e] of sp) { let a = s; while (a <= e) { let len = 32; while (len > 0) { const size = 2 ** (32 - (len - 1)); if (a % size !== 0 || a + size - 1 > e) break; len--; } out.push(`${A.n2ip(a)}/${len}`); a += 2 ** (32 - len); } } return out; };
  for (const v of j.vpn || []) {
    if (v.type !== "site-to-site") { ctx.vpn.push({ kind: "unsupported", name: v.name, reason: `Barracuda ${v.type} VPN: rebuild with the target's remote access VPN`, vendorExt: X }); continue; }
    const p1 = v.phase1 || {}, p2 = v.phase2 || {}; const e1 = ENC[p1.encryption], h1 = HASH[p1.hash] || "sha256", e2 = ENC[p2.encryption], h2 = HASH[p2.hash] || "sha256";
    const dh = (g) => (String(g || "").match(/\d+/) || [null])[0];
    const name = v.name.replace(/ /g, "-").slice(0, 31);
    let tif = v.routeBased ? v.tunnelInterface : `vpn-${name}`.slice(0, 31);
    if (!tif || !ifByName(tif)) { if (v.routeBased) finding("vpn", name, `tunnel interface ${tif || "-"} not in the box addresses: created`); tif = tif || `vpn-${name}`; ctx.interfaces.push(mkIf({ name: tif, kind: "tunnel", description: `Barracuda VPN ${v.name}`, synthetic: true })); }
    zoneOf.set(tif, v.routeBased && zoneOf.get(tif) ? zoneOf.get(tif) : "VPN");
    ctx.vpn.push({ kind: "ike-gateway", name, interface: v.localInterface || wanIf, localIp: null, remoteGw: v.remoteGateway || null, type: v.remoteGateway ? "static" : "dynamic", ikeVersion: String(v.ikeVersion || 2), ikeVersionRaw: `ikev${v.ikeVersion || 2}`, mode: "main",
      proposals: [e1 ? `${e1}-${h1}` : `unsupported:${p1.encryption}`], dhGroups: [dh(p1.dhGroup) || "14"], lifetime: Number(p1.lifetime) || 28800, localId: null, peerId: null, authmethod: v.authentication === "psk" ? "psk" : "signature", hasPsk: v.authentication === "psk", natTraversal: "enable", dpd: "on-idle", passive: false, tunnelInterface: tif, profileName: null, vendorExt: X });
    const L = v.routeBased ? ["0.0.0.0/0"] : v.localNetworks || ["0.0.0.0/0"], R = v.routeBased ? ["0.0.0.0/0"] : v.remoteNetworks || ["0.0.0.0/0"];
    const pfs = dh(p2.dhGroup); let k = 0;
    for (const l of L) for (const r of R) ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`, phase1: name, proposals: [e2 ? (/gcm/.test(e2) ? e2 : `${e2}-${h2}`) : `unsupported:${p2.encryption}`], pfs: !!pfs, dhGroups: pfs ? [pfs] : [], lifetime: Number(p2.lifetime) || 3600, local: l, remote: r, protocol: null, autoNegotiate: true, tunnel: tif, vendorExt: X });
    for (const r of v.remoteNetworks || []) if (!ctx.routes.some((x) => x.destination === r)) ctx.routes.push({ name: `vpn-${name}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote network of ${v.name}`, synthetic: true, vendorExt: X });
  }

  // ---------- zones + lookup ----------
  for (const z of [...new Set(zoneOf.values())]) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k), intrazone: "deny", description: z === "VPN" ? "FCT: site-to-site VPN tunnels" : `FCT: interface ${z} (Barracuda has no zones)`, mode: "layer3", vendorExt: X });
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.map((i) => i.name), vendorExt: X });
  const table = [];
  for (const it of ctx.interfaces) if (it.ip && zoneOf.has(it.name)) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), ifn: it.name }); }
  for (const r of ctx.routes) if (!r.blackhole && zoneOf.has(r.interface)) { const c = A.cidrRange(r.destination); if (c) table.push({ r: c, len: Number(r.destination.split("/")[1]), ifn: r.interface }); }
  const lookup = (span) => { let best = null; for (const x of table) if (span[0] >= x.r[0] && span[1] <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? zoneOf.get(best.ifn) : null; };
  const zonesFor = (names) => { if (!names.length || names.includes("any")) return null; const sp = A.expand(ctx, names); if (!sp || !sp.length || A.isAny(sp)) return null; const out = new Set(); for (const s of sp) { const z = lookup(s); if (!z) return null; out.add(z); } return [...out]; };
  const isFqdn = (names) => names.length > 0 && names.every((n) => (ctx.addresses.find((a) => a.name === n) || {}).type === "fqdn");
  const egressIf = (dsts, isInternet) => { if (isInternet || dsts.includes("any") || isFqdn(dsts)) return wanIf; const sp = A.expand(ctx, dsts); if (!sp || !sp.length) return null; let best = null; for (const x of table) if (sp[0][0] >= x.r[0] && sp[0][1] <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? best.ifn : null; };

  // ---------- rules ----------
  const conns = new Map((ob.connections || []).map((c) => [c.name, c]));
  const cellAddrs = (c, side, rname) => {
    if (!c) return { addrs: ["any"], internet: false };
    const refs = c.references ? [].concat(c.references) : []; const inc = (c.explicit && c.explicit.included) || []; const exc = (c.explicit && c.explicit.excluded) || [];
    const internet = refs.includes("Internet");
    let addrs = [...refs.map(netRef), ...inc.map((e) => entryAddr(e))];
    if (exc.length) { const g = `${rname}-${side}`; ctx.addressGroups.push({ name: g, members: addrs.filter((a) => a !== "any").length ? addrs : [newAddr({ name: "FCT-any-v4", type: "ip-netmask", value: "0.0.0.0/0" })], exclude: exc.map((e) => entryAddr(e)), description: `FCT: explicit ${side} of rule ${rname}`, vendorExt: X }); grpNames.add(g); addrs = [g]; }
    addrs = addrs.includes("any") || !addrs.length ? ["any"] : [...new Set(addrs)];
    return { addrs, internet };
  };
  const cellSvcs = (c) => { if (!c) return ["any"]; const out = []; if (c.references) out.push(...[].concat(c.references).map(svcRef)); for (const e of (c.explicit && c.explicit.entries) || []) out.push(e.references ? svcRef(e.references) : newSvc({ name: `S-${e.entry.protocol}-${(e.entry[String(e.entry.protocol).toLowerCase()] || {}).ports || "all"}`, ...svcEntry("", e.entry) })); return out.length && !out.includes("any") ? [...new Set(out)] : ["any"]; };
  const seen = new Set(); let natN = 0;
  const lists = (fw.lists) || {};
  const pushRule = (r, parent) => {
    const act = (r.action || {}).type || "block";
    if (act === "group" || act === "cascadeback") return act;
    let name = r.name || `rule-${seen.size + 1}`; const b = name; let q = 1; while (seen.has(name)) name = `${b}-${++q}`;
    const notes = []; let enabled = !r.deactivated && (!parent || parent.enabled);
    const S = cellAddrs(r.source, "src", name), D = cellAddrs(r.destination, "dst", name); let svcs = cellSvcs(r.service);
    let srcs = S.addrs, dsts = D.addrs;
    if (parent) {
      if (srcs[0] === "any") srcs = parent.srcs; else if (parent.srcs[0] !== "any") notes.push(`inside cascade rule ${parent.name} (source ${parent.srcs.join(",")}): not intersected`);
      if (dsts[0] === "any") dsts = parent.dsts; else if (parent.dsts[0] !== "any") notes.push(`inside cascade rule ${parent.name} (destination ${parent.dsts.join(",")}): not intersected`);
      if (svcs[0] === "any") svcs = parent.svcs; notes.push(`from rule list ${parent.list} (cascade rule ${parent.name})`);
    }
    if (act === "cascade") {
      const lst = lists[r.action.rulelist]; if (!lst) { finding("securityPolicies", name, `cascade to rule list ${r.action.rulelist} not in the bundle: rule dropped`); return null; }
      const pj = { name, enabled, srcs, dsts, svcs, list: r.action.rulelist };
      for (const sr of lst) { if (pushRule(sr, pj) === "cascadeback") break; }
      return null;
    }
    seen.add(name);
    let fromZ = S.internet && wanIf ? [zoneOf.get(wanIf)] : zonesFor(srcs) || [];
    let toZ = D.internet && wanIf ? [zoneOf.get(wanIf)] : zonesFor(dsts) || [];
    if (!toZ.length && isFqdn(dsts) && wanIf) { toZ = [zoneOf.get(wanIf)]; notes.push("FQDN destination: assumed via the default-route interface"); }
    if (S.internet || D.internet) notes.push("Internet object (any minus private networks) -> any via the default-route interface");
    if (r.ipVersion === "IPv6") { enabled = false; notes.push("FCT-REVIEW: IPv6 rule (IPv6 is not converted)"); }
    const users = r.users && r.users.references ? [].concat(r.users.references) : [];
    if (users.length) { enabled = false; notes.push(`FCT-REVIEW: user match ${users.join(",")} not converted`); }
    for (const a of [...srcs, ...dsts]) { const o = ctx.addresses.find((x) => x.name === a); if (o && o.type === "unsupported") { enabled = false; notes.push(`FCT-REVIEW: ${a} is ${o.reason}`); } }
    let dnat = null, snat = null;
    if (act === "dnat") {
      const t = r.action.targets || {}; let addr = null, port = null;
      if (t.references) { addr = netRef(t.references); const sp = A.expand(ctx, [addr]); if (sp && (sp.length > 1 || sp[0][0] !== sp[0][1])) { const first = A.n2ip(sp[0][0]); notes.push(`target list ${t.references}: first address ${first} only (fail-over / load balancing not converted)`); addr = ipObj(first); } }
      else if (t.list && t.list.length) { const e = t.list[0].entry || {}; addr = ipObj(e.ip); port = e.port ? Number(e.port) : null; if (t.list.length > 1) notes.push("several targets: first target only (fail-over / load balancing not converted)"); }
      dnat = { address: addr, port };
      toZ = zonesFor(dsts) || toZ; // pre-NAT destination zone
    }
    if (act === "map") { enabled = false; notes.push(`FCT-REVIEW: Map rule (1:1 network translation to ${r.action.destination}) not converted`); }
    const conn = act === "pass" || act === "dnat" ? (r.action.connection || {}).references || "Original Source IP" : null;
    if (act === "pass" && !(r.action.connection || {}).references) notes.push("no connection object in the bundle: no source NAT assumed");
    if (conn === "Dynamic NAT") { const e = egressIf(dsts, D.internet); if (e) snat = { type: "interface", interface: e, ip: null }; else notes.push("Dynamic NAT: egress interface not found, source NAT dropped"); }
    else if (conn && !["No SNAT", "Original Source IP"].includes(conn)) {
      const c = conns.get(conn); const ts = c && c.translatedSourceIp;
      if (ts && ts.references) snat = { type: "pool", addresses: [netRef(ts.references)], pat: true, fallback: false };
      else if (ts && ts.explicit) snat = { type: "pool", addresses: [ipObj(ts.explicit, `${conn.replace(/ /g, "-")}-ip`)], pat: true, fallback: false };
      else notes.push(`connection object ${conn}: not converted (no translated source IP)`);
    }
    const action = ["pass", "dnat", "map"].includes(act) ? "accept" : "deny";
    const pol = { id: name, name, uuid: null, enabled, fromInterfaces: fromZ, toInterfaces: toZ, sources: srcs, destinations: dsts, sourceNegate: false, destinationNegate: false, serviceNegate: false, services: svcs,
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action, sourceAction: act === "deny" ? "reset-both" : action === "accept" ? "allow" : "drop", schedule: "always", users, fsso: [], internetService: false, internetServiceNames: [],
      log: "all", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [r.comment || "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { barracuda: { action: act, policies: r.policies || null } } };
    ctx.securityPolicies.push(pol);
    if (snat || dnat) {
      ctx.natPolicies.push({ kind: "rule", name: `${name}-nat`, enabled, description: `Barracuda rule ${name} (${act}${conn ? `, ${conn}` : ""})`, toInterface: snat && snat.type === "interface" ? snat.interface : null, service: svcs.length === 1 ? svcs[0] : "any", natType: "ipv4", from: fromZ.length ? fromZ : ["any"], to: toZ.length ? toZ : ["any"], sources: srcs, destinations: dsts, snat, dnat, vendorExt: X });
      if (svcs.length > 1) finding("natPolicies", `${name}-nat`, `rule has several services: NAT rule matches any service (the security rule still limits them)`, "info"); natN++;
    }
    if (r.bidirectional) {
      if (snat || dnat) finding("securityPolicies", name, "bidirectional rule with NAT: mirror rule has no NAT");
      seen.add(`${name}-rev`);
      ctx.securityPolicies.push({ ...pol, id: `${name}-rev`, name: `${name}-rev`, fromInterfaces: toZ, toInterfaces: fromZ, sources: dsts, destinations: srcs, comment: `mirror of bidirectional rule ${name}`, vendorExt: { barracuda: { mirrorOf: name } } });
    }
    return null;
  };
  for (const r of fw.rules || []) pushRule(r, null);
  if (!ctx.securityPolicies.length) finding("securityPolicies", "rules", "no forwarding rules in the bundle");
  finding("securityPolicies", "policies", "IPS / application / URL / SSL inspection policies on rules are not converted", "info");
  return ir;
}
