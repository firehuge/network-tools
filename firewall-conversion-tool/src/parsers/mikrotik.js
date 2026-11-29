// MikroTik RouterOS 7 source parser. Input is `/export` (or `/export terse`, `/export show-sensitive` is not needed
// and must not be used: secrets are never read). Lab-checked against the CHR (RouterOS 7.24) export syntax.
// Model notes:
// - Zones: interface lists (/interface list, e.g. WAN / LAN) become zones; an interface in no list gets a zone named
//   after itself. An interface in several lists takes the first one (finding).
// - Firewall: chain=forward rules are the policy, first match. Jump chains are inlined (the jump rule's matchers are
//   ANDed in where the sub-rule has none; return ends the sub-chain). Stateful helper rules (established/related
//   accept, invalid drop, fasttrack) are dropped because every target is stateful. chain=input rules are firewall
//   management access and are reported, not converted. RouterOS' implicit default is accept: when the forward chain
//   does not end in a catch-all drop, a final allow rule is added so behaviour is kept (finding).
// - Address lists become address groups; their entries become address objects. Services are inline per rule
//   (protocol + ports) and become service objects named <proto>-<ports>.
// - NAT: srcnat masquerade -> interface SNAT, src-nat -> pool, dstnat dst-nat -> DNAT, netmap -> static 1:1.
// - IPsec: peers / profiles / proposals / policies -> one route-based tunnel per peer (zone VPN) with the policy
//   selectors; identity secrets are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "mikrotik";
export const label = "MikroTik RouterOS 7 (/export)";

export function detect(text) {
  const t = String(text);
  return /^# .*by RouterOS \d/m.test(t) || (/^\/ip firewall (filter|nat|address-list)/m.test(t) && /^\/(interface|ip address)/m.test(t));
}

// split a command line into tokens, honouring "quotes" and [ brackets ]
function tokens(s) {
  const out = []; let cur = ""; let q = false; let br = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) { if (ch === "\\" && i + 1 < s.length) { cur += s[++i]; continue; } if (ch === '"') { q = false; continue; } cur += ch; continue; }
    if (ch === '"') { q = true; continue; }
    if (ch === "[") br++; if (ch === "]") br--;
    if (/\s/.test(ch) && br === 0) { if (cur) out.push(cur); cur = ""; continue; }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}
const CMDS = new Set(["add", "set", "remove", "print", "enable", "disable"]);
// -> [{ path: "/ip firewall filter", cmd: "add", args: {k: v}, find: "default-name=ether1" | null, line }]
export function commands(text) {
  const raw = String(text).replace(/\r/g, "").replace(/\\\n\s*/g, "").split("\n");
  const out = []; let path = "";
  raw.forEach((l, i) => {
    const s = l.trim(); if (!s || s.startsWith("#")) return;
    const t = tokens(s); let k = 0;
    if (t[0].startsWith("/")) { const p = []; while (k < t.length && !CMDS.has(t[k])) p.push(t[k++]); path = p.join(" "); }
    if (k >= t.length) return;
    const cmd = t[k++]; const args = {}; let find = null;
    for (; k < t.length; k++) {
      const w = t[k];
      if (w.startsWith("[")) { find = w.replace(/^\[\s*find\s*/, "").replace(/\s*\]$/, ""); continue; }
      const e = w.indexOf("="); if (e > 0) args[w.slice(0, e)] = w.slice(e + 1); else args[w] = "yes";
    }
    out.push({ path, cmd, args, find, line: i + 1 });
  });
  return out;
}

const ENC = { "aes-128": "aes128", "aes-192": "aes192", "aes-256": "aes256", "aes-128-cbc": "aes128", "aes-192-cbc": "aes192", "aes-256-cbc": "aes256", "aes-128-gcm": "aes128gcm", "aes-256-gcm": "aes256gcm", "3des": "3des", des: "des", "aes-128-ctr": "aes128", "aes-256-ctr": "aes256" };
const HASH = { md5: "md5", sha1: "sha1", sha256: "sha256", sha512: "sha512" };
const DH = { modp768: "1", modp1024: "2", modp1536: "5", modp2048: "14", modp3072: "15", modp4096: "16", modp6144: "17", modp8192: "18", ecp256: "19", ecp384: "20", ecp521: "21" };
const IPPROTO = { icmp: 1, igmp: 2, ipencap: 4, gre: 47, esp: 50, ah: 51, ospf: 89, pim: 103, vrrp: 112, l2tp: 115, sctp: 132, "ipip": 4 };
const PORTNAME = { http: "80", https: "443", ssh: "22", telnet: "23", ftp: "21", smtp: "25", dns: "53", domain: "53", ntp: "123", snmp: "161", winbox: "8291", rdp: "3389" };

export function parse(text) {
  const C = commands(text);
  const ver = (/by RouterOS ([\d.]+)/.exec(text) || [])[1] || null;
  const ir = emptyIR({ vendor: "mikrotik", format: "routeros-export", version: ver, hostname: null });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const X = { mikrotik: {} };
  const finding = (section, ref, message, severity = "warning", line = null) => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: line });
  const of = (p, cmd = "add") => C.filter((c) => c.path === p && c.cmd === cmd);
  const no = (v) => v === "yes" || v === "true";

  // ---------- system ----------
  const ident = of("/system identity", "set")[0]; if (ident && ident.args.name) { ctx.system.push({ key: "hostname", value: ident.args.name, vendorExt: X }); ir.source.hostname = ident.args.name; }
  const dns = of("/ip dns", "set")[0]; if (dns && dns.args.servers) ctx.system.push({ key: "dns", servers: dns.args.servers.split(","), domain: null, vendorExt: X });
  const ntp = of("/system ntp client servers", "add").map((c) => c.args.address).filter(Boolean); const ntpc = of("/system ntp client", "set")[0];
  if (ntp.length || (ntpc && ntpc.args.servers)) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp.length ? ntp : ntpc.args.servers.split(","), vendorExt: X });
  const clk = of("/system clock", "set")[0]; if (clk && clk.args["time-zone-name"]) ctx.system.push({ key: "timezone", value: clk.args["time-zone-name"], vendorExt: X });

  // ---------- interfaces ----------
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X, ...o });
  const ifs = new Map(); const add = (i) => { if (!ifs.has(i.name)) { ifs.set(i.name, i); ctx.interfaces.push(i); } return ifs.get(i.name); };
  for (const c of of("/interface ethernet", "set")) {
    const def = (/default-name=(\S+)/.exec(c.find || "") || [])[1] || c.args["default-name"]; const name = c.args.name || def; if (!name) continue;
    add(mkIf({ name, kind: "physical", description: c.args.comment || "", alias: def && def !== name ? def : "", status: no(c.args.disabled) ? "down" : "up", mtu: Number(c.args.mtu) && Number(c.args.mtu) !== 1500 ? Number(c.args.mtu) : null }));
  }
  for (const c of of("/interface vlan")) add(mkIf({ name: c.args.name, kind: "vlan", vlanId: Number(c.args["vlan-id"]), parent: c.args.interface, description: c.args.comment || "", status: no(c.args.disabled) ? "down" : "up" }));
  for (const c of of("/interface bonding")) add(mkIf({ name: c.args.name, kind: "aggregate", members: (c.args.slaves || "").split(",").filter(Boolean), description: c.args.comment || "" }));
  const bports = of("/interface bridge port");
  for (const c of of("/interface bridge")) {
    const mem = bports.filter((p) => p.args.bridge === c.args.name).map((p) => p.args.interface);
    if (!mem.length) add(mkIf({ name: c.args.name, kind: "loopback", description: c.args.comment || "bridge without ports (loopback)" }));
    else { add(mkIf({ name: c.args.name, kind: "switch", members: mem, description: c.args.comment || "" })); finding("interfaces", c.args.name, `bridge with ports ${mem.join(",")}: becomes a software switch / one L3 interface on the target; map one port or use the target's switch feature`, "info"); }
  }
  for (const p of ["/interface gre", "/interface ipip", "/interface eoip", "/interface wireguard", "/interface l2tp-client", "/interface pppoe-client", "/interface ovpn-client", "/interface sstp-client"]) for (const c of of(p)) {
    const kind = p.split(" ")[1]; add(mkIf({ name: c.args.name, kind: kind === "pppoe-client" ? "physical" : "tunnel", description: c.args.comment || `${kind}`, unsupportedMode: kind === "pppoe-client" ? null : `${kind} tunnel`, parent: c.args.interface || null, mode: kind === "pppoe-client" ? "pppoe" : "static" }));
    finding("interfaces", c.args.name, `${kind} interface not converted${kind === "pppoe-client" ? " (PPPoE: set the target's PPPoE client by hand)" : ""}`);
  }
  const ensure = (n) => n && !ifs.has(n) ? add(mkIf({ name: n, kind: "physical" })) : ifs.get(n);
  // default ports the export never names (ether4 under a VLAN, bridge / bond ports) still exist on the router
  for (const i of [...ctx.interfaces]) for (const n of [i.kind === "vlan" ? i.parent : null, ...(i.kind === "switch" || i.kind === "aggregate" ? i.members : [])]) if (/^(ether|sfp|combo|qsfp|wlan)/.test(n || "")) ensure(n);
  for (const c of of("/ip address")) {
    const i = ensure(c.args.interface); if (!i) continue; const ip = c.args.address.includes("/") ? c.args.address : `${c.args.address}/32`;
    if (no(c.args.disabled)) { finding("interfaces", i.name, `disabled address ${ip} not converted`, "info"); continue; }
    if (!i.ip) i.ip = ip; else i.secondary.push({ ip, allowaccess: [] });
  }
  for (const c of of("/ip dhcp-client")) { const i = ensure(c.args.interface); if (i && !i.ip) { i.mode = "dhcp"; if (c.args["add-default-route"] === "no") finding("interfaces", i.name, "DHCP client without default route", "info"); } }

  // zones from interface lists
  const lists = of("/interface list").map((c) => c.args.name).filter((n) => !["all", "none", "dynamic", "static"].includes(n));
  const zoneOf = new Map(); const listMembers = new Map(lists.map((l) => [l, []]));
  for (const c of of("/interface list member")) {
    const l = c.args.list; if (!listMembers.has(l)) listMembers.set(l, []); listMembers.get(l).push(c.args.interface);
    if (zoneOf.has(c.args.interface)) { finding("zones", c.args.interface, `interface is in lists ${zoneOf.get(c.args.interface)} and ${l}: zone ${zoneOf.get(c.args.interface)} used`); continue; }
    zoneOf.set(c.args.interface, l);
  }
  // bridge member ports belong to the bridge's zone
  for (const i of ctx.interfaces) if (i.kind === "switch") for (const m of i.members) if (zoneOf.has(m) && !zoneOf.has(i.name)) zoneOf.set(i.name, zoneOf.get(m));
  for (const i of ctx.interfaces) if (!zoneOf.has(i.name) && (i.ip || i.mode === "dhcp" || i.mode === "pppoe") && !ctx.interfaces.some((b) => b.kind === "switch" && b.members.includes(i.name))) zoneOf.set(i.name, i.name);
  // an interface matched on its own (in-/out-interface=X) while its list has other members becomes its own zone, and
  // rules on the list match both zones; otherwise a rule on X would widen to every interface of the list
  const carved = new Map(); // list -> [carved interface zones]
  for (const c of [...of("/ip firewall filter"), ...of("/ip firewall nat")]) for (const k of ["in-interface", "out-interface"]) {
    const ifn = String(c.args[k] || "").replace(/^!/, ""); const l = zoneOf.get(ifn);
    if (!ifn || !l || l === ifn || !listMembers.has(l) || [...zoneOf.values()].filter((v) => v === l).length < 2) continue;
    for (const [n, z] of [...zoneOf]) if (n === ifn || (z === l && ctx.interfaces.some((b) => b.name === ifn && b.kind === "switch" && b.members.includes(n)))) zoneOf.set(n, ifn);
    if (!carved.has(l)) carved.set(l, []); carved.get(l).push(ifn);
    finding("zones", ifn, `matched on its own by ${k}= while list ${l} has other members: zone ${ifn} split out; rules on list ${l} match both zones`, "info");
  }
  const listZones = (l) => [...([...zoneOf.values()].includes(l) ? [l] : []), ...(carved.get(l) || [])];

  // ---------- routes ----------
  const tables = new Set(["main"]);
  for (const c of of("/routing table")) tables.add(c.args.name);
  for (const c of of("/ip route")) {
    const dst = c.args["dst-address"] || "0.0.0.0/0"; const gw = c.args.gateway || ""; const bh = c.args.blackhole === "yes" || c.args.type === "blackhole" || c.args.type === "unreachable";
    let gateway = null, iface = null;
    for (const g of gw.split(",")) { const [a, b] = g.split("%"); if (A.ip2n(a) !== null) { gateway = gateway || a; if (b) iface = b; } else if (a) iface = iface || a; }
    if (!iface && gateway) { const gn = A.ip2n(gateway); for (const i of ctx.interfaces) { const r = i.ip && A.cidrRange(i.ip); if (r && gn >= r[0] && gn <= r[1]) iface = i.name; } }
    const vr = c.args["routing-table"] && c.args["routing-table"] !== "main" ? c.args["routing-table"] : "default";
    ctx.routes.push({ name: dst === "0.0.0.0/0" ? "default" : `route-${dst}`, vr, destination: dst, gateway, interface: bh ? null : iface, distance: Number(c.args.distance) || 1, priority: 0, blackhole: bh, enabled: !no(c.args.disabled), comment: c.args.comment || "", vendorExt: X });
  }
  for (const t of tables) ctx.virtualRouters.push({ name: t === "main" ? "default" : t, interfaces: t === "main" ? ctx.interfaces.map((i) => i.name) : [], vendorExt: X });
  for (const i of ctx.interfaces) if (i.mode === "dhcp" && !ctx.routes.some((r) => r.destination === "0.0.0.0/0")) ctx.routes.push({ name: "default-dhcp", vr: "default", destination: "0.0.0.0/0", gateway: null, interface: i.name, distance: 1, priority: 0, blackhole: false, enabled: true, comment: "default route from the DHCP client", synthetic: true, vendorExt: X });
  for (const p of ["/routing bgp connection", "/routing ospf instance", "/routing rip instance"]) for (const c of of(p)) finding("dynamicRouting", c.args.name || p, `${p.slice(9)}: dynamic routing not converted`);

  // ---------- addresses / lists ----------
  const addrNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: X, ...a }); } return a.name; };
  const lit = (v) => {
    if (/^\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+$/.test(v)) return newAddr({ name: `R-${v}`, type: "ip-range", value: v });
    if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) { const c = v.includes("/") ? v : `${v}/32`; const r = A.cidrRange(c); const norm = r ? `${A.n2ip(r[0])}/${c.split("/")[1]}` : c; if (norm === "0.0.0.0/0") return "any"; return newAddr({ name: norm.endsWith("/32") ? `H-${norm.slice(0, -3)}` : `N-${norm}`, type: "ip-netmask", value: norm }); }
    if (v.includes(":")) return newAddr({ name: `V6-${v}`, type: "unsupported", value: v, reason: "IPv6 address (IPv6 is not converted)" });
    return newAddr({ name: v, type: "fqdn", value: v });
  };
  const listMap = new Map();
  for (const c of of("/ip firewall address-list")) {
    if (no(c.args.disabled)) continue; if (c.args.dynamic === "yes" || c.args.timeout) { finding("addressGroups", c.args.list, `dynamic / timed entry ${c.args.address} skipped`, "info"); continue; }
    const l = c.args.list; if (!listMap.has(l)) listMap.set(l, { name: l, members: [], exclude: [], description: "", vendorExt: X });
    const m = lit(c.args.address); if (m !== "any" && !listMap.get(l).members.includes(m)) listMap.get(l).members.push(m);
    if (c.args.comment && !listMap.get(l).description) listMap.get(l).description = c.args.comment;
  }
  for (const g of listMap.values()) ctx.addressGroups.push(g);

  // ---------- IPsec ----------
  const prof = new Map(of("/ip ipsec profile").map((c) => [c.args.name, c.args])); prof.set("default", { ...(prof.get("default") || {}), ...((of("/ip ipsec profile", "set")[0] || {}).args || {}) });
  const prop = new Map(of("/ip ipsec proposal").map((c) => [c.args.name, c.args])); const pset = of("/ip ipsec proposal", "set")[0]; prop.set("default", { "auth-algorithms": "sha1", "enc-algorithms": "aes-256-cbc,aes-192-cbc,aes-128-cbc", "pfs-group": "modp1024", ...(prop.get("default") || {}), ...((pset || {}).args || {}) });
  const idents = of("/ip ipsec identity"); const pols = of("/ip ipsec policy");
  for (const c of of("/ip ipsec peer")) {
    const a = c.args; const name = a.name || `peer-${c.line}`; const pr = prof.get(a.profile || "default") || {}; const enc = (pr["enc-algorithm"] || "aes-128").split(",")[0]; const h = (pr["hash-algorithm"] || "sha1").split(",")[0];
    const remote = String(a.address || "").split("/")[0]; const tif = `ipsec-${name}`.slice(0, 15);
    add(mkIf({ name: tif, kind: "tunnel", description: `RouterOS IPsec peer ${name} (policy-based on the source)`, synthetic: true })); zoneOf.set(tif, "VPN");
    ctx.vpn.push({ kind: "ike-gateway", name, interface: (ctx.routes.find((r) => r.destination === "0.0.0.0/0" && r.interface) || {}).interface || null, localIp: a["local-address"] || null, remoteGw: remote || null, type: remote && remote !== "0.0.0.0" ? "static" : "dynamic", ikeVersion: a["exchange-mode"] === "ike2" ? "2" : "1", ikeVersionRaw: a["exchange-mode"] || "main", mode: a["exchange-mode"] === "aggressive" ? "aggressive" : "main",
      proposals: [ENC[enc] ? `${ENC[enc]}-${HASH[h] || "sha1"}` : `unsupported:${enc}`], dhGroups: [DH[(pr["dh-group"] || "modp2048").split(",")[0]] || "14"], lifetime: 86400, localId: null, peerId: null, authmethod: (() => { const mine = idents.filter((i) => i.args.peer === name); return !mine.length || mine.some((i) => (i.args["auth-method"] || "pre-shared-key") === "pre-shared-key") ? "psk" : "signature"; })(), hasPsk: idents.some((i) => i.args.peer === name), natTraversal: pr["nat-traversal"] === "no" ? "disable" : "enable", dpd: "on-idle", passive: a.passive === "yes", tunnelInterface: tif, profileName: a.profile || "default", vendorExt: X });
    let k = 0;
    for (const p of pols.filter((x) => x.args.peer === name)) {
      const pp = prop.get(p.args.proposal || "default") || {}; const e2 = (pp["enc-algorithms"] || "aes-256-cbc").split(",")[0]; const h2 = (pp["auth-algorithms"] || "sha1").split(",")[0]; const pfs = pp["pfs-group"] && pp["pfs-group"] !== "none" ? [DH[pp["pfs-group"]] || "14"] : [];
      ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`, phase1: name, proposals: [ENC[e2] ? (/gcm/.test(e2) ? ENC[e2] : `${ENC[e2]}-${HASH[h2] || "sha1"}`) : `unsupported:${e2}`], pfs: pfs.length > 0, dhGroups: pfs, lifetime: 3600, local: p.args["src-address"] || "0.0.0.0/0", remote: p.args["dst-address"] || "0.0.0.0/0", protocol: null, autoNegotiate: !no(p.args.disabled), tunnel: tif, vendorExt: X });
      const r = p.args["dst-address"]; if (r && r !== "0.0.0.0/0" && !ctx.routes.some((x) => x.destination === r && x.interface === tif)) ctx.routes.push({ name: `vpn-${name}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote network of ${name}`, synthetic: true, vendorExt: X });
    }
    if (!k) finding("vpn", name, "IPsec peer without policies (template / mode-config?): no selectors");
  }
  // ---------- route lookup (zones for addresses) ----------
  const zonesFor = (names) => {
    const r = A.expand(ctx, names); if (!r || A.isAny(r)) return null; const z = new Set();
    for (const [s, e] of r) {
      let best = null, bl = -1;
      for (const i of ctx.interfaces) for (const ip of [i.ip, ...i.secondary.map((x) => x.ip)].filter(Boolean)) { const c = A.cidrRange(ip); const pl = Number(ip.split("/")[1]); if (c && s >= c[0] && e <= c[1] && pl > bl) { best = i.name; bl = pl; } }
      for (const rt of ctx.routes) { if (!rt.interface || rt.vr !== "default") continue; const c = A.cidrRange(rt.destination); const pl = Number(rt.destination.split("/")[1]); if (c && s >= c[0] && e <= c[1] && pl > bl) { best = rt.interface; bl = pl; } }
      if (!best || !zoneOf.has(best)) return null; z.add(zoneOf.get(best));
    }
    return [...z];
  };

  // ---------- services (inline) ----------
  const svcNames = new Set();
  const ports = (s) => String(s).split(",").map((p) => PORTNAME[p] || p).map((p) => p.replace(":", "-"));
  const svcFor = (a) => {
    const proto = a.protocol; if (!proto) return "any";
    const neg = proto.startsWith("!"); const pr = proto.replace(/^!/, "");
    if (neg) return { bad: `negated protocol ${proto}` };
    if (pr === "tcp" || pr === "udp" || pr === "sctp") {
      const d = a["dst-port"] ? ports(a["dst-port"].replace(/^!/, "")) : null; const s = a["src-port"] ? ports(a["src-port"].replace(/^!/, "")) : null;
      if ((a["dst-port"] || "").startsWith("!") || (a["src-port"] || "").startsWith("!")) return { bad: "negated port" };
      if (a.port) return { bad: `port= (either direction) match ${a.port}` };
      const name = `${pr}-${d ? d.join("_") : "all"}${s ? `-src${s.join("_")}` : ""}`;
      if (!svcNames.has(name)) { svcNames.add(name); const e = (d || ["1-65535"]).map((x) => ({ dst: x, src: s ? s.join(",") : null })); ctx.services.push({ name, protocol: "ports", tcp: pr === "tcp" ? e : [], udp: pr === "udp" ? e : [], sctp: pr === "sctp" ? e : [], description: "", category: "", vendorExt: X }); }
      return name;
    }
    if (pr === "icmp") {
      const [t, c2] = String(a["icmp-options"] || "").split(":"); const name = `icmp${t ? `-${t}${c2 ? `-${c2}` : ""}` : ""}`;
      if (!svcNames.has(name)) { svcNames.add(name); ctx.services.push({ name, protocol: "icmp", icmpType: t ? Number(t) : null, icmpCode: c2 ? Number(c2) : null, tcp: [], udp: [], sctp: [], description: "", category: "", vendorExt: X }); }
      return name;
    }
    const num = /^\d+$/.test(pr) ? Number(pr) : IPPROTO[pr]; if (num == null) return { bad: `protocol ${pr}` };
    const name = `proto-${pr}`; if (!svcNames.has(name)) { svcNames.add(name); ctx.services.push({ name, protocol: "ip", ipProtocol: num, tcp: [], udp: [], sctp: [], description: "", category: "", vendorExt: X }); }
    return name;
  };

  // ---------- filter rules ----------
  const filt = of("/ip firewall filter"); const byChain = new Map();
  for (const c of filt) { const ch = c.args.chain; if (!byChain.has(ch)) byChain.set(ch, []); byChain.get(ch).push(c); }
  for (const c of byChain.get("input") || []) if (!no(c.args.disabled) && ["accept", "drop", "reject"].includes(c.args.action || "accept")) ctx.management.push({ key: "input-rule", value: `${c.args.action || "accept"} ${["protocol", "dst-port", "src-address", "src-address-list", "in-interface", "in-interface-list"].filter((k) => c.args[k]).map((k) => `${k}=${c.args[k]}`).join(" ")}`.trim(), vendorExt: X });
  if ((byChain.get("input") || []).length) finding("management", "input", "chain=input rules (traffic to the router) are listed as management access, not converted to policies", "info");
  const MATCH = ["src-address", "dst-address", "src-address-list", "dst-address-list", "protocol", "dst-port", "src-port", "port", "in-interface", "out-interface", "in-interface-list", "out-interface-list", "icmp-options"];
  const flat = []; // inline jump chains
  const walk = (chain, inherit, depth, via) => {
    for (const c of byChain.get(chain) || []) {
      const a = { ...c.args }; for (const k of MATCH) if (inherit[k] && !a[k]) a[k] = inherit[k]; else if (inherit[k] && a[k] && a[k] !== inherit[k]) a.__conflict = `${k} both on jump rule (${inherit[k]}) and in chain ${chain} (${a[k]})`;
      if (inherit.__disabled) a.disabled = "yes";
      const act = a.action || "accept";
      if (act === "jump" && depth < 8) { if (no(a.disabled)) { finding("securityPolicies", a["jump-target"], `disabled jump to ${a["jump-target"]} skipped`, "info"); continue; } walk(a["jump-target"], a, depth + 1, `${via ? `${via} > ` : ""}${a["jump-target"]}`); continue; }
      if (act === "return") { if (Object.keys(a).some((k) => MATCH.includes(k) && a[k] !== inherit[k])) finding("securityPolicies", chain, "conditional return in a jump chain: later rules of the chain still apply to that traffic in FCT's flattening (review)"); else return; continue; }
      flat.push({ c, a, via });
    }
  };
  walk("forward", {}, 0, null);
  for (const ch of byChain.keys()) if (!["forward", "input", "output"].includes(ch) && !filt.some((c) => c.args["jump-target"] === ch)) finding("securityPolicies", ch, `chain ${ch} is never jumped to: not converted`, "info");
  if ((byChain.get("output") || []).length) finding("securityPolicies", "output", "chain=output rules (traffic from the router) are not converted", "info");
  const zoneRef = (a, dir) => {
    const ifn = a[`${dir}-interface`]; const lst = a[`${dir}-interface-list`];
    if (lst) { if (lst.startsWith("!")) return { bad: `negated ${dir}-interface-list ${lst}` }; const z = listZones(lst); return z.length ? z : [lst]; }
    if (ifn) { if (ifn.startsWith("!")) return { bad: `negated ${dir}-interface ${ifn}` }; return [zoneOf.get(ifn) || ifn]; }
    return null;
  };
  const used = new Set(); let n = 0; const POL = [];
  for (const { c, a, via } of flat) {
    const act = a.action || "accept"; const notes = []; let enabled = !no(a.disabled);
    const st = a["connection-state"] || "";
    if (act === "fasttrack-connection" || (/established|related/.test(st) && !/new/.test(st) && act === "accept") || (/invalid/.test(st) && act === "drop")) { finding("securityPolicies", a.comment || `rule ${c.line}`, `stateful helper rule (${act} ${st}) not needed on the target`, "info", c.line); continue; }
    if (["passthrough", "log", "add-src-to-address-list", "add-dst-to-address-list", "tarpit"].includes(act)) { finding("securityPolicies", a.comment || `rule ${c.line}`, `action ${act} not converted`, "info", c.line); continue; }
    if (/new/.test(st) === false && st && !/established|related|invalid/.test(st)) notes.push(`connection-state=${st} ignored`);
    if (a["connection-nat-state"]) { notes.push(`connection-nat-state=${a["connection-nat-state"]} dropped (DNAT-ed destinations are rewritten to the pre-NAT address)`); }
    for (const k of ["layer7-protocol", "tls-host", "content", "src-mac-address", "hotspot", "ipsec-policy", "connection-mark", "packet-mark", "routing-mark", "time", "connection-limit", "limit", "dst-limit", "psd"]) if (a[k]) { notes.push(`FCT-REVIEW: match ${k}=${a[k]} not converted`); enabled = false; }
    if (a.__conflict) { notes.push(`FCT-REVIEW: ${a.__conflict}`); enabled = false; }
    const side = (dir) => {
      const lst = a[`${dir}-address-list`]; const ad = a[`${dir}-address`]; const out = []; let neg = false;
      if (lst) { neg = lst.startsWith("!"); const l = lst.replace(/^!/, ""); if (!listMap.has(l)) { const g = { name: l, members: [], exclude: [], description: "address list without static entries in the export", vendorExt: X }; listMap.set(l, g); ctx.addressGroups.push(g); notes.push(`address list ${l} has no static entries (dynamic list?)`); } out.push(l); }
      if (ad) { if (ad.startsWith("!")) { if (lst) notes.push(`FCT-REVIEW: both negated address and list on ${dir}`); neg = true; } const v = lit(ad.replace(/^!/, "")); if (lst) { notes.push(`${dir}-address and ${dir}-address-list both set: FCT uses the address only (AND of both is not expressible)`); out.length = 0; } out.push(v); }
      return { list: out.length ? out : ["any"], neg };
    };
    const S = side("src"), D = side("dst");
    const sv = svcFor(a); if (sv && sv.bad) { notes.push(`FCT-REVIEW: ${sv.bad} not converted`); enabled = false; }
    let from = zoneRef(a, "in"), to = zoneRef(a, "out");
    for (const [z, dir] of [[from, "in"], [to, "out"]]) if (z && z.bad) { notes.push(`FCT-REVIEW: ${z.bad}`); enabled = false; }
    if (!from || from.bad) from = (!S.neg && zonesFor(S.list)) || ["any"];
    if (!to || to.bad) to = (!D.neg && zonesFor(D.list)) || ["any"];
    let base = a.comment ? a.comment.replace(/[^A-Za-z0-9 _.-]/g, "").trim().replace(/\s+/g, "-").slice(0, 50) : ""; if (!base) base = `fwd-${++n}`; let name = base; let k = 2; while (used.has(name)) name = `${base}-${k++}`; used.add(name);
    if (via) notes.push(`from jump chain ${via}`);
    POL.push({ id: name, name, uuid: null, enabled, fromInterfaces: from, toInterfaces: to, sources: S.list, destinations: D.list, sourceNegate: S.neg, destinationNegate: D.neg, serviceNegate: false, services: [sv && !sv.bad ? sv : "any"],
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action: act === "accept" ? "accept" : "deny", sourceAction: act === "reject" ? "reset-both" : act === "drop" ? "drop" : "allow", schedule: "always", users: [], fsso: [], internetService: false, internetServiceNames: [],
      log: no(a.log) ? "all" : "disable", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [a.comment || "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { mikrotik: { line: c.line, chain: c.args.chain } } });
  }
  const last = POL.filter((p) => p.enabled).at(-1);
  const catchAll = last && last.action === "deny" && last.sources[0] === "any" && last.destinations[0] === "any" && last.services[0] === "any" && last.fromInterfaces[0] === "any" && last.toInterfaces[0] === "any";
  if (!catchAll && POL.length) {
    POL.push({ ...POL[0], id: "implicit-accept", name: "implicit-accept", enabled: true, fromInterfaces: ["any"], toInterfaces: ["any"], sources: ["any"], destinations: ["any"], sourceNegate: false, destinationNegate: false, services: ["any"], action: "accept", sourceAction: "allow", log: "disable", comment: "FCT: RouterOS forwards everything not dropped (implicit accept). Replace with a deny rule if that was not intended.", vendorExt: { mikrotik: { implicit: true } } });
    finding("securityPolicies", "implicit-accept", "the forward chain does not end in a catch-all drop: RouterOS accepts the rest, so an explicit allow-all rule was added at the end (review)");
  }
  ctx.securityPolicies.push(...POL);

  // ---------- NAT ----------
  let nn = 0; const natUsed = new Set();
  for (const c of of("/ip firewall nat")) {
    const a = c.args; const act = a.action || "accept"; const notes = []; let enabled = !no(a.disabled);
    if (!["srcnat", "dstnat"].includes(a.chain)) { finding("natPolicies", a.comment || `nat ${c.line}`, `NAT chain ${a.chain} (jump chains) not converted`, "warning", c.line); continue; }
    if (["accept", "return", "passthrough", "log"].includes(act)) { finding("natPolicies", a.comment || `nat ${c.line}`, `NAT ${act} rule (no translation) not converted: the target translates only what matches`, "info", c.line); continue; }
    const srcs = a["src-address-list"] ? [a["src-address-list"].replace(/^!/, "")] : a["src-address"] ? [lit(a["src-address"].replace(/^!/, ""))] : ["any"];
    let dsts = a["dst-address-list"] ? [a["dst-address-list"].replace(/^!/, "")] : a["dst-address"] ? [lit(a["dst-address"].replace(/^!/, ""))] : ["any"];
    if (/^!/.test(a["src-address"] || a["src-address-list"] || a["dst-address"] || a["dst-address-list"] || "")) { notes.push("FCT-REVIEW: negated address in a NAT rule"); enabled = false; }
    const sv = svcFor(a); if (sv && sv.bad) { notes.push(`FCT-REVIEW: ${sv.bad}`); enabled = false; }
    const outZ = zoneRef(a, "out"); const inZ = zoneRef(a, "in");
    const outIf = a["out-interface"] || (a["out-interface-list"] ? (listMembers.get(a["out-interface-list"]) || [])[0] : null);
    let snat = null, dnat = null;
    if (act === "masquerade") { if (!outIf) { notes.push("masquerade without out-interface: egress interface unknown"); } snat = { type: "interface", interface: outIf, ip: null }; if ((listMembers.get(a["out-interface-list"]) || []).length > 1) notes.push(`masquerade on list ${a["out-interface-list"]} (${listMembers.get(a["out-interface-list"]).join(",")}): converted for ${outIf}; add one rule per other interface`); }
    else if (act === "src-nat") { const t = a["to-addresses"]; if (!t) { notes.push("src-nat without to-addresses"); enabled = false; } else snat = { type: "pool", addresses: [lit(t)], pat: true, fallback: false }; if (a["to-ports"]) notes.push(`to-ports=${a["to-ports"]} (source port translation) not converted`); }
    else if (act === "dst-nat") {
      const t = a["to-addresses"]; if (!t) { notes.push("dst-nat without to-addresses (port redirect only): not converted"); enabled = false; }
      dnat = t ? { address: lit(t), port: a["to-ports"] && /^\d+$/.test(a["to-ports"]) ? Number(a["to-ports"]) : null } : null;
      if (a["to-ports"] && !/^\d+$/.test(a["to-ports"])) notes.push(`to-ports range ${a["to-ports"]} not converted`);
      if (dsts[0] === "any") { const i = ifs.get(a["in-interface"] || (listMembers.get(a["in-interface-list"]) || [])[0]); if (i && i.ip) { dsts = [lit(i.ip.split("/")[0])]; notes.push(`destination was "any" on ${i.name}: the interface address ${i.ip.split("/")[0]} is used`); } else notes.push("destination any (DHCP / unknown interface address): set the public address on the target"); }
    }
    else if (act === "netmap") { const t = a["to-addresses"]; if (a.chain === "srcnat") snat = { type: "static", address: lit(t), bidirectional: false }; else dnat = { address: lit(t), port: null }; notes.push("netmap (1:1 network mapping)"); }
    else if (act === "redirect") { notes.push(`redirect to the router (to-ports ${a["to-ports"] || "-"}) not converted`); finding("natPolicies", a.comment || `nat ${c.line}`, "redirect (to the router itself) not converted", "warning", c.line); continue; }
    else { finding("natPolicies", a.comment || `nat ${c.line}`, `NAT action ${act} not converted`, "warning", c.line); continue; }
    let base = a.comment ? a.comment.replace(/[^A-Za-z0-9 _.-]/g, "").trim().replace(/\s+/g, "-").slice(0, 50) : ""; if (!base) base = `${a.chain}-${++nn}`; let name = base; let k = 2; while (natUsed.has(name)) name = `${base}-${k++}`; natUsed.add(name);
    const from = inZ && !inZ.bad ? inZ : zonesFor(srcs) || ["any"]; const to = outZ && !outZ.bad ? outZ : zonesFor(dsts) || ["any"];
    ctx.natPolicies.push({ kind: "rule", name, enabled, description: [a.comment || "", ...notes].filter(Boolean).join(" | "), toInterface: snat && snat.type === "interface" ? outIf : null, service: sv && !sv.bad ? sv : "any", natType: "ipv4", from, to, sources: srcs, destinations: dsts, snat, dnat, vendorExt: { mikrotik: { line: c.line, action: act } } });
  }

  // ---------- policies behind DNAT: RouterOS forward rules see the translated (real) address ----------
  const same = (x, y) => { if (x === y) return true; const p = A.expand(ctx, [x]), q = A.expand(ctx, [y]); return !!p && !!q && A.covers(p, q) && A.covers(q, p); };
  for (const p of ctx.securityPolicies) {
    if (p.destinations.includes("any") || p.vendorExt.mikrotik.implicit) continue;
    for (const d of ctx.natPolicies.filter((x) => x.dnat && x.enabled)) {
      if (!(p.fromInterfaces.includes("any") || d.from.includes("any") || p.fromInterfaces.some((z) => d.from.includes(z)))) continue;
      if (p.destinations.some((x) => same(x, d.dnat.address))) {
        p.destinations = p.destinations.map((x) => (same(x, d.dnat.address) ? d.destinations[0] : x)); p.comment = [p.comment, `destination ${d.dnat.address} -> pre-NAT ${d.destinations[0]} (RouterOS forward rules match the translated address)`].filter(Boolean).join(" | ");
        const so = ctx.services.find((x) => x.name === d.service);
        if (d.dnat.port && so && so.protocol === "ports") p.services = p.services.map((sv) => { const o = ctx.services.find((x) => x.name === sv); return o && o.protocol === "ports" && [...o.tcp, ...o.udp].length === 1 && [...o.tcp, ...o.udp][0].dst === String(d.dnat.port) ? d.service : sv; });
      } else if (p.destinations.some((x) => { const g = A.expand(ctx, [x]), t = A.expand(ctx, [d.dnat.address]); return g && t && A.covers(g, t); })) p.comment = [p.comment, `FCT-REVIEW: destination contains DNAT target ${d.dnat.address} (pre-NAT ${d.destinations[0]}); the target matches pre-NAT addresses`].filter(Boolean).join(" | ");
    }
  }

  // ---------- zones ----------
  const zn = [...new Set(zoneOf.values())];
  for (const z of zn) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k).filter((i) => ifs.has(i)), intrazone: "allow", description: listMembers.has(z) ? `RouterOS interface list ${z}` : `interface ${z}`, mode: "layer3", vendorExt: X });
  for (const p of ctx.securityPolicies) for (const z of [...p.fromInterfaces, ...p.toInterfaces]) if (z !== "any" && !ctx.zones.some((x) => x.name === z)) ctx.zones.push({ name: z, interfaces: [], intrazone: "allow", description: "interface list without members", mode: "layer3", vendorExt: X });

  if (ctx.vpn.some((v) => v.kind === "ike-gateway")) { if (!ctx.zones.some((z) => z.name === "VPN")) ctx.zones.push({ name: "VPN", interfaces: ctx.vpn.filter((v) => v.kind === "ike-gateway").map((v) => v.tunnelInterface), intrazone: "allow", description: "FCT: route-based tunnels for RouterOS IPsec peers", mode: "layer3", vendorExt: X }); finding("vpn", "ipsec", "policy-based IPsec peers become route-based tunnels in zone VPN; forward rules for that traffic matched the LAN/WAN lists on RouterOS (ipsec-policy matchers are not converted)"); }

  // ---------- logging / management ----------
  for (const c of of("/system logging action")) if (c.args.target === "remote" && c.args.remote) ctx.logging.push({ key: "syslog", server: c.args.remote, port: Number(c.args["remote-port"]) || 514, mode: "udp", facility: null, vendorExt: X });
  for (const c of of("/ip service", "set")) { const sname = (/name=(\S+)/.exec(c.find || "") || [])[1] || c.args.name; if (sname) ctx.management.push({ key: `service-${sname}`, value: no(c.args.disabled) ? "disabled" : `enabled${c.args.address ? ` from ${c.args.address}` : ""}${c.args.port ? ` port ${c.args.port}` : ""}`, vendorExt: X }); }
  for (const p of ["/ipv6 firewall filter", "/ipv6 address"]) if (of(p).length) finding(p.includes("firewall") ? "securityPolicies" : "interfaces", p, "IPv6 configuration is not converted");
  if (of("/ip firewall mangle").length) finding("securityPolicies", "mangle", "mangle rules (marks, policy routing, MSS) are not converted");
  if (of("/ip firewall raw").length) finding("securityPolicies", "raw", "raw rules (pre-connection-tracking drops / notrack) are not converted");
  if (of("/queue simple").length || of("/queue tree").length) finding("profiles", "queues", "queues (shaping) are not converted", "info");
  return ir;
}
