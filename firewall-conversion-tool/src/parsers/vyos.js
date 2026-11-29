// VyOS source parser (1.3 equuleus, 1.4 sagitta, 1.5 / rolling). Input is `show configuration commands` (set lines).
// Lab-checked against the VyOS rolling 2026.11 syntax on the lab VM. Model notes:
// - Zones: `firewall zone` (1.4+) or `zone-policy zone` (1.3) when present; otherwise each interface is a zone and
//   interface groups in rules expand to their members' zones.
// - Policies: zone pairs (`zone X from Y firewall name N`) give the chain N's rules for Y -> X. Without zones the
//   ipv4 forward filter (1.4+) or the chains bound to interfaces (`interfaces ... firewall in|out name`, 1.3) are used.
//   Jump chains are inlined (jump rule's matchers ANDed in where the sub-rule has none). State-only rules
//   (established / related accept, invalid drop) are dropped: every target is stateful. The forward filter's default
//   action (accept unless set) becomes an explicit last rule when it is accept.
// - Groups: address-group / network-group -> address groups (include -> nested), port-group -> service group,
//   domain-group -> FQDN group, interface-group -> zones.
// - NAT: source (masquerade -> interface SNAT, address / range -> pool, exclude -> not converted), destination (DNAT),
//   static (1:1). Forward rules see translated (real) addresses, so DNAT-ed destinations are rewritten to pre-NAT.
// - IPsec site-to-site: peers -> IKE gateways; vti bind -> route-based tunnel, tunnel N prefixes -> route-based tunnel
//   per peer (zone VPN) with those selectors. Pre-shared secrets are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "vyos";
export const label = "VyOS 1.3 / 1.4 / 1.5 (show configuration commands)";

export function detect(text) {
  const t = String(text);
  return /^set (interfaces|firewall|system host-name|nat|protocols|service) /m.test(t) && /^set interfaces (ethernet|loopback) /m.test(t) && !/^set (security|system services) /m.test(t);
}

function words(line) {
  const out = []; const re = /'([^']*)'|"([^"]*)"|(\S+)/g; let m;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}
const ENC = { aes128: "aes128", aes192: "aes192", aes256: "aes256", aes128gcm128: "aes128gcm", aes256gcm128: "aes256gcm", aes128gcm96: "aes128gcm", aes256gcm96: "aes256gcm", aes128gcm64: "aes128gcm", aes256gcm64: "aes256gcm", "3des": "3des" };
const HASH = { md5: "md5", sha1: "sha1", sha256: "sha256", sha384: "sha384", sha512: "sha512", "sha256_96": "sha256" };
const IPPROTO = { icmp: 1, igmp: 2, gre: 47, esp: 50, ah: 51, ospf: 89, pim: 103, vrrp: 112, sctp: 132, ipip: 4 };
const PORTNAME = { http: "80", https: "443", ssh: "22", telnet: "23", ftp: "21", smtp: "25", domain: "53", dns: "53", ntp: "123", snmp: "161", bgp: "179", ldap: "389", ldaps: "636", rdp: "3389", "ms-wbt-server": "3389", imap: "143", pop3: "110", syslog: "514" };
const ICMPN = { "echo-request": [8, null], "echo-reply": [0, null], "destination-unreachable": [3, null], "time-exceeded": [11, null], any: [null, null] };

export function parse(text) {
  const L = String(text).replace(/\r/g, "").split("\n").map((l, i) => ({ w: words(l.trim()), line: i + 1 })).filter((x) => x.w[0] === "set").map((x) => ({ w: x.w.slice(1), line: x.line }));
  const ir = emptyIR({ vendor: "vyos", format: "set-commands", version: null, hostname: null });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const X = { vyos: {} };
  const finding = (section, ref, message, severity = "warning", line = null) => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: line });
  const starts = (...p) => L.filter((x) => p.every((t, i) => t === null || x.w[i] === t));
  const val = (...p) => { const r = starts(...p).find((x) => x.w.length > p.length); return r ? r.w[p.length] : null; };
  const vals = (...p) => starts(...p).filter((x) => x.w.length > p.length).map((x) => x.w[p.length]);
  const has = (...p) => starts(...p).length > 0;
  const keys = (...p) => [...new Set(starts(...p).map((x) => x.w[p.length]).filter(Boolean))];

  // ---------- system ----------
  const hn = val("system", "host-name"); if (hn) { ctx.system.push({ key: "hostname", value: hn, vendorExt: X }); ir.source.hostname = hn; }
  const ns = vals("system", "name-server"); if (ns.length) ctx.system.push({ key: "dns", servers: ns, domain: val("system", "domain-name"), vendorExt: X });
  const ntp = keys("service", "ntp", "server").concat(keys("system", "ntp", "server")); if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: X });
  const tz = val("system", "time-zone"); if (tz) ctx.system.push({ key: "timezone", value: tz, vendorExt: X });
  for (const h of [...keys("system", "syslog", "remote"), ...keys("system", "syslog", "host")]) ctx.logging.push({ key: "syslog", server: h, port: Number(val("system", "syslog", "remote", h, "port") || val("system", "syslog", "host", h, "port")) || 514, mode: (val("system", "syslog", "remote", h, "protocol") || "udp"), facility: null, vendorExt: X });
  if (has("service", "ssh")) ctx.management.push({ key: "ssh", value: `port ${val("service", "ssh", "port") || 22}${vals("service", "ssh", "listen-address").length ? ` on ${vals("service", "ssh", "listen-address").join(",")}` : ""}`, vendorExt: X });
  if (has("service", "https")) ctx.management.push({ key: "https", value: "HTTPS API / GUI", vendorExt: X });

  // ---------- interfaces ----------
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X, ...o });
  const ifs = new Map(); const add = (i) => { if (!ifs.has(i.name)) { ifs.set(i.name, i); ctx.interfaces.push(i); } return ifs.get(i.name); };
  const KIND = { ethernet: "physical", bonding: "aggregate", loopback: "loopback", dummy: "loopback", vti: "tunnel", bridge: "switch", tunnel: "tunnel", wireguard: "tunnel", pppoe: "physical", openvpn: "tunnel", "virtual-ethernet": "physical" };
  const fillIf = (i, base) => {
    for (const a of vals(...base, "address")) { if (a === "dhcp") { i.mode = "dhcp"; continue; } if (a === "dhcpv6" || a.includes(":")) continue; if (!i.ip) i.ip = a; else i.secondary.push({ ip: a, allowaccess: [] }); }
    const d = val(...base, "description"); if (d) i.description = d; if (has(...base, "disable")) i.status = "down"; const m = Number(val(...base, "mtu")); if (m && m !== 1500) i.mtu = m;
  };
  const typeOf = new Map();
  for (const t of keys("interfaces")) for (const n of keys("interfaces", t)) {
    const kind = KIND[t]; if (!kind) { finding("interfaces", n, `interface type ${t} not converted`); continue; }
    const i = add(mkIf({ name: n, kind })); typeOf.set(n, t); fillIf(i, ["interfaces", t, n]);
    if (t === "bonding") i.members = vals("interfaces", t, n, "member", "interface");
    if (t === "bridge") { i.members = vals("interfaces", t, n, "member", "interface"); finding("interfaces", n, `bridge with members ${i.members.join(",")}: one L3 interface on the target; map one port or use the target's switch feature`, "info"); }
    if (t === "pppoe") { i.mode = "pppoe"; i.parent = val("interfaces", t, n, "source-interface"); finding("interfaces", n, "PPPoE client: set the target's PPPoE client by hand"); }
    if (["tunnel", "wireguard", "openvpn"].includes(t)) { i.unsupportedMode = `${t} interface`; finding("interfaces", n, `${t} interface not converted`); }
    for (const v of keys("interfaces", t, n, "vif")) { const vi = add(mkIf({ name: `${n}.${v}`, kind: "vlan", vlanId: Number(v), parent: n })); typeOf.set(vi.name, t); fillIf(vi, ["interfaces", t, n, "vif", v]); }
  }
  for (const v of vals("vrf", "name")) void v;
  const vrfOf = new Map(); for (const v of keys("vrf", "name")) for (const t of keys("interfaces")) for (const n of keys("interfaces", t)) if (val("interfaces", t, n, "vrf") === v) vrfOf.set(n, v);

  // ---------- routes ----------
  const routes = (pre, vr) => {
    for (const dst of keys(...pre, "route")) {
      const b = [...pre, "route", dst];
      for (const nh of keys(...b, "next-hop")) ctx.routes.push({ name: dst === "0.0.0.0/0" ? "default" : `route-${dst}`, vr, destination: dst, gateway: nh, interface: val(...b, "next-hop", nh, "interface") || null, distance: Number(val(...b, "next-hop", nh, "distance")) || 1, priority: 0, blackhole: false, enabled: !has(...b, "next-hop", nh, "disable"), comment: val(...b, "description") || "", vendorExt: X });
      for (const ifn of keys(...b, "interface")) ctx.routes.push({ name: `route-${dst}-${ifn}`, vr, destination: dst, gateway: null, interface: ifn, distance: Number(val(...b, "interface", ifn, "distance")) || 1, priority: 0, blackhole: false, enabled: true, comment: "", vendorExt: X });
      const dh = val(...b, "dhcp-interface"); if (dh) ctx.routes.push({ name: `route-${dst}-dhcp`, vr, destination: dst, gateway: null, interface: dh, distance: 1, priority: 0, blackhole: false, enabled: true, comment: "next hop from DHCP", vendorExt: X });
      if (has(...b, "blackhole") || has(...b, "reject")) ctx.routes.push({ name: `route-${dst}-blackhole`, vr, destination: dst, gateway: null, interface: null, distance: Number(val(...b, "blackhole", "distance")) || 1, priority: 0, blackhole: true, enabled: true, comment: "", vendorExt: X });
    }
  };
  routes(["protocols", "static"], "default");
  const connected = (gw) => { const g = A.ip2n(gw); if (g === null) return null; for (const i of ctx.interfaces) for (const ip of [i.ip, ...i.secondary.map((x) => x.ip)].filter(Boolean)) { const c = A.cidrRange(ip); if (c && g >= c[0] && g <= c[1]) return i.name; } return null; };
  for (const r of ctx.routes) if (!r.interface && r.gateway) r.interface = connected(r.gateway);
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.filter((i) => !vrfOf.has(i.name)).map((i) => i.name), vendorExt: X });
  for (const v of keys("vrf", "name")) { routes(["vrf", "name", v, "protocols", "static"], v); ctx.virtualRouters.push({ name: v, interfaces: [...vrfOf].filter(([, x]) => x === v).map(([k]) => k), vendorExt: X }); }
  for (const i of ctx.interfaces) if (i.mode === "dhcp" && !ctx.routes.some((r) => r.destination === "0.0.0.0/0" && (r.vr === (vrfOf.get(i.name) || "default")))) ctx.routes.push({ name: "default-dhcp", vr: vrfOf.get(i.name) || "default", destination: "0.0.0.0/0", gateway: null, interface: i.name, distance: 210, priority: 0, blackhole: false, enabled: true, comment: "default route from the DHCP client", synthetic: true, vendorExt: X });
  for (const p of ["bgp", "ospf", "ospfv3", "rip", "isis"]) if (has("protocols", p)) finding("dynamicRouting", p, `${p}: dynamic routing not converted`);

  // ---------- groups ----------
  const addrNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: X, ...a }); } return a.name; };
  const lit = (v) => {
    if (/^\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+$/.test(v)) return newAddr({ name: `R-${v}`, type: "ip-range", value: v });
    if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) { const c = v.includes("/") ? v : `${v}/32`; const r = A.cidrRange(c); const norm = r ? `${A.n2ip(r[0])}/${c.split("/")[1]}` : c; if (norm === "0.0.0.0/0") return "any"; return newAddr({ name: norm.endsWith("/32") ? `H-${norm.slice(0, -3)}` : `N-${norm}`, type: "ip-netmask", value: norm }); }
    if (v.includes(":")) return newAddr({ name: `V6-${v}`, type: "unsupported", value: v, reason: "IPv6 address (IPv6 is not converted)" });
    return newAddr({ name: v, type: "fqdn", value: v });
  };
  const G = ["firewall", "group"];
  for (const kind of ["address-group", "network-group", "domain-group"]) for (const g of keys(...G, kind)) {
    const ents = kind === "network-group" ? vals(...G, kind, g, "network") : vals(...G, kind, g, "address");
    ctx.addressGroups.push({ name: g, members: [...ents.map(lit).filter((x) => x !== "any"), ...vals(...G, kind, g, "include")], exclude: [], description: val(...G, kind, g, "description") || "", vendorExt: X });
  }
  for (const kind of ["ipv6-address-group", "ipv6-network-group", "mac-group"]) for (const g of keys(...G, kind)) finding("addressGroups", g, `${kind} not converted`, "info");
  const svcNames = new Set();
  const newSvc = (s) => { if (!svcNames.has(s.name)) { svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: X, ...s }); } return s.name; };
  const portList = (s) => String(s).split(",").map((p) => PORTNAME[p] || p).map((p) => p.replace(":", "-"));
  const portGroups = new Map();
  for (const g of keys(...G, "port-group")) portGroups.set(g, [...vals(...G, "port-group", g, "port").flatMap(portList), ...vals(...G, "port-group", g, "include").flatMap((x) => (portGroups.get(x) || []))]);
  const ifGroups = new Map(keys(...G, "interface-group").map((g) => [g, vals(...G, "interface-group", g, "interface")]));

  // ---------- zones ----------
  const zoneOf = new Map(); const zoneNames = [];
  const zbase = has("firewall", "zone") ? ["firewall", "zone"] : has("zone-policy", "zone") ? ["zone-policy", "zone"] : null;
  if (zbase) for (const z of keys(...zbase)) {
    if (has(...zbase, z, "local-zone")) { finding("zones", z, "local zone (traffic to the router) is not converted; its rules are listed as management", "info"); continue; }
    zoneNames.push(z); for (const i of [...vals(...zbase, z, "member", "interface"), ...vals(...zbase, z, "interface")]) zoneOf.set(i, z);
    for (const g of vals(...zbase, z, "member", "interface-group")) for (const i of ifGroups.get(g) || []) zoneOf.set(i, z);
  }
  if (!zbase) for (const i of ctx.interfaces) if (i.ip || i.mode !== "static" || i.kind === "tunnel") zoneOf.set(i.name, i.name);

  // ---------- IPsec (before the rules: tunnels feed the route lookup) ----------
  const ikeG = (g) => { const p = keys("vpn", "ipsec", "ike-group", g, "proposal")[0]; const b = ["vpn", "ipsec", "ike-group", g, "proposal", p]; return { enc: val(...b, "encryption") || "aes128", hash: val(...b, "hash") || "sha1", dh: val(...b, "dh-group") || "2", ver: val("vpn", "ipsec", "ike-group", g, "key-exchange") || "ikev1", life: Number(val("vpn", "ipsec", "ike-group", g, "lifetime")) || 28800 }; };
  const espG = (g) => { const p = keys("vpn", "ipsec", "esp-group", g, "proposal")[0]; const b = ["vpn", "ipsec", "esp-group", g, "proposal", p]; const pfs = val("vpn", "ipsec", "esp-group", g, "pfs") || "enable"; return { enc: val(...b, "encryption") || "aes128", hash: val(...b, "hash") || "sha1", pfs, life: Number(val("vpn", "ipsec", "esp-group", g, "lifetime")) || 3600 }; };
  const S2S = ["vpn", "ipsec", "site-to-site", "peer"];
  const wanIf = () => (ctx.routes.find((r) => r.destination === "0.0.0.0/0" && r.interface) || {}).interface || null;
  for (const p of keys(...S2S)) {
    const b = [...S2S, p]; const ig = ikeG(val(...b, "ike-group")); const remote = val(...b, "remote-address"); const vti = val(...b, "vti", "bind");
    let tif = vti; if (!tif) { tif = `ipsec-${p}`.replace(/[^A-Za-z0-9_.-]/g, "_").slice(0, 15); add(mkIf({ name: tif, kind: "tunnel", description: `VyOS policy-based peer ${p}`, synthetic: true })); }
    if (!zoneOf.has(tif)) zoneOf.set(tif, zbase ? "VPN" : tif);
    const hasPsk = (val(...b, "authentication", "mode") || "pre-shared-secret") === "pre-shared-secret";
    ctx.vpn.push({ kind: "ike-gateway", name: p, interface: wanIf(), localIp: val(...b, "local-address") && val(...b, "local-address") !== "any" ? val(...b, "local-address") : null, remoteGw: remote && remote !== "any" ? remote : null, type: remote && remote !== "any" && remote !== "0.0.0.0" ? "static" : "dynamic", ikeVersion: ig.ver === "ikev2" ? "2" : "1", ikeVersionRaw: ig.ver, mode: "main",
      proposals: [ENC[ig.enc] ? (/gcm/.test(ENC[ig.enc]) ? `${ENC[ig.enc]}-${HASH[ig.hash] || "sha256"}` : `${ENC[ig.enc]}-${HASH[ig.hash] || "sha1"}`) : `unsupported:${ig.enc}`], dhGroups: [String(ig.dh)], lifetime: ig.life, localId: val(...b, "authentication", "local-id"), peerId: val(...b, "authentication", "remote-id"), authmethod: hasPsk ? "psk" : "signature", hasPsk, natTraversal: "enable", dpd: "on-idle", passive: val(...b, "connection-type") === "respond", tunnelInterface: tif, profileName: null, vendorExt: X });
    const mk = (eg, name, l, r) => { const e = espG(eg); const pfs = e.pfs === "disable" ? [] : [e.pfs === "enable" ? String(ig.dh) : e.pfs.replace(/^dh-group/, "")]; ctx.vpn.push({ kind: "ipsec-tunnel", name, phase1: p, proposals: [ENC[e.enc] ? (/gcm/.test(ENC[e.enc]) ? ENC[e.enc] : `${ENC[e.enc]}-${HASH[e.hash] || "sha1"}`) : `unsupported:${e.enc}`], pfs: pfs.length > 0, dhGroups: pfs, lifetime: e.life, local: l, remote: r, protocol: null, autoNegotiate: true, tunnel: tif, vendorExt: X }); };
    if (vti) mk(val(...b, "vti", "esp-group") || val(...b, "default-esp-group"), `${p}-vti`, "0.0.0.0/0", "0.0.0.0/0");
    for (const t of keys(...b, "tunnel")) {
      const l = val(...b, "tunnel", t, "local", "prefix") || "0.0.0.0/0", r = val(...b, "tunnel", t, "remote", "prefix") || "0.0.0.0/0";
      mk(val(...b, "tunnel", t, "esp-group") || val(...b, "default-esp-group"), `${p}-${t}`, l, r);
      if (r !== "0.0.0.0/0" && !ctx.routes.some((x) => x.destination === r && x.interface === tif)) ctx.routes.push({ name: `vpn-${p}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote network of ${p}`, synthetic: true, vendorExt: X });
    }
  }
  if (has("vpn", "ipsec", "remote-access") || has("vpn", "l2tp") || has("vpn", "openconnect") || has("vpn", "sstp")) finding("vpn", "remote-access", "remote access VPN not converted");

  // ---------- route lookup ----------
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

  // ---------- rules ----------
  const chainBase = (n) => (has("firewall", "ipv4", "name", n) ? ["firewall", "ipv4", "name", n] : ["firewall", "name", n]);
  const ruleList = (base) => keys(...base, "rule").map(Number).sort((a, b) => a - b).map((r) => ({ base: [...base, "rule", String(r)], num: r }));
  const svcFor = (b) => {
    const proto = val(...b, "protocol"); const dp = val(...b, "destination", "port"); const sp = val(...b, "source", "port");
    const dpg = val(...b, "destination", "group", "port-group"); const spg = val(...b, "source", "group", "port-group");
    if (!proto || proto === "all") { if (dp || dpg) return { bad: "ports without protocol" }; return "any"; }
    if (proto.startsWith("!")) return { bad: `negated protocol ${proto}` };
    if ((dp || "").startsWith("!") || (sp || "").startsWith("!")) return { bad: "negated port" };
    const prs = proto === "tcp_udp" ? ["tcp", "udp"] : [proto];
    if (prs.every((p) => ["tcp", "udp", "sctp"].includes(p))) {
      if (dpg && !dp && !sp && !spg && prs.length === 1) { const gname = dpg; const members = (portGroups.get(dpg) || []).map((p) => newSvc({ name: `${prs[0]}-${p}`, protocol: "ports", [prs[0]]: [{ dst: p, src: null }] })); const gn = `${dpg}-${prs[0]}`; if (!ctx.serviceGroups.some((g) => g.name === gn)) ctx.serviceGroups.push({ name: gn, members, description: `VyOS port-group ${gname} (${prs[0]})`, vendorExt: X }); return gn; }
      const d = dp ? portList(dp) : dpg ? portGroups.get(dpg) || [] : null; const s = sp ? portList(sp) : spg ? portGroups.get(spg) || [] : null;
      const name = `${proto}-${d ? d.join("_") : "all"}${s ? `-src${s.join("_")}` : ""}`.slice(0, 63);
      const e = (d || ["1-65535"]).map((x) => ({ dst: x, src: s ? s.join(",") : null }));
      return newSvc({ name, protocol: "ports", tcp: prs.includes("tcp") ? e : [], udp: prs.includes("udp") ? e : [], sctp: prs.includes("sctp") ? e : [] });
    }
    if (proto === "icmp") { const tn = val(...b, "icmp", "type-name"); const t = val(...b, "icmp", "type"); const c2 = val(...b, "icmp", "code"); const [it, ic] = tn ? ICMPN[tn] || [null, null] : [t != null ? Number(t) : null, c2 != null ? Number(c2) : null]; return newSvc({ name: `icmp${it != null ? `-${it}` : ""}${ic != null ? `-${ic}` : ""}`, protocol: "icmp", icmpType: it, icmpCode: ic }); }
    const num = /^\d+$/.test(proto) ? Number(proto) : IPPROTO[proto]; if (num == null) return { bad: `protocol ${proto}` };
    return newSvc({ name: `proto-${proto}`, protocol: "ip", ipProtocol: num });
  };
  const used = new Set(); const POL = []; let nn = 0;
  const MATCHK = ["source", "destination", "protocol", "inbound-interface", "outbound-interface", "icmp"];
  // flatten a chain (with jump inlining) into [{ b, inherit, via }]
  const flatten = (base, inherit, depth, via, out) => {
    for (const { base: b, num } of ruleList(base)) {
      const act = val(...b, "action") || "accept";
      if (act === "jump" && depth < 8) { const tgt = val(...b, "jump-target"); if (has(...b, "disable")) continue; flatten(chainBase(tgt), [...inherit, b], depth + 1, `${via ? `${via} > ` : ""}${tgt}`, out); continue; }
      if (act === "return") { finding("securityPolicies", `${base.at(-1)} rule ${num}`, "return rule in a jump chain: rules after it still apply in FCT's flattening (review)"); continue; }
      out.push({ b, num, inherit, via, chain: base.at(-1) });
    }
    return out;
  };
  const zoneRef = (b, inherit, dir) => {
    for (const bb of [b, ...inherit]) {
      const n = val(...bb, `${dir}-interface`, "name") || (starts(...bb, `${dir}-interface`).find((x) => x.w.length === bb.length + 2) || { w: [] }).w[bb.length + 1];
      const g = val(...bb, `${dir}-interface`, "group");
      if (n) { if (n.startsWith("!")) return { bad: `negated ${dir}-interface ${n}` }; const nm = n.replace(/\*$/, ""); return [zoneOf.get(nm) || nm]; }
      if (g) { if (g.startsWith("!")) return { bad: `negated ${dir}-interface group ${g}` }; return [...new Set((ifGroups.get(g) || []).map((i) => zoneOf.get(i) || i))]; }
    }
    return null;
  };
  const mkPolicies = (items, pairFrom, pairTo, prefix) => {
    for (const { b, num, inherit, via, chain } of items) {
      const notes = []; let enabled = !has(...b, "disable") && !inherit.some((x) => has(...x, "disable"));
      const eff = (k, ...p) => { const own = val(...b, k, ...p); if (own != null) return own; for (const x of inherit) { const v = val(...x, k, ...p); if (v != null) return v; } return null; };
      const act = val(...b, "action") || "accept";
      const st = [...vals(...b, "state"), ...keys(...b, "state").filter((k) => val(...b, "state", k) === "enable")];
      if (st.length && !st.includes("new") && ((act === "accept" && st.every((s) => ["established", "related"].includes(s))) || (act === "drop" && st.includes("invalid")))) { finding("securityPolicies", `${chain} rule ${num}`, `stateful helper rule (${act} ${st.join(",")}) not needed on the target`, "info", null); continue; }
      if (st.length && !st.includes("new")) notes.push(`state ${st.join(",")} ignored`);
      if (!["accept", "drop", "reject"].includes(act)) { finding("securityPolicies", `${chain} rule ${num}`, `action ${act} not converted`, "info"); continue; }
      for (const k of ["time", "recent", "limit", "connection-mark", "mark", "ipsec", "tcp", "packet-length", "packet-type", "fragment", "dscp", "ttl", "geoip"]) if (has(...b, k)) { notes.push(`FCT-REVIEW: match ${k} not converted`); enabled = false; }
      const side = (dir) => {
        const ad = eff(dir, "address"); const out = []; let neg = false;
        for (const k of ["address-group", "network-group", "domain-group"]) { const g = eff(dir, "group", k); if (g) { if (g.startsWith("!")) neg = true; out.push(g.replace(/^!/, "")); } }
        if (eff(dir, "group", "mac-group") || eff(dir, "mac-address")) { notes.push(`FCT-REVIEW: MAC match on ${dir}`); enabled = false; }
        if (eff(dir, "fqdn")) out.push(lit(eff(dir, "fqdn")));
        if (eff(dir, "geoip", "country-code")) { notes.push(`FCT-REVIEW: geoip ${dir}`); enabled = false; }
        if (ad) { if (ad.startsWith("!")) neg = true; if (out.length) notes.push(`${dir} address and group both set: address only (AND not expressible)`), out.length = 0; out.push(lit(ad.replace(/^!/, ""))); }
        return { list: out.filter((x) => x !== "any").length ? out.filter((x) => x !== "any") : ["any"], neg };
      };
      const S = side("source"), D = side("destination");
      const sv = svcFor([...b]); const svInh = sv === "any" && inherit.length ? svcFor(inherit[inherit.length - 1]) : sv; const SV = svInh;
      if (SV && SV.bad) { notes.push(`FCT-REVIEW: ${SV.bad} not converted`); enabled = false; }
      let from = pairFrom || zoneRef(b, inherit, "inbound"), to = pairTo || zoneRef(b, inherit, "outbound");
      for (const z of [from, to]) if (z && z.bad) { notes.push(`FCT-REVIEW: ${z.bad}`); enabled = false; }
      if (!from || from.bad) from = (!S.neg && zonesFor(S.list)) || ["any"];
      if (!to || to.bad) to = (!D.neg && zonesFor(D.list)) || ["any"];
      const desc = val(...b, "description");
      let base = via ? `${prefix}-${chain}-${num}` : `${prefix}-${num}`; let name = base; let k = 2; while (used.has(name)) name = `${base}-${k++}`; used.add(name);
      if (via) notes.push(`from jump chain ${via}`);
      POL.push({ id: name, name, uuid: null, enabled, fromInterfaces: from, toInterfaces: to, sources: S.list, destinations: D.list, sourceNegate: S.neg, destinationNegate: D.neg, serviceNegate: false, services: [SV && !SV.bad ? SV : "any"],
        applications: [], appCategories: [], appGroups: [], urlCategories: [], action: act === "accept" ? "accept" : "deny", sourceAction: act === "reject" ? "reset-both" : act === "drop" ? "drop" : "allow", schedule: "always", users: [], fsso: [], internetService: false, internetServiceNames: [],
        log: has(...b, "log") ? "all" : "disable", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [desc || "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { vyos: { chain, rule: num } } });
    }
  };
  const anyPol = (name, from, to, comment) => ({ id: name, name, uuid: null, enabled: true, fromInterfaces: from, toInterfaces: to, sources: ["any"], destinations: ["any"], sourceNegate: false, destinationNegate: false, serviceNegate: false, services: ["any"], applications: [], appCategories: [], appGroups: [], urlCategories: [], action: "accept", sourceAction: "allow", schedule: "always", users: [], fsso: [], internetService: false, internetServiceNames: [], log: "disable", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment, ruleType: "universal", tags: [], vendorExt: { vyos: { implicit: true } } });
  if (zbase) {
    for (const z of zoneNames) for (const f of keys(...zbase, z, "from")) {
      const chain = val(...zbase, z, "from", f, "firewall", "name") || val(...zbase, z, "from", f, "firewall", "ipv4-name"); if (!chain) continue;
      if (!zoneNames.includes(f)) { finding("securityPolicies", `${f}->${z}`, `from-zone ${f} is the local zone or unknown: not converted`, "info"); continue; }
      mkPolicies(flatten(chainBase(chain), [], 0, null, []), [f], [z], `${chain}`);
      if ((val(...chainBase(chain), "default-action") || "drop") === "accept") POL.push(anyPol(`${chain}-default`, [f], [z], `chain ${chain} default-action accept`));
    }
    for (const z of zoneNames) if (val(...zbase, z, "default-action") === "accept") finding("zones", z, "zone default-action accept: traffic between zones without a chain is allowed on VyOS; add rules on the target if that is relied on");
    if (zbase[0] === "firewall" && has("firewall", "ipv4", "forward", "filter", "rule")) finding("securityPolicies", "forward", "both zones and an ipv4 forward filter: the forward filter is evaluated first on VyOS and is not converted", "warning");
  } else if (has("firewall", "ipv4", "forward", "filter")) {
    mkPolicies(flatten(["firewall", "ipv4", "forward", "filter"], [], 0, null, []), null, null, "fwd");
    if ((val("firewall", "ipv4", "forward", "filter", "default-action") || "accept") === "accept") { POL.push(anyPol("forward-default", ["any"], ["any"], "FCT: the VyOS forward filter default action is accept. Replace with a deny rule if that was not intended.")); finding("securityPolicies", "forward-default", "forward filter default-action accept: an explicit allow-all rule was added at the end (review)"); }
  } else {
    // 1.3: chains bound to interfaces
    for (const i of ctx.interfaces) for (const dir of ["in", "out"]) {
      const t = typeOf.get(i.name); if (!t) continue; const [pn, vif] = i.name.split("."); const base = vif ? ["interfaces", t, pn, "vif", vif, "firewall", dir, "name"] : ["interfaces", t, pn, "firewall", dir, "name"];
      const chain = val(...base.slice(0, -1), "name"); if (!chain) continue;
      mkPolicies(flatten(chainBase(chain), [], 0, null, []), dir === "in" ? [zoneOf.get(i.name) || i.name] : null, dir === "out" ? [zoneOf.get(i.name) || i.name] : null, `${chain}`);
      if ((val(...chainBase(chain), "default-action") || "drop") === "accept") POL.push(anyPol(`${chain}-default`, dir === "in" ? [zoneOf.get(i.name) || i.name] : ["any"], dir === "out" ? [zoneOf.get(i.name) || i.name] : ["any"], `chain ${chain} default-action accept`));
    }
    if (POL.length) finding("securityPolicies", "interface-chains", "1.3 interface-bound chains: in-chains become rules from that interface's zone, out-chains rules to it; traffic not matched by any chain is allowed on VyOS (review the end of the policy)");
  }
  if (has("firewall", "ipv4", "input", "filter")) finding("management", "input", "ipv4 input filter (traffic to the router) is not converted", "info");
  if (has("firewall", "ipv6")) finding("securityPolicies", "ipv6", "IPv6 firewall is not converted");
  if (has("firewall", "flowtable")) finding("securityPolicies", "flowtable", "flowtable offload not converted", "info");
  ctx.securityPolicies.push(...POL);

  // ---------- NAT ----------
  const NAT = ["nat"];
  const natIf = (b, dir) => val(...b, `${dir}-interface`, "name") || (starts(...b, `${dir}-interface`).find((x) => x.w.length === b.length + 2 && x.w[b.length + 1] !== "name" && x.w[b.length + 1] !== "group") || { w: [] }).w[b.length + 1] || null;
  const natSide = (b, dir) => { const a = val(...b, dir, "address"); const g = val(...b, dir, "group", "address-group") || val(...b, dir, "group", "network-group"); if (g) return [g.replace(/^!/, "")]; if (a) return [lit(a.replace(/^!/, ""))]; return ["any"]; };
  for (const kind of ["source", "destination", "static"]) for (const r of keys(...NAT, kind, "rule").map(Number).sort((a, b) => a - b)) {
    const b = [...NAT, kind, "rule", String(r)]; const notes = []; let enabled = !has(...b, "disable"); const name = `${kind === "source" ? "snat" : kind === "destination" ? "dnat" : "static"}-${r}`;
    if (has(...b, "exclude")) { finding("natPolicies", name, "exclude (no-NAT) rule not converted: the target translates only what matches; check the order", "info"); continue; }
    const sv = svcFor(b); if (sv && sv.bad) { notes.push(`FCT-REVIEW: ${sv.bad}`); enabled = false; }
    const srcs = natSide(b, "source"); let dsts = natSide(b, "destination"); const tr = val(...b, "translation", "address"); const tp = val(...b, "translation", "port");
    if ([val(...b, "source", "address"), val(...b, "destination", "address")].some((x) => x && x.startsWith("!"))) { notes.push("FCT-REVIEW: negated address in a NAT rule"); enabled = false; }
    let snat = null, dnat = null; let toIf = null;
    if (kind === "source") {
      toIf = natIf(b, "outbound");
      if (tr === "masquerade") snat = { type: "interface", interface: toIf, ip: null };
      else if (tr) snat = { type: "pool", addresses: [lit(tr)], pat: true, fallback: false };
      else { finding("natPolicies", name, "source rule without translation not converted"); continue; }
      if (tp) notes.push(`translation port ${tp} not converted`);
    } else if (kind === "destination") {
      if (!tr) { notes.push("destination rule without translation address (port redirect only)"); enabled = false; }
      dnat = tr ? { address: lit(tr), port: tp && /^\d+$/.test(tp) ? Number(tp) : null } : null; if (tp && !/^\d+$/.test(tp)) notes.push(`translation port ${tp} not converted`);
      if (dsts[0] === "any") { const i = ifs.get(natIf(b, "inbound")); if (i && i.ip) { dsts = [lit(i.ip.split("/")[0])]; notes.push(`destination was any on ${i.name}: the interface address is used`); } else notes.push("destination any (DHCP / unknown interface address): set the public address on the target"); }
    } else {
      // static 1:1: destination address = public, translation address = private
      if (!tr) continue; dnat = { address: lit(tr), port: null }; notes.push("static 1:1 rule (VyOS also translates the reverse direction)");
      ctx.natPolicies.push({ kind: "rule", name: `${name}-out`, enabled, description: `reverse of ${name}`, toInterface: null, service: "any", natType: "ipv4", from: zonesFor([lit(tr)]) || ["any"], to: zonesFor(dsts) || ["any"], sources: [lit(tr)], destinations: ["any"], snat: { type: "static", address: dsts[0], bidirectional: false }, dnat: null, vendorExt: X });
    }
    const inI = natIf(b, "inbound");
    const from = inI ? [zoneOf.get(inI) || inI] : zonesFor(srcs) || ["any"]; const to = toIf ? [zoneOf.get(toIf) || toIf] : zonesFor(dsts) || ["any"];
    ctx.natPolicies.push({ kind: "rule", name, enabled, description: [val(...b, "description") || "", ...notes].filter(Boolean).join(" | "), toInterface: toIf, service: sv && !sv.bad ? sv : "any", natType: "ipv4", from, to, sources: srcs, destinations: dsts, snat, dnat, vendorExt: { vyos: { kind, rule: r } } });
  }
  if (has("nat66") || has("nat64")) finding("natPolicies", "nat66", "NAT66 / NAT64 not converted");

  // ---------- policies behind DNAT ----------
  const same = (x, y) => { if (x === y) return true; const p = A.expand(ctx, [x]), q = A.expand(ctx, [y]); return !!p && !!q && A.covers(p, q) && A.covers(q, p); };
  for (const p of ctx.securityPolicies) {
    if (p.destinations.includes("any") || p.vendorExt.vyos.implicit) continue;
    for (const d of ctx.natPolicies.filter((x) => x.dnat && x.enabled)) {
      if (!(p.fromInterfaces.includes("any") || d.from.includes("any") || p.fromInterfaces.some((z) => d.from.includes(z)))) continue;
      if (p.destinations.some((x) => same(x, d.dnat.address))) {
        p.destinations = p.destinations.map((x) => (same(x, d.dnat.address) ? d.destinations[0] : x)); p.comment = [p.comment, `destination ${d.dnat.address} -> pre-NAT ${d.destinations[0]} (VyOS forward rules match the translated address)`].filter(Boolean).join(" | ");
        if (d.dnat.port && d.service !== "any") p.services = p.services.map((sv) => { const o = ctx.services.find((x) => x.name === sv); return o && o.protocol === "ports" && [...o.tcp, ...o.udp].length === 1 && [...o.tcp, ...o.udp][0].dst === String(d.dnat.port) ? d.service : sv; });
      } else if (p.destinations.some((x) => { const g = A.expand(ctx, [x]), t = A.expand(ctx, [d.dnat.address]); return g && t && A.covers(g, t); })) p.comment = [p.comment, `FCT-REVIEW: destination contains DNAT target ${d.dnat.address} (pre-NAT ${d.destinations[0]}); the target matches pre-NAT addresses`].filter(Boolean).join(" | ");
    }
  }

  // ---------- zones out ----------
  const allZ = zbase ? [...zoneNames, ...(ctx.vpn.some((v) => v.kind === "ike-gateway" && zoneOf.get(v.tunnelInterface) === "VPN") && !zoneNames.includes("VPN") ? ["VPN"] : [])] : [...new Set(zoneOf.values())];
  for (const z of allZ) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k).filter((i) => ifs.has(i)), intrazone: zbase ? "deny" : "allow", description: zbase ? `VyOS zone ${z}` : `interface ${z}`, mode: "layer3", vendorExt: X });
  for (const p of ctx.securityPolicies) for (const z of [...p.fromInterfaces, ...p.toInterfaces]) if (z !== "any" && !ctx.zones.some((x) => x.name === z)) ctx.zones.push({ name: z, interfaces: ifs.has(z) ? [z] : [], intrazone: "allow", description: "referenced by a rule", mode: "layer3", vendorExt: X });
  if (has("high-availability")) { ctx.ha.push({ key: "vrrp", value: "VRRP groups", vendorExt: X }); finding("ha", "vrrp", "VRRP / conntrack-sync not converted"); }
  return ir;
}
