// Check Point (Management API JSON + Gaia clish) -> IR. Doc-inferred: there is no Check Point gateway in the lab.
// Input: an FCT Check Point bundle (tools/checkpoint-export.sh): { "fct-checkpoint-bundle": 1, gateway, policy-package,
// objects[], access-layers[] (show access-rulebase ... details-level full use-object-dictionary true), nat-rulebase
// (show nat-rulebase), gaia (clish "show configuration") }. A bare show-access-rulebase JSON or Gaia clish text also works.
// Semantics that differ from the targets:
// - Rules have no zones. Zones come from the gateway's interface topology (security zones; ExternalZone / InternalZone /
//   DMZZone when auto-calculated); a rule's from / to zones come from a route lookup on its sources / destinations.
// - With "translate destination on client side" (the default), access rules use the real address of a server behind
//   static or destination NAT; the targets match the pre-NAT (public) address, so those destinations are rewritten.
// - Inline layers are flattened (parent match AND sub-rule match); the inline layer's implicit cleanup stops evaluation.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "checkpoint";
export const label = "Check Point (Management API JSON bundle / Gaia clish)";

export function detect(text) {
  const t = String(text).trimStart();
  if (t.startsWith("{")) { try { const j = JSON.parse(t); return !!(j["fct-checkpoint-bundle"] || (Array.isArray(j.rulebase) && j["objects-dictionary"])); } catch { return false; } }
  return /^set interface \S+ ipv4-address \S+ mask-length \d+/m.test(t) && /^set (hostname|static-route) /m.test(t);
}

const DAYS = { Sun: "sunday", Mon: "monday", Tue: "tuesday", Wed: "wednesday", Thu: "thursday", Fri: "friday", Sat: "saturday" };
const ALLDAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
const MON = { Jan: "01", Feb: "02", Mar: "03", Apr: "04", May: "05", Jun: "06", Jul: "07", Aug: "08", Sep: "09", Oct: "10", Nov: "11", Dec: "12" };
const ENC = { "aes-128": "aes128", "aes-256": "aes256", "aes-gcm-128": "aes128gcm", "aes-gcm-256": "aes256gcm", "3des": "3des", des: "des" };
const HASH = { md5: "md5", sha1: "sha1", sha256: "sha256", sha384: "sha384", sha512: "sha512" };
const tokenize = (l) => { const out = []; const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g; let m; while ((m = re.exec(l))) out.push(m[1] !== undefined ? m[1] : m[2]); return out; };
const portSpec = (p) => { p = String(p ?? "").trim(); if (!p) return "1-65535"; let m; if ((m = /^>\s*(\d+)$/.exec(p))) return `${Number(m[1]) + 1}-65535`; if ((m = /^<\s*(\d+)$/.exec(p))) return `1-${Number(m[1]) - 1}`; if (/^\d+(-\d+)?$/.test(p)) return p; return null; };

export function parse(text) {
  const t = String(text).trimStart();
  const B = t.startsWith("{") ? JSON.parse(t) : { gaia: text };
  if (!B["fct-checkpoint-bundle"] && Array.isArray(B.rulebase)) { B["access-layers"] = [{ name: B.name || "Network", uid: B.uid, rulebase: B.rulebase, "objects-dictionary": B["objects-dictionary"] }]; }
  const ir = emptyIR({ vendor: "checkpoint", format: B["fct-checkpoint-bundle"] ? "bundle" : B.gaia ? "gaia" : "rulebase", version: null });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const X = { checkpoint: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: ctx.name, ref, message, sourceLine: null });

  // ---------- object store ----------
  const byUid = new Map(), byName = new Map();
  const put = (o) => { if (!o || typeof o !== "object") return; if (o.uid && !byUid.has(o.uid)) byUid.set(o.uid, o); if (o.name && !byName.has(o.name)) byName.set(o.name, o); };
  (B.objects || []).forEach(put);
  for (const L of B["access-layers"] || []) (L["objects-dictionary"] || []).forEach(put);
  ((B["nat-rulebase"] || {})["objects-dictionary"] || []).forEach(put);
  const ref = (x) => (x == null ? null : typeof x === "string" ? byUid.get(x) || byName.get(x) || null : (x.uid && byUid.get(x.uid)) || x);
  const gw = ref(B.gateway) || [...byUid.values()].find((o) => /simple-gateway|CpmiGatewayCluster|simple-cluster/.test(o.type)) || null;
  if (gw && /cluster/i.test(gw.type)) { ctx.ha.push({ key: "cluster", value: gw.name, vendorExt: X }); finding("ha", gw.name, "ClusterXL: HA is not converted; the cluster virtual addresses are used"); }
  ir.source.version = (gw && gw.version) || B["management-version"] || null;
  const onUs = (list) => { const l = (list || []).map(ref).filter(Boolean); return !l.length || l.some((o) => o.name === "Policy Targets" || o.name === "All" || (gw && (o.uid === gw.uid || o.name === gw.name))); };

  // ---------- Gaia clish ----------
  const G = String(B.gaia || "").replace(/\r\n?/g, "\n").split("\n").map((l) => l.trim()).filter((l) => /^(set|add) /.test(l)).map(tokenize);
  const g = (...p) => G.filter((r) => p.every((x, i) => x === null || r[i] === x));
  const host = (g("set", "hostname")[0] || [])[2] || (gw && gw.name) || null;
  if (host) { ctx.system.push({ key: "hostname", value: host, vendorExt: X }); ir.source.hostname = host; }
  const tz = (g("set", "timezone")[0] || [])[2]; if (tz) ctx.system.push({ key: "timezone", value: tz, vendorExt: X });
  const dns = ["primary", "secondary", "tertiary"].map((k) => (g("set", "dns", k)[0] || [])[3]).filter(Boolean);
  if (dns.length) ctx.system.push({ key: "dns", servers: dns, domain: (g("set", "dns", "suffix")[0] || [])[3] || null, vendorExt: X });
  const ntp = ["primary", "secondary"].map((k) => (g("set", "ntp", "server", k)[0] || [])[4]).filter(Boolean);
  if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: X });
  for (const r of g("add", "syslog", "log-remote-address")) ctx.logging.push({ key: "syslog", server: r[3], port: "514", mode: "udp", facility: null, vendorExt: X });

  // ---------- interfaces ----------
  const IFS = new Map();
  const iface = (name) => { if (!IFS.has(name)) IFS.set(name, { name, kind: /^bond\d/.test(name) ? "aggregate" : /^lo/.test(name) ? "loopback" : "physical", alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X }); return IFS.get(name); };
  for (const r of G) if (r[1] === "interface" && r[2]) { if (r[0] === "add" && r[3] === "vlan") { iface(r[2]); } else if (r[0] === "set") iface(r[2]); } // keep the clish order
  for (const r of g("add", "interface", null, "vlan")) { const it = iface(`${r[2]}.${r[4]}`); Object.assign(it, { kind: "vlan", parent: r[2], vlanId: Number(r[4]) }); iface(r[2]); }
  for (const r of g("add", "bonding", "group", null, "interface")) { const b = iface(`bond${r[3]}`); b.kind = "aggregate"; b.members.push(r[5]); }
  for (const r of g("set", "interface")) {
    const it = iface(r[2]); const k = r[3];
    if (k === "ipv4-address" && r[5] === "mask-length") it.ip = `${r[4]}/${r[6]}`;
    else if (k === "state") it.status = r[4] === "off" ? "down" : "up";
    else if (k === "comments") it.description = r[4] || "";
    else if (k === "mtu") it.mtu = Number(r[4]) || null;
  }
  for (const gi of (gw && gw.interfaces) || []) { const it = iface(gi.name); if (!it.ip && gi["ipv4-address"]) it.ip = `${gi["ipv4-address"]}/${gi["ipv4-mask-length"] ?? 32}`; }
  const mgmt = IFS.get("Mgmt");
  if (mgmt) { IFS.delete("Mgmt"); ctx.management.push({ key: "mgmt-interface", value: "Mgmt", ip: mgmt.ip, vendorExt: X }); finding("interfaces", "Mgmt", "Gaia Mgmt interface: management is configured on the target separately (not converted as a data interface)", "info"); }
  ctx.interfaces.push(...IFS.values());

  // ---------- zones (interface topology) ----------
  const zoneOf = new Map();
  for (const gi of (gw && gw.interfaces) || []) {
    const zs = gi["security-zone-settings"] || {}; const ts = gi["topology-settings"] || {};
    const z = zs["specific-zone"] || (gi.topology === "external" ? "ExternalZone" : gi.topology === "internal" ? (ts["interface-leads-to-dmz"] ? "DMZZone" : "InternalZone") : null);
    if (z) zoneOf.set(gi.name, z);
  }
  for (const it of ctx.interfaces) if (!zoneOf.has(it.name) && it.ip) { zoneOf.set(it.name, it.name); }
  if (!gw) finding("zones", "topology", "no gateway object in the input: one zone per interface (named after the interface)", "info");
  const zoneNames = [...new Set(zoneOf.values())];
  for (const z of zoneNames) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k), intrazone: "deny", description: z === zoneOf.get(z) ? "" : "Check Point security zone", mode: "layer3", vendorExt: X });
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.map((i) => i.name), vendorExt: X });

  // ---------- routes ----------
  const table = []; // { r, len, ifn }
  for (const it of ctx.interfaces) if (it.ip && zoneOf.has(it.name)) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), ifn: it.name }); }
  const connectedIf = (ip) => { const n = A.ip2n(ip); let best = null; for (const x of table) if (n !== null && n >= x.r[0] && n <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? best.ifn : null; };
  let rn = 0;
  for (const r of g("set", "static-route")) {
    const d = r[2] === "default" ? "0.0.0.0/0" : r[2]; const nh = r.indexOf("nexthop"); if (nh < 0) continue;
    const pr = r.indexOf("priority"); const priority = pr > 0 ? Number(r[pr + 1]) || 0 : 0;
    const base = { vr: "default", destination: d.includes("/") ? d : `${d}/32`, priority, enabled: r[r.length - 1] !== "off", comment: "", distance: 10, vendorExt: X };
    if (r[nh + 1] === "blackhole" || r[nh + 1] === "reject") ctx.routes.push({ name: `route-${++rn}`, gateway: null, interface: null, blackhole: true, ...base });
    else if (r[nh + 1] === "gateway" && r[nh + 2] === "address") ctx.routes.push({ name: `route-${++rn}`, gateway: r[nh + 3], interface: connectedIf(r[nh + 3]), blackhole: false, ...base });
    else if (r[nh + 1] === "gateway" && r[nh + 2] === "logical") ctx.routes.push({ name: `route-${++rn}`, gateway: null, interface: r[nh + 3], blackhole: false, ...base });
  }
  const rtab = () => [...table, ...ctx.routes.filter((r) => !r.blackhole && r.interface && r.enabled).map((r) => ({ r: A.cidrRange(r.destination), len: Number(r.destination.split("/")[1]), ifn: r.interface })).filter((x) => x.r)];
  let RT = rtab();
  const lookup = (span) => { let best = null; for (const x of RT) if (span[0] >= x.r[0] && span[1] <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? zoneOf.get(best.ifn) || null : null; };
  const zonesFor = (names) => { const sp = A.expand(ctx, names); if (!sp || A.isAny(sp)) return null; const out = new Set(); for (const s of sp) { const z = lookup(s); if (!z) return null; out.add(z); } return [...out]; };
  const defIf = (ctx.routes.find((r) => r.destination === "0.0.0.0/0" && r.interface) || {}).interface || ((gw && gw.interfaces) || []).find((i) => i.topology === "external")?.name || null;
  const extZones = defIf && zoneOf.get(defIf) ? [zoneOf.get(defIf)] : zoneNames.filter((z) => /external/i.test(z));

  // ---------- BGP / OSPF ----------
  const as = (g("set", "as")[0] || [])[2];
  const peers = g("set", "bgp", "external", "remote-as", null, "peer").filter((r) => r[7] === "on");
  const ipeers = g("set", "bgp", "internal", "peer").filter((r) => r[5] === "on");
  if (peers.length || ipeers.length) {
    const b = { kind: "bgp", name: "bgp", as: as || null, routerId: (g("set", "router-id")[0] || [])[2] || null, neighbors: [], networks: [], redistribute: [], vendorExt: X };
    for (const r of peers) b.neighbors.push({ ip: r[6], remoteAs: r[4], description: "", multihop: false, updateSource: null });
    for (const r of ipeers) b.neighbors.push({ ip: r[4], remoteAs: as, description: "", multihop: true, updateSource: null });
    for (const r of g("set", "bgp", "external", "remote-as", null, "export-routemap")) for (const m of g("set", "routemap", r[6], "id", null, "match", "network")) b.networks.push(m[7]);
    b.networks = [...new Set(b.networks)]; ctx.dynamicRouting.push(b);
  }
  if (g("set", "ospf").length || g("set", "ospf3").length) { ctx.dynamicRouting.push({ kind: "ospf", name: "ospf", unsupported: true, vendorExt: X }); finding("dynamicRouting", "ospf", "OSPF is not converted"); }

  // ---------- addresses ----------
  const made = new Map(); // uid|name -> IR name | { zone } | { bad }
  const addrNames = new Set();
  const newAddr = (a) => { let n = a.name; let k = 2; while (addrNames.has(n)) n = `${a.name}_${k++}`; addrNames.add(n); ctx.addresses.push({ description: "", vendorExt: X, ...a, name: n }); return n; };
  const gwGroup = (o) => { const ips = [o["ipv4-address"], ...((o.interfaces || []).map((i) => i["ipv4-address"]))].filter(Boolean); const mem = [...new Set(ips)].map((ip) => newAddr({ name: `${o.name}_${ip}`, type: "ip-netmask", value: `${ip}/32`, description: `${o.name} interface address` })); ctx.addressGroups.push({ name: o.name, members: mem, exclude: [], description: "Check Point gateway: all its addresses", vendorExt: X }); return o.name; };
  const addr = (x) => {
    const o = ref(x); if (!o) return { bad: `unknown object ${typeof x === "string" ? x : JSON.stringify(x)}` };
    const key = o.uid || o.name; if (made.has(key)) return made.get(key);
    let res;
    const T = o.type || "";
    if (T === "CpmiAnyObject" || o.name === "Any") res = "any";
    else if (T === "security-zone") res = { zone: o.name };
    else if (/^Internet$/i.test(T) || (T === "Global" && o.name === "Internet")) res = { zone: extZones[0] || "ExternalZone" };
    else if (T === "host" || T === "checkpoint-host" || T === "interoperable-device") res = o["ipv4-address"] ? newAddr({ name: o.name, type: "ip-netmask", value: `${o["ipv4-address"]}/32`, description: o.comments || "" }) : { bad: `${o.name}: IPv6-only host` };
    else if (/gateway|cluster/i.test(T)) res = gw && o.uid === gw.uid ? gwGroup(o) : o["ipv4-address"] ? newAddr({ name: o.name, type: "ip-netmask", value: `${o["ipv4-address"]}/32`, description: `Check Point ${T}` }) : { bad: `${o.name}: gateway without IPv4 address` };
    else if (T === "network") { const len = o["mask-length4"] ?? (o["subnet-mask"] ? A.ip2n(o["subnet-mask"]).toString(2).replace(/0+$/, "").length : null); res = o.subnet4 && len != null ? newAddr({ name: o.name, type: "ip-netmask", value: `${o.subnet4}/${len}`, description: o.comments || "" }) : { bad: `${o.name}: IPv6-only network` }; }
    else if (T === "address-range") res = o["ipv4-address-first"] ? newAddr({ name: o.name, type: o["ipv4-address-first"] === o["ipv4-address-last"] ? "ip-netmask" : "ip-range", value: o["ipv4-address-first"] === o["ipv4-address-last"] ? `${o["ipv4-address-first"]}/32` : `${o["ipv4-address-first"]}-${o["ipv4-address-last"]}`, description: o.comments || "" }) : { bad: `${o.name}: IPv6-only range` };
    else if (T === "dns-domain") { const d = o.name.replace(/^\./, ""); if (o["is-sub-domain"]) finding("addresses", o.name, "dns-domain with sub-domains: only the domain name itself is converted (FQDN objects resolve one name)"); res = newAddr({ name: o.name, type: "fqdn", value: d, description: o["is-sub-domain"] ? "Check Point dns-domain incl. sub-domains" : "" }); }
    else if (T === "wildcard") res = newAddr({ name: o.name, type: "wildcard", value: `${o["ipv4-address"]}/${o["ipv4-mask-wildcard"]}`, description: o.comments || "" });
    else if (T === "group") {
      made.set(key, o.name); const mem = [];
      for (const m of o.members || []) { const r = addr(m); if (typeof r === "string" && r !== "any") mem.push(r); else finding("addressGroups", o.name, `member ${(ref(m) || {}).name || m} not converted (${r && r.bad ? r.bad : r && r.zone ? "security zone" : "any"})`); }
      ctx.addressGroups.push({ name: o.name, members: mem, exclude: [], description: o.comments || "", vendorExt: X }); return o.name;
    }
    else if (T === "group-with-exclusion") { const inc = addr(o.include), exc = addr(o.except); res = typeof inc === "string" && typeof exc === "string" && inc !== "any" ? (ctx.addressGroups.push({ name: o.name, members: [inc], exclude: [exc], description: o.comments || "", vendorExt: X }), o.name) : { bad: `${o.name}: group with exclusion of non-address members` }; }
    else if (T === "access-role") res = { bad: `${o.name}: access role (Identity Awareness)`, review: true };
    else if (/dynamic-object|updatable-object|data-center/.test(T)) res = { bad: `${o.name}: ${T} (resolved at run time)`, review: true };
    else res = { bad: `${o.name}: object type ${T} not converted`, review: true };
    made.set(key, res); return res;
  };

  // ---------- services ----------
  const svcMade = new Map(); const svcNames = new Set();
  const svc = (x) => {
    const o = ref(x); if (!o) return { bad: `unknown service ${x}` };
    const key = o.uid || o.name; if (svcMade.has(key)) return svcMade.get(key);
    const T = o.type || ""; let res;
    const base = { name: o.name, description: o.comments || "", category: "", tcp: [], udp: [], sctp: [], vendorExt: X };
    if (T === "CpmiAnyObject" || o.name === "Any") res = "any";
    else if (/^service-(tcp|udp|sctp)$/.test(T)) { const p = T.slice(8); const dst = portSpec(o.port); if (!dst) { res = { bad: `${o.name}: port expression ${o.port}` }; } else { base.protocol = "ports"; base[p].push({ dst, src: o["source-port"] ? portSpec(o["source-port"]) : null }); ctx.services.push(base); res = o.name; } }
    else if (T === "service-icmp") { ctx.services.push({ ...base, protocol: "icmp", icmpType: o["icmp-type"] ?? null, icmpCode: o["icmp-code"] ?? null }); res = o.name; }
    else if (T === "service-other") { if (o.match) finding("services", o.name, "service-other with an INSPECT match expression: only the IP protocol is converted"); ctx.services.push({ ...base, protocol: "ip", ipProtocol: Number(o["ip-protocol"]) }); res = o.name; }
    else if (T === "service-group") {
      svcMade.set(key, o.name); const mem = []; let app = false;
      for (const m of o.members || []) { const r = svc(m); if (typeof r === "string" && r !== "any") mem.push(r); else if (r && r.app) app = true; else finding("serviceGroups", o.name, `member ${(ref(m) || {}).name || m} not converted`); }
      ctx.serviceGroups.push({ name: o.name, members: mem, description: o.comments || "", vendorExt: X }); res = app ? { app: o.name, group: o.name } : o.name; svcMade.set(key, res); return res;
    }
    else if (/^application-site/.test(T)) res = { app: o.name };
    else { ctx.services.push({ ...base, protocol: "unsupported", raw: T, reason: `Check Point ${T}` }); finding("services", o.name, `${T}: no port-based equivalent; create the service on the target`); res = o.name; }
    if (typeof res === "string") svcNames.add(res);
    svcMade.set(key, res); return res;
  };

  // ---------- schedules ----------
  const schMade = new Map();
  const sched = (x) => {
    const o = ref(x); if (!o || o.name === "Any" || o.type === "CpmiAnyObject") return "always";
    if (schMade.has(o.name)) return schMade.get(o.name);
    let res = o.name;
    if (o.type === "time-group") { const mem = (o.members || []).map(sched).filter((m) => m && m !== "always"); ctx.schedules.push({ name: o.name, type: "group", members: mem, vendorExt: X }); }
    else {
      const ranges = (o["hours-ranges"] || []).filter((h) => h.enabled !== false && h.from && h.to);
      const rec = o.recurrence || {}; const dt = (p) => { const m = /^(\d+)-(\w{3})-(\d{4})$/.exec((p || {}).date || ""); return m ? `${(p.time || "00:00").slice(0, 5)} ${m[3]}/${MON[m[2]]}/${m[1].padStart(2, "0")}` : null; };
      const limited = o["start-now"] === false || o["end-never"] === false;
      if (!ranges.length && limited) ctx.schedules.push({ name: o.name, type: "onetime", start: dt(o.start) || "00:00 2000/01/01", end: dt(o.end) || "23:59 2099/12/31", vendorExt: X });
      else {
        if (rec.pattern === "Monthly") finding("schedules", o.name, "monthly recurrence is not supported: converted as daily");
        if (limited) finding("schedules", o.name, "start / end dates of a recurring time object are not converted");
        const days = rec.pattern === "Weekly" ? (rec.weekdays || []).map((d) => DAYS[d]).filter(Boolean) : ALLDAYS;
        const rs = ranges.length ? ranges : [{ from: "00:00", to: "23:59" }];
        if (rs.length === 1) ctx.schedules.push({ name: o.name, type: "recurring", days, start: rs[0].from, end: rs[0].to, vendorExt: X });
        else { rs.forEach((h, i) => ctx.schedules.push({ name: `${o.name}-${i + 1}`, type: "recurring", days, start: h.from, end: h.to, derived: o.name, vendorExt: X })); ctx.schedules.push({ name: o.name, type: "group", members: rs.map((_, i) => `${o.name}-${i + 1}`), vendorExt: { checkpoint: { splitWindows: true } } }); }
      }
    }
    schMade.set(o.name, res); return res;
  };

  // ---------- VPN (site-to-site communities -> route-based tunnels per peer) ----------
  const vpnIfs = [];
  const cidrsOf = (names) => { const sp = A.expand(ctx, names); if (!sp) return null; const out = []; for (const [s, e] of sp) { let a = s; while (a <= e) { let len = 32; while (len > 0) { const size = 2 ** (32 - (len - 1)); if (a % size !== 0 || a + size - 1 > e) break; len--; } out.push(`${A.n2ip(a)}/${len}`); a += 2 ** (32 - len); } } return out; };
  const domainOf = (o) => { const vs = o["vpn-settings"] || {}; if (vs["vpn-domain"]) { const r = addr(vs["vpn-domain"]); return typeof r === "string" ? [r] : null; } if (o.uid === (gw || {}).uid) return ctx.interfaces.filter((i) => i.ip && zoneOf.get(i.name) && !extZones.includes(zoneOf.get(i.name))).map((i) => { const c = A.cidrRange(i.ip); return c ? `${A.n2ip(c[0])}/${i.ip.split("/")[1]}` : null; }).filter(Boolean); return null; };
  const word = (p, esp) => { const e = ENC[p["encryption-algorithm"]]; if (!e) return `unsupported:${p["encryption-algorithm"]}`; const h = HASH[p["data-integrity"]] || "sha256"; return /gcm/.test(e) ? (esp ? e : `${e}-${h}`) : `${e}-${h}`; };
  const dhn = (x) => String(x || "").replace(/^group-?/, "");
  const vpnCommunities = new Map();
  for (const c of byUid.values()) {
    if (c.type === "vpn-community-remote-access") continue;
    if (!/^vpn-community-(star|meshed)$/.test(c.type || "")) continue;
    const mem = (k) => (c[k] || []).map(ref).filter(Boolean);
    const isMe = (o) => gw && (o.uid === gw.uid || o.name === gw.name);
    let others = [];
    if (c.type === "vpn-community-meshed") { if (!mem("gateways").some(isMe)) continue; others = mem("gateways").filter((o) => !isMe(o)); }
    else { if (mem("center-gateways").some(isMe)) others = mem("satellite-gateways"); else if (mem("satellite-gateways").some(isMe)) others = mem("center-gateways"); else continue; }
    vpnCommunities.set(c.uid, c);
    const p1 = c["ike-phase-1"] || {}, p2 = c["ike-phase-2"] || {};
    const em = c["encryption-method"] || "prefer ikev2 but support ikev1"; const ver = /^ikev2 only|prefer ikev2/.test(em) ? "2" : "1";
    if (/^prefer ikev2/.test(em)) finding("vpn", c.name, "encryption method 'prefer IKEv2, support IKEv1': converted as IKEv2 only");
    const local = domainOf(gw) || [];
    for (const peer of others) {
      if (!peer["ipv4-address"]) { finding("vpn", `${c.name}/${peer.name}`, "peer without IPv4 address: not converted"); continue; }
      const name = `${c.name}-${peer.name}`.slice(0, 63); const tif = `vpn-${peer.name}`.slice(0, 31);
      if (!vpnIfs.includes(tif)) { vpnIfs.push(tif); ctx.interfaces.push({ name: tif, kind: "tunnel", alias: "", description: `Check Point community ${c.name} peer ${peer.name}`, status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, synthetic: true, vendorExt: X }); zoneOf.set(tif, "vpn"); }
      ctx.vpn.push({ kind: "ike-gateway", name, interface: defIf, localIp: null, remoteGw: peer["ipv4-address"], type: "static", ikeVersion: ver, ikeVersionRaw: em, mode: "main", proposals: [word(p1, false)], dhGroups: [dhn(p1["diffie-hellman-group"] || "group-2")], lifetime: (Number(p1["ike-p1-rekey-time"]) || 1440) * 60,
        localId: null, peerId: null, authmethod: c["use-shared-secret"] === false ? "signature" : "psk", hasPsk: c["use-shared-secret"] !== false, natTraversal: "enable", dpd: "on-demand", passive: false, tunnelInterface: tif, profileName: null, vendorExt: { checkpoint: { community: c.name, peer: peer.name } } });
      const remote = domainOf(peer) || []; const gran = c["tunnel-granularity"] || "per-subnet";
      const L = gran === "universal" ? ["0.0.0.0/0"] : cidrsOf(local) || [], R = gran === "universal" ? ["0.0.0.0/0"] : cidrsOf(remote) || [];
      if (!R.length) finding("vpn", name, "peer encryption domain not found or not IPv4: no phase2 selectors");
      if (gran === "per-host") finding("vpn", name, "tunnel granularity per host: converted as per subnet");
      let k = 0;
      for (const l of L) for (const r of R) ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`, phase1: name, proposals: [word(p2, true)], pfs: !!p2["ike-p2-use-pfs"], dhGroups: p2["ike-p2-use-pfs"] ? [dhn(p2["ike-p2-pfs-dh-grp"] || "group-2")] : [], lifetime: Number(p2["ike-p2-rekey-time"]) || 3600, local: l, remote: r, protocol: null, autoNegotiate: true, tunnel: tif, vendorExt: X });
      for (const r of cidrsOf(remote) || []) if (!ctx.routes.some((x) => x.destination === r && x.interface === tif)) ctx.routes.push({ name: `vpn-${peer.name}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `encryption domain of ${peer.name}`, synthetic: true, vendorExt: X });
    }
  }
  for (const c of byUid.values()) if (c.type === "vpn-community-remote-access") { ctx.vpn.push({ kind: "unsupported", name: c.name, reason: "Check Point remote access (Mobile Access / Endpoint VPN): rebuild with the target's remote access VPN", vendorExt: X }); }
  if (vpnIfs.length) ctx.zones.push({ name: "vpn", interfaces: vpnIfs, intrazone: "deny", description: "FCT: tunnel interfaces for Check Point VPN community peers", mode: "layer3", synthetic: true, vendorExt: X });
  RT = rtab(); // now with the tunnel routes

  // ---------- NAT ----------
  const statics = []; // { realName, mappedName, port, prePort, proto }
  const nat = { above: [], auto: [], hide: [], below: [] };
  const single = (r) => (typeof r === "string" ? r : null);
  const portOf = (svcName) => { const so = ctx.services.find((s) => s.name === svcName); if (!so || so.protocol !== "ports") return null; for (const p of ["tcp", "udp"]) if ((so[p] || []).length === 1 && /^\d+$/.test(so[p][0].dst)) return { proto: p, port: Number(so[p][0].dst) }; return null; };
  // automatic NAT from object nat-settings
  for (const o of byUid.values()) {
    const ns = o["nat-settings"]; if (!ns || !ns["auto-rule"]) continue;
    if (ns["install-on"] && ns["install-on"] !== "All" && !onUs([ns["install-on"]])) continue;
    const real = addr(o); if (typeof real !== "string" || real === "any") continue;
    const from = zonesFor([real]) || ["any"]; const to = extZones.length ? extZones : ["any"];
    if (ns.method === "static") {
      const ro = ctx.addresses.find((a) => a.name === real); const len = ro && ro.type === "ip-netmask" ? ro.value.split("/")[1] : "32";
      const mapped = ro && ro.type === "ip-range" ? newAddr({ name: `${o.name}-nat`, type: "ip-range", value: (() => { const [s, e] = ro.value.split("-").map(A.ip2n); const m = A.ip2n(ns["ipv4-address"]); return `${ns["ipv4-address"]}-${A.n2ip(m + (e - s))}`; })(), description: `automatic static NAT of ${o.name}` }) : newAddr({ name: `${o.name}-nat`, type: "ip-netmask", value: `${ns["ipv4-address"]}/${len}`, description: `automatic static NAT of ${o.name}` });
      statics.push({ realName: real, mappedName: mapped });
      nat.auto.push({ kind: "rule", name: `auto-static-${o.name}`, enabled: true, description: `Check Point automatic static NAT (${o.name})`, toInterface: null, service: "any", natType: "ipv4", from, to, sources: [real], destinations: ["any"], snat: { type: "static", address: mapped, bidirectional: true }, dnat: null, vendorExt: { checkpoint: { auto: "static", type: o.type } } });
    } else if (ns.method === "hide") {
      const snat = ns["hide-behind"] === "gateway" ? { type: "interface", interface: defIf, ip: null } : { type: "pool", addresses: [newAddr({ name: `${o.name}-hide`, type: "ip-netmask", value: `${ns["ipv4-address"]}/32`, description: `automatic hide NAT of ${o.name}` })], pat: true, fallback: false };
      nat.hide.push({ kind: "rule", name: `auto-hide-${o.name}`, enabled: true, description: `Check Point automatic hide NAT (${o.name}); converted for egress to ${to.join(",")} only`, toInterface: null, service: "any", natType: "ipv4", from, to, sources: [real], destinations: ["any"], snat, dnat: null, vendorExt: { checkpoint: { auto: "hide" } } });
    }
  }
  const order = { host: 0, "address-range": 1, network: 2 };
  nat.auto.sort((a, b) => (order[a.vendorExt.checkpoint.type] ?? 3) - (order[b.vendorExt.checkpoint.type] ?? 3));
  if (nat.hide.length) finding("natPolicies", "automatic hide NAT", "Check Point automatic hide NAT applies to every destination; it is converted for traffic to the external zone only (add exemptions on the target if internal traffic relied on it)", "info");
  // manual rules
  let seenAuto = false; let nn = 0; const natSeen = new Set();
  const walkNat = (rb, section) => { for (const r of rb || []) { if (r.type === "nat-section") { if (/automatic/i.test(r.name || "") || (r.rulebase || []).some((x) => x["auto-generated"])) { seenAuto = true; continue; } walkNat(r.rulebase, r.name); continue; } if (r["auto-generated"]) { seenAuto = true; continue; } manualNat(r, section); } };
  const isOrig = (x) => { const o = ref(x); return !o || o.name === "Original" || o.name === "Any"; };
  const manualNat = (r, section) => {
    ++nn; let name = r.name || `nat-${r["rule-number"] || nn}`; let k = 2; while (natSeen.has(name)) name = `${r.name || "nat"}-${k++}`; natSeen.add(name);
    if (!onUs(r["install-on"])) { finding("natPolicies", name, "installed on other gateways only: skipped", "info"); return; }
    const src = addr(r["original-source"]), dst = addr(r["original-destination"]); const os = svc(r["original-service"]);
    if ([src, dst].some((x) => typeof x !== "string") || typeof os !== "string") { finding("natPolicies", name, "original source / destination / service is not a plain address or service: not converted"); return; }
    const sources = [src], destinations = [dst];
    const from = src === "any" ? ["any"] : zonesFor(sources) || ["any"]; const to = dst === "any" ? (r.method === "hide" && extZones.length ? extZones : ["any"]) : zonesFor(destinations) || ["any"];
    let snat = null, dnat = null; const notes = [];
    if (!isOrig(r["translated-source"])) { const to2 = ref(r["translated-source"]); if (/gateway|cluster/i.test(to2.type || "")) snat = { type: "interface", interface: to[0] !== "any" ? ((ctx.zones.find((z) => z.name === to[0]) || { interfaces: [] }).interfaces.find((n) => (ctx.interfaces.find((i) => i.name === n) || {}).ip) || defIf) : defIf, ip: null }; else { const ts = single(addr(r["translated-source"])); if (!ts) { finding("natPolicies", name, "translated source not convertible"); return; } snat = r.method === "hide" ? { type: "pool", addresses: [ts], pat: true, fallback: false } : { type: "static", address: ts, bidirectional: false }; } }
    if (!isOrig(r["translated-destination"])) { const td = single(addr(r["translated-destination"])); if (!td) { finding("natPolicies", name, "translated destination not convertible"); return; } const tp = isOrig(r["translated-service"]) ? null : portOf(single(svc(r["translated-service"]))); const op = portOf(os); dnat = { address: td, port: tp ? tp.port : null }; statics.push({ realName: td, mappedName: dst, port: tp ? tp.port : null, prePort: op ? op.port : null, proto: (tp || op || {}).proto || "tcp", preSvc: os, manual: true }); }
    else if (!isOrig(r["translated-service"])) notes.push("service translation without destination translation: not converted");
    const R = { kind: "rule", name, enabled: r.enabled !== false, description: [section ? `[${section}]` : "", r.comments || "", ...notes].filter(Boolean).join(" "), toInterface: null, service: os, natType: "ipv4", from, to: dnat ? (zonesFor([dnat.address]) ? to : to) : to, sources, destinations, snat, dnat, vendorExt: { checkpoint: { method: r.method, section } } };
    (seenAuto ? nat.below : nat.above).push(R);
    if (r.method && !/^(static|hide)$/.test(r.method)) finding("natPolicies", name, `NAT method ${r.method}: converted as static`);
  };
  walkNat((B["nat-rulebase"] || {}).rulebase, null);
  ctx.natPolicies.push(...nat.above, ...nat.auto, ...nat.hide, ...nat.below);

  // ---------- access policy ----------
  const layers = B["access-layers"] || [];
  const layerOf = (x) => { const o = ref(x); return layers.find((L) => (x && (L.uid === x || L.name === x)) || (o && (L.uid === o.uid || L.name === o.name))); };
  const ordered = ((B["policy-package"] || {})["access-layers"] || [layers[0] && layers[0].name]).filter(Boolean);
  if (ordered.length > 1) for (const n of ordered.slice(1)) finding("securityPolicies", n, "additional ordered layer: traffic must pass every ordered layer on Check Point; only the first layer is converted", "error");
  const pols = []; const seen = new Set();
  const flat = (rb, section, out) => { for (const r of rb || []) { if (r.type === "access-section") flat(r.rulebase, r.name, out); else if (r.type === "access-rule" || r.source) out.push({ r, section }); } return out; };
  const cell = (list) => { const out = { addrs: [], zones: [], bad: [], review: [] }; for (const x of list || []) { const a = addr(x); if (a === "any") return { addrs: ["any"], zones: [], bad: [], review: [] }; if (typeof a === "string") out.addrs.push(a); else if (a.zone) out.zones.push(a.zone); else { out.bad.push(a.bad); if (a.review) out.review.push(a.bad); } } if (!out.addrs.length && !out.bad.length) out.addrs = ["any"]; return out; };
  const build = (r, section, parent) => {
    const notes = []; let enabled = r.enabled !== false;
    const S = cell(r.source), D = cell(r.destination);
    for (const b of [...S.bad, ...D.bad]) { notes.push(`FCT-REVIEW: ${b}`); enabled = false; }
    if ((S.zones.length && !S.addrs.includes("any")) || (D.zones.length && !D.addrs.includes("any"))) notes.push("cell mixes security zones and addresses (OR on Check Point): both are required here (narrower)");
    let services = []; const apps = [];
    for (const x of r.service || []) { const s = svc(x); if (s === "any") { services = ["any"]; break; } if (typeof s === "string") services.push(s); else if (s.app) apps.push(s.app); else { notes.push(`FCT-REVIEW: ${s.bad}`); enabled = false; } }
    if (apps.length) { enabled = false; notes.push(`FCT-REVIEW: application / category ${apps.join(",")} not converted (App Control)`); if (!services.length) services = ["any"]; }
    if (!services.length) services = ["any"];
    const act = (ref(r.action) || {}).name || "Drop";
    const vpn = (r.vpn || []).map(ref).filter((o) => o && o.name !== "Any" && o.type !== "CpmiAnyObject");
    for (const v of vpn) { if (v.type === "vpn-community-remote-access") { enabled = false; notes.push(`FCT-REVIEW: VPN ${v.name} (remote access) not converted`); } else notes.push(`VPN community ${v.name}: matched through the tunnel zone (routes to the encryption domain)`); }
    const content = (r.content || []).map(ref).filter((o) => o && o.name !== "Any"); if (content.length) { enabled = false; notes.push("FCT-REVIEW: content (data type) match not converted"); }
    const srcs = S.addrs.length ? S.addrs : ["any"], dstsReal = D.addrs.length ? D.addrs : ["any"];
    // negated cells match everything else: no zone can be derived from them
    let from = S.zones.length ? S.zones : srcs.includes("any") || r["source-negate"] ? [] : zonesFor(srcs) || [];
    let to = D.zones.length ? D.zones : dstsReal.includes("any") || r["destination-negate"] ? [] : zonesFor(dstsReal) || [];
    if (gw && (r.destination || []).map(ref).some((o) => o && o.uid === gw.uid)) notes.push("destination is the gateway itself: on the target this is management / local-in traffic (interface management profile or local-in policy)");
    let dsts = dstsReal;
    // real -> pre-NAT destination (client-side destination NAT)
    if (!dsts.includes("any")) for (const s of statics) {
      const same = (x) => { if (x === s.realName) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [s.realName]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };
      if (!dsts.some(same)) continue;
      const fromExt = from.length && from.every((z) => extZones.includes(z));
      if (from.length && !fromExt) continue;
      dsts = from.length ? dsts.map((d) => (same(d) ? s.mappedName : d)) : [...dsts, s.mappedName];
      notes.push(`destination ${s.realName} ${from.length ? "->" : "+"} pre-NAT ${s.mappedName} (Check Point rules use the real address)`);
      if (s.port && s.prePort && s.port !== s.prePort) { services = services.map((sv) => { const p = portOf(sv); return p && p.port === s.port ? s.preSvc : sv; }); notes.push(`port ${s.port} -> pre-NAT port ${s.prePort}`); }
    }
    const sch = (r.time || []).map(sched).filter((x) => x !== "always"); if (sch.length > 1) notes.push(`several time objects: only ${sch[0]} is converted`);
    const trk = (ref((r.track || {}).type) || {}).name || "None";
    return { section, name: r.name, srcs, dsts, dstsReal, from, to, services, act, enabled, notes, schedule: sch[0] || "always", log: trk === "None" ? "disable" : "all", srcNeg: !!r["source-negate"], dstNeg: !!r["destination-negate"], svcNeg: !!r["service-negate"], comments: r.comments || "", layer: r["inline-layer"], num: r["rule-number"] };
  };
  const push = (b, nameHint) => {
    let nm = nameHint || `rule-${b.num}`; let k = 2; const base = nm; while (seen.has(nm)) nm = `${base}-${k++}`; seen.add(nm);
    const notes = [...b.notes];
    if (/^(Ask|Inform)$/.test(b.act)) notes.push(`action ${b.act} (UserCheck): converted as accept`);
    if (!/^(Accept|Drop|Reject|Ask|Inform)$/.test(b.act)) { b.enabled = false; notes.push(`FCT-REVIEW: action ${b.act} not converted`); }
    pols.push({ id: nm, name: nm, uuid: null, enabled: b.enabled, fromInterfaces: b.from, toInterfaces: b.to, sources: b.srcs, destinations: b.dsts, sourceNegate: b.srcNeg, destinationNegate: b.dstNeg, serviceNegate: b.svcNeg, services: b.services,
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action: /^(Accept|Ask|Inform)$/.test(b.act) ? "accept" : "deny", sourceAction: b.act === "Reject" ? "reset-both" : b.act.toLowerCase(), schedule: b.schedule, users: [], fsso: [], internetService: false, internetServiceNames: [],
      log: b.log, logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [b.section ? `[${b.section}]` : "", b.comments, ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: b.section ? [b.section] : [], vendorExt: { checkpoint: { ruleNumber: b.num } } });
  };
  const meet = (pa, ch) => { // AND of two address cells
    if (pa.includes("any")) return { v: ch, ok: true }; if (ch.includes("any")) return { v: pa, ok: true };
    const a = A.expand(ctx, pa), c = A.expand(ctx, ch); if (a && c && A.covers(a, c)) return { v: ch, ok: true }; if (a && c && A.covers(c, a)) return { v: pa, ok: true }; return { v: ch, ok: false };
  };
  const first = layerOf(ordered[0]) || layers[0];
  for (const { r, section } of flat(first ? first.rulebase : [], null, [])) {
    if (!onUs(r["install-on"])) { finding("securityPolicies", r.name || `rule-${r["rule-number"]}`, "installed on other gateways only: skipped", "info"); continue; }
    const b = build(r, section);
    if (b.act !== "Apply Layer") { push(b, r.name); continue; }
    const L = layerOf(r["inline-layer"]);
    if (!L) { b.enabled = false; b.notes.push("FCT-REVIEW: inline layer not in the input"); b.act = "Drop"; push(b, r.name); continue; }
    const subs = flat(L.rulebase, null, []);
    for (const { r: sr } of subs) {
      const c = build(sr, section);
      const s = meet(b.srcs, c.srcs), d = meet(b.dstsReal, c.dstsReal);
      const svcs = b.services.includes("any") ? c.services : c.services.includes("any") ? b.services : c.services;
      const ok = s.ok && d.ok && (b.services.includes("any") || c.services.includes("any") || JSON.stringify(b.services) === JSON.stringify(c.services));
      const m = { ...c, srcs: s.v, dstsReal: d.v, dsts: b.dsts.includes("any") ? c.dsts : c.dsts.includes("any") ? b.dsts : c.dsts, services: svcs, from: b.from.length ? b.from : c.from, to: b.to.length ? b.to : c.to, enabled: b.enabled && c.enabled, notes: [...c.notes, `inline layer ${L.name} under ${r.name}`], section };
      if (!ok) { m.enabled = false; m.notes.push("FCT-REVIEW: parent and inline rule match different sets; the intersection could not be expressed"); }
      push(m, `${r.name}-${sr.name || sr["rule-number"]}`);
    }
    const last = subs.length ? build(subs[subs.length - 1].r, section) : null;
    const covered = last && last.srcs.includes("any") && last.dstsReal.includes("any") && last.services.includes("any");
    if (!covered) push({ ...b, act: (L["implicit-cleanup-action"] || "drop") === "accept" ? "Accept" : "Drop", notes: [`implicit cleanup of inline layer ${L.name}: evaluation stops here on Check Point`] }, `${r.name}-cleanup`);
  }
  if (first && first["implicit-cleanup-action"] === "accept") pols.push({ ...pols[pols.length - 1], id: "implicit-cleanup-accept", name: "implicit-cleanup-accept", enabled: true, fromInterfaces: [], toInterfaces: [], sources: ["any"], destinations: ["any"], services: ["any"], action: "accept", sourceAction: "accept", schedule: "always", sourceNegate: false, destinationNegate: false, serviceNegate: false, comment: "Check Point layer implicit cleanup: accept" });
  ctx.securityPolicies.push(...pols);
  if (!layers.length) finding("securityPolicies", "access policy", "no access layer in the input (Gaia only): no policies converted", "info");
  return ir;
}
