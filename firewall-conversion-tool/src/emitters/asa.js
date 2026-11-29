// IR -> Cisco ASA 9.x CLI (single context per IR context). Doc-inferred: there is no ASA in the lab; the output is
// checked by re-parsing it with FCT's own ASA parser (tests/asa-render.test.mjs).
// Model differences handled here (each one is recorded in the report):
// - Zones -> nameif per interface; a policy's source zones pick the ingress interface ACLs (access-group in). ASA ACLs have
//   no egress zone: a "to zone" with destination any is narrowed to the networks routed to that zone where possible.
// - ACLs match real (post-NAT) addresses: pre-NAT destinations of IR policies are rewritten to the real address and port.
// - NAT: canonical IR rules -> twice NAT (manual NAT) in order. FortiOS VIPs / IP pools / policy NAT are lowered first (core/lower.js).
// - Route-based IPsec in the IR -> policy-based crypto map per peer with the phase2 selectors as crypto ACL entries;
//   "no sysopt connection permit-vpn" so decrypted traffic is filtered by the interface ACL like the source policy.
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { makeNamer } from "../core/names.js";
import { TARGET_LIMITS } from "../core/limits.js";
import * as A from "../core/addrmath.js";
import * as LW from "../core/lower.js";

export const id = "asa";
export const label = "Cisco ASA 9.x (CLI)";
const C = CONFIDENCE;
const clean = (n) => { let s = String(n).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^[._-]+/, ""); if (!s || /^\d+\.\d+/.test(s) || /^(any|any4|any6|interface|host|object|object-group|range|eq|log|inactive)$/i.test(s)) s = `o-${s}`; return s; };
const nifClean = (n) => String(n).replace(/[^A-Za-z0-9_-]/g, "_").replace(/^[^A-Za-z0-9]+/, "").slice(0, 48) || "nif";
const mask = (p) => A.prefixToMask(Number(p));
const cidr = (c) => { const [ip, p = "32"] = String(c).split("/"); return [ip, mask(p)]; };
const ENC = { aes128: "aes", aes192: "aes-192", aes256: "aes-256", aes128gcm: "aes-gcm", aes256gcm: "aes-gcm-256", "3des": "3des", des: "des" };
const INT = { md5: "md5", sha1: "sha", sha256: "sha256", sha384: "sha384", sha512: "sha512" };
const ESPI = { md5: "md5", sha1: "sha-1", sha256: "sha-256", sha384: "sha-384", sha512: "sha-512" };
const V1H = { md5: "md5", sha1: "sha", sha256: "sha-256", sha384: "sha-384", sha512: "sha-512" };
const V1E = { aes128: "esp-aes", aes192: "esp-aes-192", aes256: "esp-aes-256", "3des": "esp-3des", des: "esp-des" };
const V1TH = { md5: "esp-md5-hmac", sha1: "esp-sha-hmac", sha256: "esp-sha256-hmac", sha384: "esp-sha384-hmac", sha512: "esp-sha512-hmac" };
const FAC = { local0: 16, local1: 17, local2: 18, local3: 19, local4: 20, local5: 21, local6: 22, local7: 23 };
const DAYN = { sunday: "Sunday", monday: "Monday", tuesday: "Tuesday", wednesday: "Wednesday", thursday: "Thursday", friday: "Friday", saturday: "Saturday" };
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
// PAN-OS App-ID with application-default -> ASA service spec (port match only)
const APP = { ssl: [["tcp", "443"]], "web-browsing": [["tcp", "80"]], ssh: [["tcp", "22"]], dns: [["udp", "53"], ["tcp", "53"]], ping: [["icmp", "8"]], icmp: [["icmp", null]], ntp: [["udp", "123"]], smtp: [["tcp", "25"]], "ms-rdp": [["tcp", "3389"]], ldap: [["tcp", "389"]], snmp: [["udp", "161"]], syslog: [["udp", "514"]], ftp: [["tcp", "21"]] };
const split = (p) => { const [e, h] = String(p).split("-"); return { e: e.replace(/gcm$/, "gcm"), h: (h || "").replace(/^prf/, "") }; };

// ---------- interface plan ----------
export function planInterfaces(ir, opts = {}) {
  const ports = opts.targetPorts && opts.targetPorts.length ? opts.targetPorts : Array.from({ length: 9 }, (_, i) => `GigabitEthernet0/${i}`);
  const map = opts.interfaceMap || {};
  const taken = new Set(Object.values(map).filter((v) => v && v !== "skip"));
  let free = ports.filter((p) => !taken.has(p));
  const rows = []; const byName = {}; let pc = 0, lo = 0;
  for (const ctx of ir.contexts) {
    const used = (n) => ctx.zones.some((z) => z.interfaces.includes(n)) || ctx.routes.some((r) => r.interface === n) || ctx.vpn.some((v) => v.interface === n) || ctx.interfaces.some((i) => i.parent === n || (i.members || []).includes(n)) || !!ctx.interfaces.find((i) => i.name === n && (i.ip || i.mode === "dhcp"));
    for (const i of ctx.interfaces) {
      const row = { ctx: ctx.name, name: i.name, kind: i.kind, ip: i.ip || (i.mode === "dhcp" ? "dhcp" : ""), zone: (ctx.zones.find((z) => z.interfaces.includes(i.name)) || {}).name || "", used: used(i.name), target: null, note: "" };
      if (i.unsupportedMode) { row.target = "skip"; row.note = `${i.unsupportedMode}: not converted`; }
      else if (map[i.name] && i.kind === "physical") row.target = map[i.name];
      else if (i.kind === "physical") { if (i.role === "ha") { row.target = "skip"; row.note = "HA link: configure failover manually"; } else { row.target = free.shift() || "skip"; if (row.target === "skip") row.note = "no free target port"; } }
      else if (i.kind === "aggregate") row.target = `Port-channel${++pc}`;
      else if (i.kind === "loopback") { row.target = `Loopback${lo++}`; row.note = "ASA 9.18+ loopback (BGP / management only)"; }
      else if (i.kind === "vlan") row.target = null;
      else if (i.kind === "tunnel") { const g = ctx.vpn.find((v) => v.kind === "ike-gateway" && v.tunnelInterface === i.name); row.target = g ? "crypto-map" : "skip"; row.note = g ? `policy-based crypto map for ${g.name}` : "tunnel without an IKE gateway: not converted"; }
      else { row.target = "skip"; row.note = `${i.kind}: not converted`; }
      rows.push(row); byName[i.name] = row;
    }
    for (const row of rows.filter((r) => r.ctx === ctx.name && r.kind === "vlan" && !r.target)) { const i = ctx.interfaces.find((x) => x.name === row.name); const p = byName[i.parent]; row.target = p && p.target && p.target !== "skip" ? `${p.target}.${i.vlanId}` : "skip"; if (row.target === "skip") row.note = "parent interface not mapped"; }
  }
  return { rows, byName, ports };
}

export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->asa`, TARGET_LIMITS.asa || []); const guide = [];
  const plan = planInterfaces(ir, opts);
  const T = (n) => (plan.byName[n] ? plan.byName[n].target : null);
  const L = [`! Firewall Conversion Tool: ${ir.source.vendor} -> Cisco ASA 9.x. Review FCT-REVIEW remarks and inactive ACEs before use.`];
  const multi = ir.contexts.length > 1;
  if (multi) guide.unshift("Several source contexts: enable multiple context mode (mode multiple), create one context per section and paste each section into its context.");
  ir.contexts.forEach((ctx, ci) => { if (multi) L.push(`! ===== context ${nifClean(ctx.name)} =====`); L.push(...emitContext(ctx, ci)); });
  for (const s of ir.shared.system || []) record(report, "system", s.key, C.MANUAL, "shared setting: set it in the system context");
  for (const f of ir.findings) report.notes.push(f);
  guide.push("Paste into the ASA in configuration mode on a lab unit first (copy to running-config); review every ACE marked inactive with an FCT-REVIEW remark. Replace every <<SET-PSK:...>> placeholder.");
  return { files: { firewall: L.join("\n") + "\n" }, guide, report };

  function emitContext(ctx0) {
    // FortiOS VIPs / IP pools / per-policy NAT -> canonical NAT rules (shared with the MikroTik / VyOS / pfSense renderers)
    const fn = LW.lowerFortiNat(ctx0); for (const x of fn.records) record(report, "natPolicies", x.ref, x.ok ? C.APPROX : C.MANUAL, x.note);
    const ctx = fn.ctx;
    const out = { sys: [], post: [], ifs: [], obj: [], grp: [], tr: [], acl: [], ag: [], nat: [], rt: [], bgp: [], vpn: [], log: [] };
    const namer = makeNamer({ maxLen: 64, clean }); const nm = (n) => namer("obj", n); const trn = makeNamer({ maxLen: 64, clean });
    const aclName = (nif) => `${nif}_access_in`.slice(0, 64);

    // ---------- interfaces, nameif ----------
    const zoneOfIf = new Map(); for (const z of ctx.zones) for (const i of z.interfaces) zoneOfIf.set(i, z.name);
    const nif = new Map(); const nifTaken = new Set();
    const gwFor = (n) => ctx.vpn.find((v) => v.kind === "ike-gateway" && v.tunnelInterface === n);
    for (const i of ctx.interfaces) {
      if (i.kind === "tunnel") continue;
      const z = zoneOfIf.get(i.name); const zs = z ? ctx.zones.find((x) => x.name === z).interfaces.filter((n) => !gwFor(n)) : [];
      let base = nifClean(z && zs.length === 1 ? z : z ? `${z}_${i.name}` : i.name); let n = base; let k = 2; while (nifTaken.has(n.toLowerCase())) n = `${base}_${k++}`; nifTaken.add(n.toLowerCase()); nif.set(i.name, n);
    }
    for (const i of ctx.interfaces) if (i.kind === "tunnel") { const g = gwFor(i.name); if (g && nif.has(g.interface)) nif.set(i.name, nif.get(g.interface)); }
    const extNifs = new Set(ctx.routes.filter((r) => r.destination === "0.0.0.0/0" && r.interface).map((r) => nif.get(r.interface)).filter(Boolean));
    const active = new Set(); // nameifs with an IP (data interfaces with an ACL)
    for (const i of ctx.interfaces) {
      const t = T(i.name); const notes = [];
      if (i.kind === "tunnel") { record(report, "interfaces", i.name, gwFor(i.name) ? C.APPROX : C.UNSUPPORTED, gwFor(i.name) ? `route-based tunnel -> policy-based crypto map on ${nif.get(i.name) || "-"}` : "tunnel without an IKE gateway"); continue; }
      if (!t || t === "skip") { record(report, "interfaces", i.name, plan.byName[i.name] && !plan.byName[i.name].used ? C.APPROX : C.MANUAL, plan.byName[i.name] && plan.byName[i.name].note || "not mapped to a target port"); continue; }
      const n = nif.get(i.name); const e = [`interface ${t}`];
      if (i.description) e.push(` description ${String(i.description).slice(0, 200)}`);
      if (i.kind === "vlan") e.push(` vlan ${i.vlanId}`);
      const member = ctx.interfaces.find((a) => a.kind === "aggregate" && (a.members || []).includes(i.name));
      if (member) { e.push(` channel-group ${String(T(member.name)).replace(/\D/g, "")} mode active`, " no nameif", " no security-level", " no ip address", i.status === "down" ? " shutdown" : " no shutdown", "!"); out.ifs.push(...e); record(report, "interfaces", i.name, C.EXACT, `member of ${T(member.name)}`); continue; }
      if (i.kind === "loopback") notes.push("loopback interfaces need ASA 9.18+ and serve BGP / management only");
      if (i.kind === "aggregate") { const miss = (i.members || []).filter((m) => !ctx.interfaces.some((x) => x.name === m)); if (miss.length) notes.push(`members ${miss.join(",")} are not in the source interface list: add channel-group ${String(t).replace(/\D/g, "")} on the member ports`); }
      if (!i.ip && i.mode !== "dhcp" && !(i.secondary || []).length) { e.push(" no nameif", " no security-level", " no ip address", i.status === "down" ? " shutdown" : " no shutdown", "!"); out.ifs.push(...e); record(report, "interfaces", i.name, C.EXACT, "no address (parent / unused)"); continue; }
      e.push(` nameif ${n}`, ` security-level ${extNifs.has(n) ? 0 : 100}`);
      if (i.mode === "dhcp") e.push(" ip address dhcp setroute"); else { const [ip, m] = cidr(i.ip); e.push(` ip address ${ip} ${m}`); }
      if ((i.secondary || []).length) notes.push("secondary addresses are not supported on ASA interfaces");
      if (i.mtu) out.post.push(`mtu ${n} ${i.mtu}`);
      e.push(i.status === "down" ? " shutdown" : " no shutdown", "!"); out.ifs.push(...e); active.add(n);
      if ((i.allowaccess || []).length) { for (const a of i.allowaccess) { if (a === "ssh") out.post.push(`ssh 0.0.0.0 0.0.0.0 ${n}`); else if (a === "https") out.post.push(`http 0.0.0.0 0.0.0.0 ${n}`); else if (a === "ping") out.post.push(`icmp permit any ${n}`); } notes.push(`management access ${i.allowaccess.join(",")} -> ssh/http/icmp from any on ${n}: narrow the source networks`); }
      record(report, "interfaces", i.name, notes.length ? C.APPROX : C.EXACT, [`-> ${t} nameif ${n}`, ...notes].join("; "));
    }
    if (out.post.some((l) => /^http /.test(l))) out.post.push("http server enable");
    out.ifs.push("same-security-traffic permit inter-interface", "same-security-traffic permit intra-interface");
    for (const z of ctx.zones) record(report, "zones", z.name, C.APPROX, `zone -> nameif ${z.interfaces.map((i) => nif.get(i)).filter(Boolean).join(",") || "-"} (ASA filters by ingress interface ACL)`);
    for (const v of ctx.virtualRouters) record(report, "virtualRouters", v.name, ctx.virtualRouters.length > 1 ? C.MANUAL : C.EXACT, ctx.virtualRouters.length > 1 ? "several virtual routers: ASA single-context routing table (use contexts or VRF-capable platform)" : "global routing table");
    const nifsOf = (list) => { const s = new Set(); for (const x of list) { const z = ctx.zones.find((zz) => zz.name === x); for (const i of z ? z.interfaces : [x]) { const n = nif.get(i); if (n && (active.has(n))) s.add(n); } } return [...s]; };

    // ---------- objects ----------
    // IR name -> { ref: "object X" | "object-group X", bad }. Literal addresses (lowered FortiOS VIP / pool NAT uses the
    // real IP, not an object) get an object on first use.
    const obj = new (class extends Map { get(k) { const v = super.get(k); if (v !== undefined) return v; const m = /^(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?$/.exec(String(k)); if (!m) return undefined; const pl = m[2] ? Number(m[2]) : 32; const n = nm(pl === 32 ? `H-${m[1]}` : `N-${m[1]}-${pl}`); out.obj.push(`object network ${n}`, pl === 32 ? ` host ${m[1]}` : ` subnet ${m[1]} ${cidr(`${m[1]}/${pl}`)[1]}`); const r = { ref: `object ${n}`, n, kind: "obj" }; super.set(k, r); return r; } })();
    const hostOf = new Map();
    for (const a of ctx.addresses) {
      const n = nm(a.name); let line = null; let bad = null; let conf = C.EXACT; const notes = [];
      if (a.type === "ip-netmask") { const [ip, m] = cidr(a.value); line = m === "255.255.255.255" ? ` host ${ip}` : ` subnet ${ip} ${m}`; }
      else if (a.type === "ip-range") { const [s, e] = String(a.value).split("-"); line = ` range ${s} ${e}`; }
      else if (a.type === "fqdn") { line = ` fqdn v4 ${a.value}`; notes.push("FQDN object: needs DNS on the ASA (dns domain-lookup); ACLs only"); conf = C.APPROX; }
      else bad = `${a.type} address has no ASA object form`;
      if (n !== a.name) { notes.push(`renamed to ${n}`); conf = conf === C.EXACT ? C.APPROX : conf; }
      if (bad) { obj.set(a.name, { bad }); record(report, "addresses", a.name, C.UNSUPPORTED, bad); continue; }
      out.obj.push(`object network ${n}`, line, ...(a.description ? [` description ${String(a.description).slice(0, 200)}`] : [])); obj.set(a.name, { ref: `object ${n}`, n, kind: "obj" });
      record(report, "addresses", a.name, conf, notes.join("; "));
    }
    const doGroup = (g, depth = 0) => {
      if (obj.has(g.name)) return obj.get(g.name);
      const n = nm(g.name); obj.set(g.name, { bad: "group recursion" });
      if (g.exclude && g.exclude.length) { const r = { bad: `exclusion ${g.exclude.join(",")} (ASA groups cannot exclude)` }; obj.set(g.name, r); record(report, "addressGroups", g.name, C.MANUAL, `${r.bad}; rules using it are inactive for review`); return r; }
      const lines = []; const bad = [];
      for (const m of g.members) { let r = obj.get(m); if (!r) { const sub = ctx.addressGroups.find((x) => x.name === m); if (sub && depth < 10) r = doGroup(sub, depth + 1); } if (!r || r.bad) { bad.push(`member ${m}${r && r.bad ? `: ${r.bad}` : " not defined"}`); continue; } lines.push(r.kind === "obj" ? ` network-object object ${r.n}` : ` group-object ${r.n}`); }
      if (!lines.length) { const r = { bad: `group ${g.name} has no convertible members` }; obj.set(g.name, r); record(report, "addressGroups", g.name, C.MANUAL, [r.bad, ...bad].join("; ")); return r; }
      out.grp.push(`object-group network ${n}`, ...(g.description ? [` description ${String(g.description).slice(0, 200)}`] : []), ...lines); const r = { ref: `object-group ${n}`, n, kind: "grp" }; obj.set(g.name, r);
      record(report, "addressGroups", g.name, bad.length ? C.APPROX : C.EXACT, bad.join("; ")); return r;
    };
    ctx.addressGroups.forEach((g) => doGroup(g));
    // services
    // "__port:P/proto" (the external port of a lowered FortiOS VIP) gets a service object on first use
    const svc = new (class extends Map { get(k) { const v = super.get(k); if (v !== undefined) return v; const m = /^__port:(\d+)(?:-(\d+))?\/(tcp|udp)$/.exec(String(k)); if (!m) return undefined; const n = nm(`${m[3]}-${m[1]}${m[2] ? `-${m[2]}` : ""}`); out.obj.push(`object service ${n}`, ` service ${m[3]} destination ${m[2] ? `range ${m[1]} ${m[2]}` : `eq ${m[1]}`}`); const r = { ref: `object ${n}`, n, kind: "obj" }; super.set(k, r); return r; } })();
    const specOf = (s) => {
      if (s.protocol === "ports") { const out = []; for (const p of ["tcp", "udp", "sctp"]) for (const e of s[p] || []) { const one = (v, kw) => { if (!v) return ""; const [a, b] = String(v).split("-"); return b && b !== a ? ` ${kw} range ${a} ${b}` : ` ${kw} eq ${a}`; }; out.push(`${p}${one(e.src, "source")}${e.dst === "1-65535" ? "" : one(e.dst, "destination")}`); } return out; }
      if (s.protocol === "icmp") return [`icmp${s.icmpType != null ? ` ${s.icmpType}${s.icmpCode != null ? ` ${s.icmpCode}` : ""}` : ""}`];
      if (s.protocol === "ip") return [s.ipProtocol === 0 || s.ipProtocol === "0" ? "ip" : `${s.ipProtocol}`];
      return null;
    };
    // PAN-OS predefined services referenced by name
    const PREDEF = { "service-http": ["tcp destination eq 80", "tcp destination eq 8080"], "service-https": ["tcp destination eq 443"] };
    const usedSvc = new Set([...ctx.securityPolicies.flatMap((p) => p.services || []), ...ctx.serviceGroups.flatMap((g) => g.members || [])]);
    for (const [pn, sp] of Object.entries(PREDEF)) if (usedSvc.has(pn) && !ctx.services.some((x) => x.name === pn)) { const n = nm(pn); if (sp.length === 1) { out.obj.push(`object service ${n}`, ` service ${sp[0]}`); svc.set(pn, { ref: `object ${n}`, n, kind: "obj" }); } else { out.grp.push(`object-group service ${n}`, ...sp.map((x) => ` service-object ${x}`)); svc.set(pn, { ref: `object-group ${n}`, n, kind: "grp" }); } record(report, "services", pn, C.EXACT, `PAN-OS predefined ${pn} -> ${sp.join(", ")}`); }
    for (const s of ctx.services) {
      const sp = specOf(s); const n = nm(s.name);
      if (!sp || !sp.length) { svc.set(s.name, { bad: `service ${s.name}: ${s.reason || s.raw || s.protocol} not convertible` }); record(report, "services", s.name, C.UNSUPPORTED, `${s.reason || s.raw || s.protocol}: no ASA service form`); continue; }
      if (sp.length === 1) { out.obj.push(`object service ${n}`, ` service ${sp[0]}`); svc.set(s.name, { ref: `object ${n}`, n, kind: "obj" }); }
      else { out.grp.push(`object-group service ${n}`, ...sp.map((x) => ` service-object ${x}`)); svc.set(s.name, { ref: `object-group ${n}`, n, kind: "grp" }); }
      record(report, "services", s.name, n !== s.name ? C.APPROX : C.EXACT, n !== s.name ? `renamed to ${n}` : sp.length > 1 ? "several protocols/ports -> service object-group" : "");
    }
    const doSvcGroup = (g, depth = 0) => {
      if (svc.has(g.name)) return svc.get(g.name);
      const n = nm(g.name); svc.set(g.name, { bad: "recursion" }); const lines = []; const bad = [];
      for (const m of g.members) { let r = svc.get(m); if (!r) { const sub = ctx.serviceGroups.find((x) => x.name === m); if (sub && depth < 10) r = doSvcGroup(sub, depth + 1); } if (!r || r.bad) { bad.push(`member ${m}${r && r.bad ? `: ${r.bad}` : " not defined"}`); continue; } lines.push(r.kind === "obj" ? ` service-object object ${r.n}` : ` group-object ${r.n}`); }
      if (!lines.length) { const r = { bad: `service group ${g.name} has no convertible members` }; svc.set(g.name, r); record(report, "serviceGroups", g.name, C.MANUAL, [r.bad, ...bad].join("; ")); return r; }
      out.grp.push(`object-group service ${n}`, ...lines); const r = { ref: `object-group ${n}`, n, kind: "grp" }; svc.set(g.name, r); record(report, "serviceGroups", g.name, bad.length ? C.APPROX : C.EXACT, bad.join("; ")); return r;
    };
    ctx.serviceGroups.forEach((g) => doSvcGroup(g));
    for (const a of ctx.applications || []) record(report, "applications", a.name || a.key, C.UNSUPPORTED, "custom application: ASA has no App-ID (use Firepower / FTD)");
    // schedules
    const tr = new Map();
    const dayList = (days) => { const d = new Set(days); if (d.size === 7) return "daily"; if (d.size === 5 && !d.has("saturday") && !d.has("sunday")) return "weekdays"; if (d.size === 2 && d.has("saturday") && d.has("sunday")) return "weekend"; return [...d].map((x) => DAYN[x] || x).join(" "); };
    const abs = (s) => { const m = /^(\d\d:\d\d) (\d{4})\/(\d\d)\/(\d\d)$/.exec(s || ""); return m ? `${m[1]} ${Number(m[4])} ${MONTHS[Number(m[3]) - 1]} ${m[2]}` : null; };
    const periodic = (s) => ` periodic ${dayList(s.days || [])} ${s.start} to ${s.end === "00:00" ? "23:59" : s.end}`;
    for (const s of ctx.schedules) {
      if (s.derived) continue;
      const n = trn("tr", s.name); let lines = []; let bad = null;
      if (s.type === "recurring") lines = [periodic(s)];
      else if (s.type === "onetime") { const a = abs(s.start), b = abs(s.end); if (a && b) lines = [` absolute start ${a} end ${b}`]; else bad = "date format not understood"; }
      else if (s.type === "group") { const mem = s.members.map((m) => ctx.schedules.find((x) => x.name === m)).filter(Boolean); if (mem.every((m) => m.type === "recurring")) lines = mem.map(periodic); else bad = "group with one-time members: ASA time-ranges take one absolute window"; }
      if (bad || !lines.length) { tr.set(s.name, { bad: bad || "empty" }); record(report, "schedules", s.name, C.MANUAL, bad || "empty schedule"); continue; }
      out.tr.push(`time-range ${n}`, ...lines); tr.set(s.name, { n });
      record(report, "schedules", s.name, C.EXACT, s.type === "group" ? "schedule group -> one time-range with several periodic entries" : "");
    }
    for (const s of ctx.schedules.filter((x) => x.derived)) record(report, "schedules", s.name, C.EXACT, `part of time-range ${s.derived}`);

    // ---------- NAT (pre-pass for real-address rewrite) ----------
    const rules = ctx.natPolicies.filter((r) => r.kind === "rule");
    const rewrites = []; // pre-NAT destination -> real address (+ port)
    for (const r of rules) {
      if (!r.enabled) continue;
      if (r.dnat && r.destinations.length === 1 && r.destinations[0] !== "any") rewrites.push({ pre: r.destinations[0], real: r.dnat.address, port: r.dnat.port, from: r.from, svc: r.service });
      if (r.snat && r.snat.type === "static" && r.snat.bidirectional !== false && r.sources.length === 1) rewrites.push({ pre: r.snat.address, real: r.sources[0], port: null, from: r.to });
    }
    const same = (x, y) => { if (x === y) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [y]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };

    // ---------- security policies -> interface ACLs ----------
    const svcProto = (name) => { const sd = ctx.services.find((x) => x.name === name); return sd && sd.protocol === "ports" && !(sd.tcp || []).length && (sd.udp || []).length ? "udp" : "tcp"; };
    const portObj = (port, pr) => { const k = `__port:${port}/${pr}`; if (!svc.has(k)) { const n = nm(`${pr}-${port}-real`); out.obj.push(`object service ${n}`, ` service ${pr} destination eq ${port}`); svc.set(k, { ref: `object ${n}`, n, kind: "obj" }); } return svc.get(k).n; };
    const acl = new Map(); // nameif -> lines
    const allNifs = [...active];
    const zoneNets = (z) => { const zi = (ctx.zones.find((x) => x.name === z) || { interfaces: [z] }).interfaces; if (ctx.routes.some((r) => r.destination === "0.0.0.0/0" && zi.includes(r.interface))) return null; const nets = []; for (const i of ctx.interfaces) if (zi.includes(i.name) && i.ip) { const c = A.cidrRange(i.ip); if (c) nets.push(`${A.n2ip(c[0])}/${i.ip.split("/")[1]}`); } for (const r of ctx.routes) if (zi.includes(r.interface) && !r.blackhole) nets.push(r.destination); return nets.length ? [...new Set(nets)] : null; };
    const inlineGrp = (base, kind, members) => { const n = nm(base); out.grp.push(`object-group ${kind} ${n}`, ...members); return `object-group ${n}`; };
    for (const p of ctx.securityPolicies) {
      const bad = [], notes = []; let conf = C.EXACT;
      if (p.sourceNegate || p.destinationNegate) bad.push("negated source / destination (ASA ACLs cannot negate)");
      if (p.serviceNegate) bad.push("negated service");
      if ((p.users || []).length) bad.push(`user match ${p.users.join(",")} (identity firewall not converted)`);
      if ((p.urlCategories || []).length) bad.push("URL categories");
      if (p.internetService) bad.push("internet service (ISDB)");
      // addresses
      const addrSpec = (list, base) => {
        if (!list.length || list.includes("any") || list.includes("all")) return "any4";
        const refs = []; for (const n of list) { const r = obj.get(n); if (!r || r.bad) { bad.push(r ? r.bad : `address ${n} not defined`); continue; } refs.push(r); }
        if (!refs.length) return "any4";
        if (refs.length === 1) return refs[0].ref;
        return inlineGrp(base, "network", refs.map((r) => (r.kind === "obj" ? ` network-object object ${r.n}` : ` group-object ${r.n}`)));
      };
      // pre-NAT -> real destinations (ASA ACLs use real addresses)
      let dsts = [...p.destinations]; let services = [...p.services];
      if (!dsts.includes("any")) for (const w of rewrites) {
        if (!dsts.some((d) => same(d, w.pre))) continue;
        dsts = dsts.map((d) => (same(d, w.pre) ? w.real : d)); notes.push(`destination ${w.pre} -> real ${w.real} (ASA ACLs match real addresses)`); conf = C.APPROX;
        if (w.port && w.svc && w.svc !== "any" && services.some((s) => LW.sameSvc(ctx, s, w.svc))) { const pr = /^__port:/.test(w.svc) ? w.svc.split("/")[1] : svcProto(w.svc); services = services.map((s) => (LW.sameSvc(ctx, s, w.svc) ? `__port:${w.port}/${pr}` : s)); notes.push(`service ${w.svc.replace(/^__port:/, "")} -> real port ${w.port}`); }
      }
      dsts = [...new Set(dsts)];
      // egress zone narrowing
      let dstOverride = null;
      if ((dsts.includes("any") || !dsts.length) && p.toInterfaces.length && !p.toInterfaces.includes("any")) {
        const nets = p.toInterfaces.map(zoneNets);
        if (nets.every(Boolean)) { const flat = [...new Set(nets.flat())]; const members = flat.map((c) => { const [ip, m] = cidr(c); return m === "255.255.255.255" ? ` network-object host ${ip}` : ` network-object ${ip} ${m}`; }); dsts = ["__grp"]; dstOverride = inlineGrp(`${p.name}-to-${p.toInterfaces.join("_")}`, "network", members); notes.push(`to ${p.toInterfaces.join(",")} with destination any -> networks routed to it (${flat.join(", ")})`); conf = C.APPROX; }
        else { notes.push(`to ${p.toInterfaces.join(",")} with destination any: ASA ACLs have no egress zone; the ACE also matches traffic to other interfaces`); conf = C.APPROX; }
      }
      // route-based tunnel ingress becomes the crypto interface: narrow source any to the networks behind the tunnel(s)
      let srcOverride = null;
      const tunIn = p.fromInterfaces.length && !p.fromInterfaces.includes("any") && p.fromInterfaces.every((z) => { const zi = (ctx.zones.find((x) => x.name === z) || { interfaces: [z] }).interfaces; return zi.length && zi.every((n) => (ctx.interfaces.find((i) => i.name === n) || {}).kind === "tunnel"); });
      if (tunIn && (!p.sources.length || p.sources.includes("any"))) {
        const nets = p.fromInterfaces.map(zoneNets);
        if (nets.every(Boolean)) { const flat = [...new Set(nets.flat())]; srcOverride = inlineGrp(`${p.name}-from-${p.fromInterfaces.join("_")}`, "network", flat.map((c) => { const [ip, m] = cidr(c); return m === "255.255.255.255" ? ` network-object host ${ip}` : ` network-object ${ip} ${m}`; })); notes.push(`from tunnel ${p.fromInterfaces.join(",")} with source any -> networks routed into the tunnel (${flat.join(", ")}); the ACE sits on the crypto interface`); conf = C.APPROX; }
        else bad.push(`from tunnel ${p.fromInterfaces.join(",")} with source any: on ASA this would open the crypto interface to everything`);
      }
      const src = srcOverride || addrSpec(p.sources, `${p.name}-src`); const dst = dstOverride || addrSpec(dsts, `${p.name}-dst`);
      // services
      let svcSpec = "ip";
      const appDefault = services.includes("application-default");
      if ((p.applications || []).length) {
        const unm = p.applications.filter((a) => !APP[a]);
        if (appDefault && !unm.length) { const sl = p.applications.flatMap((a) => APP[a]).map(([pr, port]) => ` service-object ${pr}${port ? pr === "icmp" ? ` ${port}` : ` destination eq ${port}` : ""}`); svcSpec = inlineGrp(`${p.name}-apps`, "service", [...new Set(sl)]); notes.push(`App-ID ${p.applications.join(",")} -> ports only (no App-ID on ASA)`); conf = C.APPROX; services = []; }
        else bad.push(`App-ID ${p.applications.join(",")} (no ASA equivalent${appDefault ? "" : "; rule matches by port"})`);
      }
      services = services.filter((s) => s !== "application-default");
      if (services.length && !services.includes("any") && !services.includes("ALL")) {
        const lines = []; let single = null;
        for (const s of services) {
          if (s.startsWith("__port:")) { const [port, pr] = s.slice(7).split("/"); portObj(port, pr); const r = svc.get(`__port:${port}/${pr}`); lines.push(` service-object object ${r.n}`); single = r; continue; }
          const r = svc.get(s); if (!r || r.bad) { bad.push(r ? r.bad : `service ${s} not defined`); continue; }
          lines.push(r.kind === "obj" ? ` service-object object ${r.n}` : ` group-object ${r.n}`); single = r;
        }
        if (lines.length === 1) svcSpec = single.ref; else if (lines.length > 1) svcSpec = inlineGrp(`${p.name}-svc`, "service", lines);
      }
      // schedule
      let trSpec = ""; if (p.schedule && p.schedule !== "always") { const t = tr.get(p.schedule); if (!t || t.bad) bad.push(`schedule ${p.schedule} ${t ? t.bad : "not defined"}`); else trSpec = ` time-range ${t.n}`; }
      if (p.sourceAction && /reset/.test(p.sourceAction)) { notes.push("reset action -> deny (ASA: service resetinbound / resetoutside are global)"); conf = C.APPROX; }
      if (p.profiles && Object.keys(p.profiles).length) { notes.push("security profiles not converted (ASA has no UTM profiles)"); conf = C.APPROX; }
      let ing = p.fromInterfaces.length && !p.fromInterfaces.includes("any") ? nifsOf(p.fromInterfaces) : allNifs;
      if (!ing.length) { bad.push(`source zone ${p.fromInterfaces.join(",")} has no mapped interface`); ing = []; }
      const enabled = p.enabled && !bad.length;
      const act = p.action === "accept" ? "permit" : "deny";
      const ace = `extended ${act} ${svcSpec} ${src} ${dst}${trSpec}${p.log === "all" ? " log" : ""}${enabled ? "" : " inactive"}`;
      const rem = `${p.name}${bad.length ? ` FCT-REVIEW: ${bad.join("; ")}` : ""}`.replace(/\s+/g, " ").slice(0, 100);
      for (const n of ing) { if (!acl.has(n)) acl.set(n, []); acl.get(n).push(`access-list ${aclName(n)} remark ${rem}`, `access-list ${aclName(n)} ${ace}`); }
      if (ing.length > 1) notes.push(`ACE in ${ing.length} interface ACLs (${ing.join(",")})`);
      record(report, "securityPolicies", p.name, bad.length ? C.MANUAL : conf, [bad.length ? `emitted INACTIVE: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }
    for (const n of allNifs) { const l = acl.get(n) || []; if (!l.length) l.push(`access-list ${aclName(n)} remark FCT: no rule enters through ${n}`, `access-list ${aclName(n)} extended deny ip any4 any4`); out.acl.push(...l); out.ag.push(`access-group ${aclName(n)} in interface ${n}`); }

    // ---------- NAT rules -> twice NAT ----------
    const nifOrAny = (zs) => { if (!zs || !zs.length || zs.includes("any")) return "any"; const n = nifsOf(zs); return n.length === 1 ? n[0] : "any"; };
    const nifForAddr = (name) => { const sp = A.expand(ctx, [name]); if (!sp || A.isAny(sp)) return null; let best = null; const cand = [...ctx.interfaces.filter((i) => i.ip && nif.get(i.name)).map((i) => ({ r: A.cidrRange(i.ip), len: Number(i.ip.split("/")[1]), n: nif.get(i.name) })), ...ctx.routes.filter((r) => !r.blackhole && nif.get(r.interface)).map((r) => ({ r: A.cidrRange(r.destination), len: Number(r.destination.split("/")[1]), n: nif.get(r.interface) }))].filter((x) => x.r); for (const [a, b] of sp) for (const c of cand) if (a >= c.r[0] && b <= c.r[1] && (!best || c.len > best.len)) best = c; return best ? best.n : null; };
    let natN = 0;
    for (const r of ctx.natPolicies) {
      if (r.kind !== "rule") { record(report, "natPolicies", r.name || r.kind, C.MANUAL, `FortiOS-native NAT (${r.kind}) left after lowering (central SNAT or unsupported VIP type): rebuild as object / twice NAT`); continue; }
      const bad = [], notes = []; let conf = C.EXACT; natN++;
      const ref1 = (list, base) => { if (!list.length || list.includes("any") || A.isAny(A.expand(ctx, list) || [])) return "any"; const refs = list.map((n) => obj.get(n)).filter((x) => x && !x.bad); if (refs.length !== list.length) { bad.push(`address ${list.join(",")} not convertible`); return "any"; } return refs.length === 1 ? refs[0].n : inlineGrp(base, "network", refs.map((x) => (x.kind === "obj" ? ` network-object object ${x.n}` : ` group-object ${x.n}`))).replace(/^object-group /, ""); };
      const real = ref1(r.sources, `${r.name}-nsrc`); const dst = ref1(r.destinations, `${r.name}-ndst`);
      let ri = nifOrAny(r.from), mi = nifOrAny(r.to);
      if (r.dnat) { const real = nifForAddr(r.dnat.address); if (real) mi = real; else notes.push("interface of the real destination not found: nat (..,any)"); } // destination NAT: mapped side is where the real server lives
      let srcPart;
      const s = r.snat;
      if (!s) srcPart = `source static ${real} ${real}`;
      else if (s.type === "interface") { const n = nif.get(s.interface) || (mi !== "any" ? mi : null); if (!n) bad.push("interface PAT without a mapped egress interface"); else mi = n; srcPart = `source dynamic ${real} interface`; }
      else if (s.type === "pool") { const refs = s.addresses.map((a) => obj.get(a)).filter((x) => x && !x.bad); if (!refs.length) { bad.push("NAT pool not convertible"); srcPart = `source dynamic ${real} interface`; } else { const pool = refs.length === 1 ? refs[0].n : inlineGrp(`${r.name}-pool`, "network", refs.map((x) => ` network-object object ${x.n}`)).replace(/^object-group /, ""); const sz = A.expand(ctx, s.addresses); const one = sz && sz.length === 1 && sz[0][0] === sz[0][1]; srcPart = s.pat && !one ? `source dynamic ${real} pat-pool ${pool}` : `source dynamic ${real} ${pool}`; if (s.fallback) srcPart += " interface"; } }
      else if (s.type === "static") { const m = obj.get(s.address); if (!m || m.bad) { bad.push(`mapped address ${s.address} not convertible`); srcPart = `source static ${real} ${real}`; } else srcPart = `source static ${real} ${m.n}${s.bidirectional === false ? " unidirectional" : ""}`; }
      let dstPart = "";
      if (r.dnat) { const ra = obj.get(r.dnat.address); if (!ra || ra.bad || dst === "any") bad.push(`destination NAT ${r.dnat.address} needs an original destination object`); else dstPart = ` destination static ${dst} ${ra.n}`; }
      else if (dst !== "any") dstPart = ` destination static ${dst} ${dst}`;
      let svcPart = "";
      if (r.service && r.service !== "any") { const sv = svc.get(r.service); if (!sv || sv.bad || sv.kind !== "obj") { bad.push(`NAT service ${r.service} must be a single service object on ASA`); } else if (r.dnat && r.dnat.port) { const n = portObj(r.dnat.port, svcProto(r.service)); svcPart = ` service ${sv.n} ${n}`; } else svcPart = ` service ${sv.n} ${sv.n}`; }
      else if (r.dnat && r.dnat.port) { notes.push("port translation without an original service: not converted"); conf = C.APPROX; }
      if (!s && !r.dnat) notes.push("no-NAT rule -> identity twice NAT");
      const tail = !s && !r.dnat && dstPart ? " no-proxy-arp route-lookup" : "";
      if (ri === "any" && mi === "any" && s && s.type === "interface") bad.push("interface PAT needs a specific egress interface");
      const line = `nat (${ri},${mi}) ${natN} ${srcPart}${dstPart}${svcPart}${tail}${r.enabled && !bad.length ? "" : " inactive"} description ${r.name}${bad.length ? ` FCT-REVIEW: ${bad.join("; ")}` : ""}`.replace(/\s+/g, " ").slice(0, 400);
      out.nat.push(line);
      if (ri === "any" || mi === "any") { notes.push("zone with several interfaces (or any) -> nat (any,...)"); if (conf === C.EXACT) conf = C.APPROX; }
      record(report, "natPolicies", r.name, bad.length ? C.MANUAL : conf, [bad.length ? `emitted INACTIVE: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }

    // ---------- routes ----------
    for (const r of ctx.routes) {
      const ref = r.name || r.destination; const [ip, m] = cidr(r.destination);
      if (r.enabled === false) { record(report, "routes", ref, C.APPROX, "disabled route not emitted"); continue; }
      if (r.blackhole) { out.rt.push(`! FCT-REVIEW blackhole route ${r.destination}: ASA has no null route; use an ACL deny or route to a dead next hop`); record(report, "routes", ref, C.MANUAL, "blackhole route: no ASA null0 route"); continue; }
      const it = ctx.interfaces.find((i) => i.name === r.interface);
      if (it && it.kind === "tunnel") { const n = nif.get(r.interface); const dr = ctx.routes.find((x) => x.destination === "0.0.0.0/0" && nif.get(x.interface) === n && x.gateway); if (dr) { out.rt.push(`route ${n} ${ip} ${m} ${dr.gateway} ${r.distance || 1}`); record(report, "routes", ref, C.APPROX, `tunnel route -> via ${n} next hop ${dr.gateway} (crypto map encrypts by ACL)`); } else record(report, "routes", ref, C.APPROX, "tunnel route: covered by the crypto map interface routing; add a route if the default route does not cover it"); continue; }
      const n = nif.get(r.interface) || (r.gateway ? [...nif.entries()].find(([k]) => { const i = ctx.interfaces.find((x) => x.name === k); const c = i && i.ip && A.cidrRange(i.ip); const g = A.ip2n(r.gateway); return c && g !== null && g >= c[0] && g <= c[1]; })?.[1] : null);
      if (!n || !r.gateway) { record(report, "routes", ref, C.MANUAL, `route ${r.destination}: needs a next hop and a mapped interface`); continue; }
      const d = Math.min(Math.max(Number(r.distance) || 1, 1), 254);
      out.rt.push(`route ${n} ${ip} ${m} ${r.gateway} ${d}`); record(report, "routes", ref, d !== (Number(r.distance) || 1) ? C.APPROX : C.EXACT, d !== (Number(r.distance) || 1) ? `distance clamped to ${d}` : "");
    }
    // ---------- BGP ----------
    for (const d of ctx.dynamicRouting) {
      if (d.kind !== "bgp" || d.unsupported) { record(report, "dynamicRouting", d.name || d.kind, C.MANUAL, `${d.kind}: not converted`); continue; }
      const b = [`router bgp ${d.as}`, " bgp log-neighbor-changes", ...(d.routerId ? [` bgp router-id ${d.routerId}`] : []), " address-family ipv4 unicast"];
      for (const n of d.neighbors) { b.push(`  neighbor ${n.ip} remote-as ${n.remoteAs}`); if (n.multihop) b.push(`  neighbor ${n.ip} ebgp-multihop 255`); if (n.description) b.push(`  neighbor ${n.ip} description ${String(n.description).slice(0, 80)}`); b.push(`  neighbor ${n.ip} activate`); }
      for (const net of d.networks || []) { const [ip, m] = cidr(net); b.push(`  network ${ip} mask ${m}`); }
      for (const rd of d.redistribute || []) if (["static", "connected"].includes(rd.source)) b.push(`  redistribute ${rd.source}`);
      b.push("  no auto-summary", " exit-address-family"); out.bgp.push(...b);
      record(report, "dynamicRouting", d.name || "bgp", (d.redistribute || []).some((x) => x.routeMap) ? C.APPROX : C.EXACT, (d.redistribute || []).some((x) => x.routeMap) ? "route-map filters on redistribution not converted" : "");
    }
    // ---------- VPN: crypto map per peer ----------
    const ikePol = new Map(); let mapSeq = 0; const mapIfs = new Set(); const ikeOn = { 1: new Set(), 2: new Set() };
    for (const g of ctx.vpn.filter((v) => v.kind === "ike-gateway")) {
      const bad = [], notes = []; let conf = C.APPROX;
      const n = nif.get(g.interface); if (!n) bad.push(`local interface ${g.interface || "-"} not mapped`);
      if (g.type === "dynamic") bad.push("dynamic peer: use a dynamic crypto map");
      if (g.authmethod === "signature") bad.push("certificate authentication: set trustpoints manually");
      const v = g.ikeVersion === "1" ? 1 : 2; ikeOn[v].add(n);
      for (const p of g.proposals.filter((x) => !/^unsupported:/.test(x))) { const { e, h } = split(p); for (const dh of g.dhGroups) { const k = `${v}|${e}|${h}|${dh}|${g.lifetime}`; if (!ikePol.has(k)) ikePol.set(k, { v, e, h, dh, life: g.lifetime }); } }
      const p2s = ctx.vpn.filter((t) => t.kind === "ipsec-tunnel" && t.phase1 === g.name);
      const mapName = `${n || "outside"}_map`; const seq = (++mapSeq) * 10; const cacl = `${clean(g.name).slice(0, 50)}-cryptomap`;
      const selSpec = (x) => { if (!x || x === "0.0.0.0/0") return "any4"; if (typeof x === "object") { const r = obj.get(x.name); if (r && !r.bad) return r.ref; notes.push(`selector ${x.name} not convertible: any4 used`); return "any4"; } const [ip, m] = cidr(x); return m === "255.255.255.255" ? `host ${ip}` : `${ip} ${m}`; };
      for (const t of p2s) out.vpn.push(`access-list ${cacl} extended permit ip ${selSpec(t.local)} ${selSpec(t.remote)}`);
      if (!p2s.length) bad.push("no phase2 selectors");
      const t0 = p2s[0] || { proposals: [], pfs: false, dhGroups: [], lifetime: 3600 };
      const tsName = `${clean(g.name).slice(0, 50)}-p2`;
      if (v === 2) { const lines = [`crypto ipsec ikev2 ipsec-proposal ${tsName}`]; for (const p of t0.proposals.filter((x) => !/^unsupported:/.test(x))) { const { e, h } = split(p); lines.push(` protocol esp encryption ${ENC[e] || e}`, ` protocol esp integrity ${/gcm/.test(e) ? "null" : ESPI[h] || h}`); } out.vpn.push(...lines); }
      else { const p = t0.proposals[0] || "aes256-sha256"; const { e, h } = split(p); if (/gcm/.test(e)) bad.push("AES-GCM with IKEv1 is not supported on ASA"); out.vpn.push(`crypto ipsec ikev1 transform-set ${tsName} ${V1E[e] || e} ${V1TH[h] || h}`); }
      const m = [`crypto map ${mapName} ${seq} match address ${cacl}`, `crypto map ${mapName} ${seq} set peer ${g.remoteGw || "0.0.0.0"}`, `crypto map ${mapName} ${seq} set ${v === 2 ? "ikev2 ipsec-proposal" : "ikev1 transform-set"} ${tsName}`];
      if (t0.pfs && t0.dhGroups.length) m.push(`crypto map ${mapName} ${seq} set pfs group${t0.dhGroups[0]}`);
      m.push(`crypto map ${mapName} ${seq} set security-association lifetime seconds ${t0.lifetime || 3600}`);
      out.vpn.push(...m); if (n) mapIfs.add(`crypto map ${mapName} interface ${n}`);
      out.vpn.push(`tunnel-group ${g.remoteGw} type ipsec-l2l`, `tunnel-group ${g.remoteGw} ipsec-attributes`, ...(v === 2 ? [` ikev2 remote-authentication pre-shared-key <<SET-PSK:${g.name}>>`, ` ikev2 local-authentication pre-shared-key <<SET-PSK:${g.name}>>`] : [` ikev1 pre-shared-key <<SET-PSK:${g.name}>>`]));
      if (g.mode === "aggressive") notes.push("aggressive mode: set it under the tunnel-group (ikev1) manually");
      if (p2s.length > 1 && v === 1) notes.push("several selectors on one IKEv1 crypto map entry: one SA per crypto ACL line");
      if (new Set(p2s.map((t) => JSON.stringify([t.proposals, t.pfs, t.lifetime]))).size > 1) notes.push("phase2 parameters differ between selectors: the first selector's proposal is used");
      notes.push(`route-based tunnel -> policy-based crypto map ${mapName} ${seq}; PSK placeholder <<SET-PSK:${g.name}>> must be replaced`);
      record(report, "vpn", g.name, bad.length ? C.MANUAL : conf, [bad.length ? `needs work: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
      for (const t of p2s) record(report, "vpn", t.name, C.EXACT, `crypto ACL ${cacl} entry`);
    }
    for (const v of ctx.vpn.filter((x) => x.kind !== "ike-gateway" && x.kind !== "ipsec-tunnel")) record(report, "vpn", v.name, C.MANUAL, v.reason || `${v.kind}: not converted`);
    let pr = 0; const pol = [];
    for (const k of [...ikePol.values()]) { pr += 10; const enc = ENC[k.e] || k.e; if (k.v === 2) pol.push(`crypto ikev2 policy ${pr}`, ` encryption ${enc}`, ` integrity ${/gcm/.test(k.e) ? "null" : INT[k.h] || k.h}`, ` group ${k.dh}`, ` prf ${INT[k.h] || "sha256"}`, ` lifetime seconds ${k.life}`); else pol.push(`crypto ikev1 policy ${pr}`, " authentication pre-share", ` encryption ${enc}`, ` hash ${V1H[k.h] || k.h}`, ` group ${k.dh}`, ` lifetime ${k.life}`); }
    if (ikePol.size) { out.vpn.unshift(...pol); out.vpn.push(...mapIfs, ...[...ikeOn[2]].filter(Boolean).map((n) => `crypto ikev2 enable ${n}`), ...[...ikeOn[1]].filter(Boolean).map((n) => `crypto ikev1 enable ${n}`), "no sysopt connection permit-vpn"); guide.push("VPN: 'no sysopt connection permit-vpn' is set so decrypted traffic is checked by the interface ACL, as in the source policy."); }

    // ---------- system / logging / rest ----------
    for (const s of ctx.system) {
      if (s.key === "hostname") { const h = String(s.value).replace(/[^A-Za-z0-9-]/g, "-").slice(0, 63); out.sys.unshift(`hostname ${h}`); record(report, "system", "hostname", h === s.value ? C.EXACT : C.APPROX, h === s.value ? "" : `sanitized to ${h}`); }
      else if (s.key === "dns") { const ext = [...extNifs][0] || allNifs[0]; out.sys.push(...(ext ? [`dns domain-lookup ${ext}`] : []), "dns server-group DefaultDNS", ...s.servers.slice(0, 6).map((x) => ` name-server ${x}`), ...(s.domain ? [` domain-name ${s.domain}`] : [])); record(report, "system", "dns", C.EXACT); }
      else if (s.key === "ntp") { out.sys.push(...s.servers.map((x) => `ntp server ${x}`)); record(report, "system", "ntp", C.EXACT, "NTP servers are reached through the route table (set source interface if needed)"); }
      else if (s.key === "timezone") { record(report, "system", "timezone", C.MANUAL, `timezone ${s.value}: set 'clock timezone <name> <offset>' and summer-time manually`); }
      else record(report, "system", s.key, C.MANUAL, `${s.key}: not converted`);
    }
    for (const m of ctx.management) record(report, "management", m.key, C.MANUAL, `${m.key}: configure Management0/0 and management-access manually`);
    const logs = ctx.logging.filter((l) => l.key === "syslog");
    if (logs.length) { out.log.push("logging enable", "logging timestamp", "logging trap informational"); const f = logs.find((l) => FAC[l.facility]); if (f) out.log.push(`logging facility ${FAC[f.facility]}`); }
    for (const l of ctx.logging) {
      if (l.key !== "syslog") { record(report, "logging", l.key, C.MANUAL, `${l.key}: not converted`); continue; }
      const ip = A.ip2n(l.server); let n = null; if (ip !== null) { for (const i of ctx.interfaces) { const c = i.ip && A.cidrRange(i.ip); if (c && ip >= c[0] && ip <= c[1]) n = nif.get(i.name); } if (!n) { const best = ctx.routes.filter((r) => { const c = A.cidrRange(r.destination); return c && ip >= c[0] && ip <= c[1] && nif.get(r.interface); }).sort((a, b) => Number(b.destination.split("/")[1]) - Number(a.destination.split("/")[1]))[0]; n = best ? nif.get(best.interface) : null; } }
      if (!n) { record(report, "logging", l.server, C.MANUAL, "syslog server: interface toward it not found"); continue; }
      out.log.push(`logging host ${n} ${l.server}${l.mode === "tcp" ? ` tcp/${l.port || 1470}` : Number(l.port) && Number(l.port) !== 514 ? ` udp/${l.port}` : ""}`); record(report, "logging", l.server, C.EXACT);
    }
    for (const u of ctx.users) record(report, "users", u.name || u.key, C.MANUAL, "users / authentication: recreate on the ASA (aaa) manually");
    for (const p of ctx.profiles) record(report, "profiles", p.name || p.key, C.UNSUPPORTED, "security profiles have no ASA equivalent (use Firepower / FTD)");
    for (const h of ctx.ha) record(report, "ha", h.key, C.MANUAL, "HA is never enabled by the tool: configure ASA failover manually");
    return [...out.sys, "!", ...out.ifs, ...out.post, "!", ...out.obj, ...out.grp, ...out.tr, "!", ...out.acl, ...out.ag, "!", ...out.nat, "!", ...out.rt, ...out.bgp, "!", ...out.vpn, "!", ...out.log];
  }
}
