// IR -> pfSense CE 2.7+ / Plus config.xml sections (interfaces, vlans, laggs, ifgroups, virtualip, aliases, schedules,
// filter, nat, gateways, staticroutes, syslog). Restore them per area (Diagnostics > Backup & Restore > Restore area) on a
// fresh pfSense, or merge by hand. Lab-tested on the pfSense 2.9 VM with FCT_ aliases and disabled FCT_ rules and port forwards created
// through the web GUI and never applied.
// Model differences handled here (each one is recorded in the report):
// - Zones -> interfaces. pfSense filters inbound on the interface the traffic enters, so a policy is copied onto each
//   interface of its from-zone (no floating or interface-group rules: those are evaluated before interface rules and
//   would change the order); the to-zone narrows destination any to the zone's networks. Tunnel zones -> enc0.
// - Objects -> aliases (host / network / port; groups flattened, ranges kept as a-b). Names: letters, digits, _ (31).
// - Services -> rule protocol + destination port (port alias for several ports); one rule per protocol otherwise.
// - pfSense filters after NAT: pre-NAT destinations are rewritten to the real address and port.
// - NAT: hybrid outbound (interface / other-subnet / no-NAT), port forwards (no associated rule: the policies are the
//   filter rules), 1:1 for bidirectional static NAT.
// - IPsec is not generated: build the tunnels with IPsec Tunnel Maker (it has a lab-tested pfSense renderer).
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { makeNamer } from "../core/names.js";
import { TARGET_LIMITS } from "../core/limits.js";
import * as A from "../core/addrmath.js";
import * as LW from "../core/lower.js";

export const id = "pfsense";
export const label = "pfSense CE / Plus (config.xml sections)";
const C = CONFIDENCE;
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const clean = (n) => String(n).replace(/[^A-Za-z0-9_]/g, "_").replace(/^[_0-9]+/, "") || "fct";
const WD = { monday: 1, tuesday: 2, wednesday: 3, thursday: 4, friday: 5, saturday: 6, sunday: 7 };
const IPP = { 1: "icmp", 2: "igmp", 4: "ipv4", 6: "tcp", 17: "udp", 41: "ipv6", 47: "gre", 50: "esp", 51: "ah", 89: "ospf", 103: "pim", 112: "carp", 115: "l2tp", 132: "sctp", 136: "udplite" };
const ICMPT = { 8: "echoreq", 0: "echorep", 3: "unreach", 11: "timex" };

export function planInterfaces(ir, opts = {}) {
  return LW.planGeneric(ir, opts, { ports: (n) => Array.from({ length: n }, (_, i) => `vtnet${i}`), agg: (k) => `lagg${k}`, lo: () => "lo0", vlan: (p, v) => `${p}.${v}` });
}

// tiny XML writer: el("rule", [el("type","pass"), ...]) ; null children dropped ; true -> empty element
// the GUI rejects a backslash in descriptions (lab, pfSense 2.9): descr values replace it with /
const el = (tag, body) => (body === true ? `<${tag}/>` : Array.isArray(body) ? `<${tag}>${body.filter(Boolean).join("")}</${tag}>` : body == null ? "" : `<${tag}>${esc(tag === "descr" ? String(body).replace(/\\/g, "/") : body)}</${tag}>`);

export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->pfsense`, TARGET_LIMITS.pfsense || []); const guide = [];
  const lab = opts.lab || null; const P = lab ? lab.prefix : opts.namePrefix || "";
  const plan = planInterfaces(ir, opts); const T = (n) => (plan.byName[n] ? plan.byName[n].target : null);
  if (ir.contexts.length > 1) guide.push("Several source contexts: pfSense has one firewall; contexts are emitted with name prefixes into one config. Use one pfSense per context or merge by hand.");
  const S = { system: [], interfaces: [], vlans: [], laggs: [], ifgroups: [], virtualip: [], aliases: [], schedules: [], filter: [], natOut: [], natPf: [], natOne: [], gateways: [], routes: [], syslog: [] };
  let tracker = 1700000000; let optN = 0; const keys = new Set();
  ir.contexts.forEach((ctx) => emitContext(ctx, ir.contexts.length > 1 ? `${P}${clean(ctx.name)}_` : P));
  for (const f of ir.findings) report.notes.push(f);
  const sec = (tag, items) => (items.length ? `  ${el(tag, items)}\n` : "");
  const xml = ['<?xml version="1.0"?>', `<!-- Firewall Conversion Tool: ${esc(ir.source.vendor)} -> pfSense. Restore per area or merge; rules with FCT-REVIEW in the description are disabled. -->`, "<pfsense>",
    S.system.length ? `  ${el("system", S.system)}\n` : "", sec("interfaces", S.interfaces), sec("vlans", S.vlans), sec("laggs", S.laggs), sec("ifgroups", S.ifgroups), sec("virtualip", S.virtualip),
    sec("aliases", S.aliases), sec("schedules", S.schedules), sec("filter", S.filter),
    S.natOut.length || S.natPf.length || S.natOne.length ? `  ${el("nat", [...S.natPf, ...S.natOne, S.natOut.length ? el("outbound", [el("mode", "hybrid"), ...S.natOut]) : null])}\n` : "",
    sec("gateways", S.gateways), sec("staticroutes", S.routes), S.syslog.length ? `  ${el("syslog", S.syslog)}\n` : "", "</pfsense>"].join("\n").replace(/\n+/g, "\n");
  guide.push("Restore the sections per area on a lab pfSense first (Diagnostics > Backup & Restore, restore area): a restore replaces that whole area. Then check Interfaces > Assignments against the mapping grid and apply.",
    "Rules marked FCT-REVIEW are disabled. Port forwards have no associated filter rule: the converted policies allow the traffic.",
    "IPsec tunnels are not generated: use IPsec Tunnel Maker, then assign the ipsec VTI interfaces and add them to the VPN interface group.");
  return { files: { firewall: xml + "\n" }, guide, report };

  function emitContext(ctx0, pre) {
    const fn = LW.lowerFortiNat(ctx0); for (const x of fn.records) record(report, "natPolicies", x.ref, x.ok ? C.APPROX : C.MANUAL, x.note);
    const ctx = LW.withImplicitZones(fn.ctx); for (const n of ctx.implicitNotes) report.notes.push(`${ctx.name}: ${n}`);
    const namer = makeNamer({ maxLen: 31, clean }); const nm = (ns, n) => `${pre}${namer(ns, n, 31 - pre.length)}`;
    // ---------- system ----------
    const sys = {};
    for (const s of ctx.system) {
      if (lab) { record(report, "system", s.key, C.APPROX, "not loaded in the lab run"); continue; }
      if (s.key === "hostname") { sys.hostname = String(s.value).replace(/[^A-Za-z0-9-]/g, "-").slice(0, 63); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "dns") { (sys.dns ||= []).push(...(s.servers || [])); if (s.domain) sys.domain = s.domain; record(report, "system", s.key, C.EXACT); }
      else if (s.key === "ntp") { sys.ntp = (s.servers || []).join(" "); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "timezone") { if (/\//.test(s.value)) sys.tz = s.value; record(report, "system", s.key, /\//.test(s.value) ? C.EXACT : C.MANUAL, /\//.test(s.value) ? "" : "not an Olson time zone name: set it by hand"); }
      else record(report, "system", s.key, C.MANUAL, `${s.key}: not converted`);
    }
    if (!S.system.length) S.system.push(el("hostname", sys.hostname), el("domain", sys.domain), ...(sys.dns || []).slice(0, 4).map((d) => el("dnsserver", d)), el("timeservers", sys.ntp), el("timezone", sys.tz));
    for (const m of ctx.management) record(report, "management", m.key, C.MANUAL, "management access: set System > Advanced > Admin Access and the anti-lockout rule by hand");
    // ---------- interfaces: wan = default route interface ----------
    const key = new Map(); // IR interface -> wan / lan / optN
    const def = ctx.routes.find((r) => r.destination === "0.0.0.0/0" && r.interface) || {};
    const order = [...ctx.interfaces].filter((i) => T(i.name) && T(i.name) !== "skip" && i.kind !== "loopback" && (i.ip || i.mode !== "static" || ctx.zones.some((z) => z.interfaces.includes(i.name)))).sort((a, b) => (a.name === def.interface || a.mode === "dhcp" && !def.interface ? -1 : 0) - (b.name === def.interface || b.mode === "dhcp" && !def.interface ? -1 : 0));
    const zoneName = (n) => (ctx.zones.find((z) => z.interfaces.includes(n)) || {}).name || "";
    const lanFirst = order.findIndex((i) => i.name !== def.interface && /^(lan|inside|trust|internal)/i.test(zoneName(i.name))); if (lanFirst > 0) order.splice(1, 0, ...order.splice(lanFirst, 1));
    for (const i of order) { const k = !keys.has("wan") && !lab && (i.name === def.interface || i.mode === "dhcp") ? "wan" : !keys.has("lan") && !lab ? "lan" : `opt${++optN}`; keys.add(k); key.set(i.name, k); }
    for (const i of ctx.interfaces) {
      const t = T(i.name);
      if (!t || t === "skip") { record(report, "interfaces", i.name, plan.byName[i.name] && (!plan.byName[i.name].used || plan.byName[i.name].covered) ? C.APPROX : C.MANUAL, plan.byName[i.name] && plan.byName[i.name].note || "not mapped to a target port"); continue; }
      if (lab) { record(report, "interfaces", i.name, C.APPROX, "not loaded in the lab run"); continue; }
      if (i.kind !== "loopback" && !key.has(i.name)) { record(report, "interfaces", i.name, C.APPROX, i.kind === "physical" && ctx.interfaces.some((v) => v.parent === i.name) ? `VLAN parent ${t}: not assigned (pfSense does not need it)` : `unused (no address or zone): ${t} left unassigned`); continue; }
      const k = key.get(i.name); const notes = []; const [ip, bits] = String(i.ip || "").split("/");
      if (i.kind === "loopback") { if (i.ip) S.virtualip.push(el("vip", [el("mode", "ipalias"), el("interface", "lo0"), el("subnet", ip), el("subnet_bits", bits || "32"), el("descr", `${pre}${i.name}`), el("type", "single")])); key.delete(i.name); record(report, "interfaces", i.name, C.APPROX, "loopback -> IP alias VIP on lo0"); continue; }
      if (i.kind === "vlan") { const [p, v] = t.split("."); S.vlans.push(el("vlan", [el("if", p), el("tag", v), el("pcp", ""), el("descr", i.name), el("vlanif", t)])); }
      if (i.kind === "aggregate") S.laggs.push(el("lagg", [el("members", (i.members || []).map(T).filter((x) => x && x !== "skip").join(",")), el("descr", i.name), el("laggif", t), el("proto", "lacp")]));
      if (i.kind === "switch") notes.push(`bridge / switch ${i.name} -> ${t}; use Interfaces > Bridges for several ports`);
      const g = k === "wan" && def.gateway ? nm("gw", `${k.toUpperCase()}GW`) : null;
      S.interfaces.push(el(k, [i.status === "down" ? null : el("enable", true), el("if", t), el("descr", clean(((ctx.zones.find((z) => z.interfaces.includes(i.name)) || {}).name || i.name)).toUpperCase().slice(0, 22)), el("ipaddr", i.mode === "dhcp" ? "dhcp" : ip || null), el("subnet", i.mode === "dhcp" ? null : bits || null), el("gateway", g), el("mtu", i.mtu ? String(i.mtu) : null), k === "wan" ? el("blockpriv", true) : null]));
      if (i.mode === "pppoe") notes.push("PPPoE: set the credentials by hand");
      for (const s of i.secondary || []) { const [sip, sb] = s.ip.split("/"); S.virtualip.push(el("vip", [el("mode", "ipalias"), el("interface", k), el("subnet", sip), el("subnet_bits", sb || "32"), el("descr", `${pre}${i.name} secondary`), el("type", "single")])); notes.push(`secondary ${s.ip} -> IP alias VIP`); }
      if ((i.allowaccess || []).length) notes.push(`management access ${i.allowaccess.join(",")}: add pass rules to This Firewall by hand`);
      record(report, "interfaces", i.name, notes.length ? C.APPROX : C.EXACT, [`-> ${k} (${t})`, ...notes].join("; "));
    }
    // ---------- aliases ----------
    const aliases = new Map(); const ports = new Map();
    const aliasOf = (name, force = false) => {
      const k2 = `${name}|${force}`; if (aliases.has(k2)) return aliases.get(k2);
      const r = LW.addrEntries(ctx, name); let res;
      if (r.bad && !r.entries.length) res = { bad: r.bad };
      else if (!force && r.entries.length === 1 && r.entries[0].kind === "cidr") res = { lit: r.entries[0].v.replace(/\/32$/, "") };
      else if (aliases.has(`${name}|true`) && aliases.get(`${name}|true`).alias) res = aliases.get(`${name}|true`);
      else { const n = nm("al", name); const fq = r.entries.some((e) => e.kind === "fqdn"); const type = fq || r.entries.every((e) => e.kind === "fqdn" || /\/32$/.test(e.v) || e.kind === "range") ? "host" : "network";
        const vals = r.entries.map((e) => (type === "host" ? e.v.replace(/\/32$/, "") : e.v)); S.aliases.push(el("alias", [el("name", n), el("type", type), el("address", vals.join(" ")), el("descr", `${P}${name}`.slice(0, 200)), el("detail", vals.map(() => "").join("||"))])); res = { alias: n, fqdn: fq }; }
      if (res && r.partial) res.partial = r.partial; if (res && r.note) res.note = r.note; aliases.set(k2, res); return res;
    };
    const portAlias = (pname, list) => { const k2 = list.join(" "); if (list.length === 1) return list[0]; if (ports.has(k2)) return ports.get(k2); const n = nm("pt", pname); S.aliases.push(el("alias", [el("name", n), el("type", "port"), el("address", list.map((x) => x.replace("-", ":")).join(" ")), el("descr", `${P}${pname} ports`), el("detail", list.map(() => "").join("||"))])); ports.set(k2, n); return n; };
    for (const a of ctx.addresses) { const r = aliasOf(a.name, true); record(report, "addresses", a.name, r.bad ? C.UNSUPPORTED : r.fqdn ? C.APPROX : C.EXACT, r.bad || [`-> alias ${r.alias}`, r.fqdn ? "FQDN host alias (resolved periodically)" : ""].filter(Boolean).join("; ")); }
    for (const g of ctx.addressGroups) { const r = aliasOf(g.name, true); record(report, "addressGroups", g.name, r.bad ? C.MANUAL : r.partial || r.note ? C.APPROX : C.EXACT, r.bad || [`-> alias ${r.alias} (flattened)`, r.partial ? `not converted: ${r.partial}` : "", r.note || ""].filter(Boolean).join("; ")); }
    for (const s of ctx.services) { const r = LW.svcSpecs(ctx, s.name); record(report, "services", s.name, r.bad ? C.UNSUPPORTED : r.specs.some((x) => x.src) ? C.APPROX : C.EXACT, r.bad || (r.specs.some((x) => x.src) ? "source ports set per rule" : "protocol / port (port alias) per rule")); }
    for (const g of ctx.serviceGroups) { const r = LW.svcSpecs(ctx, g.name); record(report, "serviceGroups", g.name, r.bad ? C.MANUAL : r.partial ? C.APPROX : C.EXACT, r.bad || r.partial || "port alias, one rule per protocol"); }
    for (const a of ctx.applications || []) record(report, "applications", a.name || a.key, C.UNSUPPORTED, "custom application: pfSense has no App-ID");
    const sched = new Map();
    for (const s of ctx.schedules) {
      if (s.type !== "recurring" || lab) { record(report, "schedules", s.name, lab ? C.APPROX : C.MANUAL, lab ? "not loaded in the lab run" : `${s.type} schedule not converted`); continue; }
      const n = nm("sc", s.name); sched.set(s.name, n); const days = (s.days && s.days.length ? s.days : Object.keys(WD)).map((d) => WD[d]).sort();
      S.schedules.push(el("schedule", [el("name", n), el("descr", `${P}${s.name}`), el("timerange", [el("position", days.join(",")), el("hour", `${s.start}-${s.end === "00:00" ? "23:59" : s.end}`), el("rangedescr", "")])]));
      record(report, "schedules", s.name, C.EXACT, `-> schedule ${n}`);
    }
    // ---------- zones -> interfaces. pfSense evaluates floating and interface-group rules before interface rules, so
    // to keep the source order every policy is copied onto each interface of its from-zone (in order).
    const zif = new Map();
    for (const z of ctx.zones) {
      const mem = z.interfaces.map((i) => key.get(i)).filter(Boolean); const tun = z.interfaces.filter((i) => (ctx.interfaces.find((x) => x.name === i) || {}).kind === "tunnel");
      if (lab) { zif.set(z.name, [lab.iface]); (z.implicit ? () => {} : record)(report, "zones", z.name, C.APPROX, `lab run: rules on ${lab.iface}`); continue; }
      const list = [...mem, ...(tun.length ? ["enc0"] : [])]; zif.set(z.name, list);
      (z.implicit ? () => {} : record)(report, "zones", z.name, tun.length || !mem.length || mem.length > 1 ? C.APPROX : C.EXACT, [list.length ? `-> ${list.join(", ")}` : "no mapped member interface: its rules are not placed", mem.length > 1 ? "rules copied onto each member interface" : "", tun.length ? `tunnel members ${tun.join(",")}: rules on the IPsec tab (enc0); for a VTI from IPsec Tunnel Maker move them to the assigned interface` : ""].filter(Boolean).join("; "));
    }
    for (const v of ctx.virtualRouters) record(report, "virtualRouters", v.name, v.name === "default" ? C.EXACT : C.MANUAL, v.name === "default" ? "single routing table" : "pfSense has no VRFs: merge into the main table by hand");
    // ---------- filter ----------
    const rewrite = LW.dnatRewrites(ctx);
    const sideX = (p, list, neg, dir, bad, notes) => {
      if (!list.length || list.includes("any") || list.includes("all")) { if (neg) bad.push(`negated any on ${dir}`); return { any: true }; }
      let r; if (list.length === 1) r = aliasOf(list[0]); else { const n = `${p.name}_${dir.slice(0, 3)}`; const ents = list.flatMap((x) => { const y = LW.addrEntries(ctx, x); if (y.bad && !y.entries.length) bad.push(y.bad); return y.entries; }); if (!ents.length) return { any: true }; const an = nm("al", n); const type = ents.every((e) => e.kind !== "cidr" || /\/32$/.test(e.v)) ? "host" : "network"; const vals = ents.map((e) => (type === "host" ? e.v.replace(/\/32$/, "") : e.v)); S.aliases.push(el("alias", [el("name", an), el("type", type), el("address", vals.join(" ")), el("descr", `${P}${p.name} ${dir}`), el("detail", vals.map(() => "").join("||"))])); r = { alias: an }; }
      if (r.bad) { bad.push(r.bad); return { any: true }; } if (r.partial) notes.push(r.partial);
      return { address: r.alias || r.lit, neg };
    };
    const ep = (s, port) => [s.any ? el("any", true) : el("address", s.address), s.neg ? el("not", true) : null, port ? el("port", port) : null];
    for (const p of ctx.securityPolicies) {
      const bad = [], notes = []; let conf = C.EXACT;
      if ((p.users || []).length) bad.push(`user match ${p.users.join(",")}`);
      if ((p.urlCategories || []).length) bad.push("URL categories");
      if ((p.applications || []).length) bad.push(`App-ID ${p.applications.join(",")}`);
      if (p.internetService) bad.push("internet service (ISDB)");
      if (p.serviceNegate) bad.push("negated service");
      if (p.profiles && Object.keys(p.profiles).length) { notes.push("security profiles not converted"); conf = C.APPROX; }
      const rw = rewrite(p); if (rw.notes.length) { notes.push(...rw.notes); conf = C.APPROX; }
      const src = sideX(p, p.sources, p.sourceNegate, "source", bad, notes);
      let dst = sideX(p, rw.dsts, p.destinationNegate, "destination", bad, notes);
      const tos = p.toInterfaces.filter((z) => z !== "any");
      if (dst.any && tos.length && !lab) { const nets = [...new Set(tos.flatMap((z) => LW.zoneNets(ctx, z) || ["*"]))]; if (!nets.includes("*")) { const n = nm("al", `${p.name}_to`); S.aliases.push(el("alias", [el("name", n), el("type", "network"), el("address", nets.join(" ")), el("descr", `${P}${p.name} to-zone networks`), el("detail", nets.map(() => "").join("||"))])); dst = { address: n }; notes.push(`destination any narrowed to the ${tos.join(",")} networks`); } else { notes.push(`to-zone ${tos.join(",")} holds the default route: destination any also reaches other zones (add block rules above if needed)`); conf = conf === C.EXACT ? C.APPROX : conf; } }
      let specs = []; let anySvc = false; const svcs = rw.services.filter((x) => x !== "application-default");
      for (const s of svcs) { const r = LW.svcSpecs(ctx, s); if (r.any) { anySvc = true; break; } if (r.bad) bad.push(r.bad); if (r.partial) { notes.push(r.partial); conf = C.APPROX; } specs.push(...r.specs); }
      if (!svcs.length) anySvc = true; specs = anySvc ? [null] : LW.mergeSpecs(specs); if (!specs.length) specs = [null];
      if (specs.some((s) => s && s.proto === "sctp")) bad.push("SCTP ports (pfSense matches the protocol only)");
      for (const s of specs) if (s && s.proto === "ip" && !IPP[s.ipProtocol]) bad.push(`IP protocol ${s.ipProtocol} (pfSense rules offer a fixed protocol list)`);
      let sc = null; if (p.schedule && p.schedule !== "always") { sc = sched.get(p.schedule); if (!sc && !lab) bad.push(`schedule ${p.schedule} not convertible`); }
      const anyFrom = p.fromInterfaces.includes("any") || !p.fromInterfaces.length;
      const froms = [...new Set(anyFrom ? [...zif.values()].flat() : p.fromInterfaces.flatMap((z) => zif.get(z) || (bad.push(`zone ${z} not defined`), [])))];
      const type = p.action === "accept" ? "pass" : /reset/.test(p.sourceAction || "") ? "reject" : "block";
      let enabled;
      const ifs = lab ? [lab.iface] : froms;
      if (!ifs.length) bad.push("no mapped from-interface"); enabled = p.enabled && !bad.length && !lab;
      const descr = `${P}${p.name}${bad.length ? ` FCT-REVIEW: ${bad.join("; ")}` : ""}`.replace(/\s+/g, " ").slice(0, 250);
      if (ifs.length > 1) notes.push(`copied onto ${ifs.join(", ")}`);
      if (specs.length > 1) notes.push(`${specs.length} rules (one per protocol)`);
      for (const ifc of ifs.length ? ifs : ["lan"]) for (const s of specs) {
        const proto = !s ? null : s.proto === "tcp_udp" ? "tcp/udp" : s.proto === "ip" ? IPP[s.ipProtocol] || null : s.proto;
        const dport = s && s.dst ? portAlias(`${p.name}_${s.proto}`, s.dst) : null;
        S.filter.push(el("rule", [el("tracker", String(tracker++)), el("type", type), el("interface", ifc),
          el("ipprotocol", "inet"), proto ? el("protocol", proto) : null, s && s.proto === "icmp" && s.icmpType != null ? el("icmptype", ICMPT[s.icmpType] || String(s.icmpType)) : null,
          el("source", ep(src, s && s.src ? s.src : null)), el("destination", ep(dst, dport)), p.log === "all" ? el("log", true) : null, sc ? el("sched", sc) : null, el("descr", descr), enabled ? null : el("disabled", true)]));
      }
      record(report, "securityPolicies", p.name, bad.length ? C.MANUAL : lab ? C.APPROX : conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", lab ? "lab run: disabled" : "", ...notes].filter(Boolean).join("; "));
    }
    // ---------- NAT ----------
    const zoneKey = (zs) => { if (!zs || zs.length !== 1) return null; const z = ctx.zones.find((x) => x.name === zs[0]); const m = z ? z.interfaces.map((i) => key.get(i)).filter(Boolean) : []; return m.length === 1 ? m[0] : null; };
    for (const r of ctx.natPolicies) {
      if (r.kind !== "rule") { record(report, "natPolicies", r.name || r.kind, C.MANUAL, `FortiOS-native NAT (${r.kind}) is not lowered for pfSense yet`); continue; }
      const bad = [], notes = []; const descr = `${P}${r.name}`;
      const sv = (() => { if (!r.service || r.service === "any") return null; const x = LW.svcSpecs(ctx, r.service); if (x.bad) { bad.push(x.bad); return null; } const m = LW.mergeSpecs(x.specs); if (m.length > 1) { bad.push("NAT service with several protocols"); return null; } return m[0] || null; })();
      const nside = (list, dir) => (list.length && !list.includes("any") ? sideX({ name: r.name }, list, false, dir, bad, notes) : { any: true });
      const ifk = (lab && lab.iface) || r.toInterface && key.get(r.toInterface) || zoneKey(r.to);
      const s = r.snat; const dis = !r.enabled || lab;
      if (s && s.type !== "static") {
        if (!ifk) bad.push("outbound interface not mapped");
        let tgt = [el("target", "")]; let pool = ""; if (s.type === "pool") { const span = A.expand(ctx, s.addresses); const sp = A.asSpan(span); if (!sp) bad.push("pool must be one address or subnet"); else if (!sp.includes("-")) { tgt = [el("target", sp)]; notes.push(`translation address ${sp}: add it as a VIP`); } else { const [a, b] = span[0]; const c = LW.rangeToCidrs(a, b); if (c.length !== 1) { const an = nm("al", `${r.name}_pool`); S.aliases.push(el("alias", [el("name", an), el("type", "host"), el("address", sp), el("descr", `${P}${r.name} NAT pool`), el("detail", "")])); tgt = [el("target", an)]; pool = "round-robin"; notes.push(`pool ${sp} -> host alias ${an} (round-robin); add the addresses as proxy ARP VIPs`); } else { tgt = [el("target", "other-subnet"), el("targetip", c[0].split("/")[0]), el("targetip_subnet", c[0].split("/")[1])]; notes.push(`translation subnet ${c[0]}: add it as a proxy ARP VIP`); } } }
        const so = nside(r.sources, "source"), de = nside(r.destinations, "destination");
        if (sv && sv.dst && sv.dst.length > 1) bad.push("outbound NAT matches one destination port");
        S.natOut.push(el("rule", [el("source", so.any ? [el("network", "any")] : [el("network", so.address)]), el("sourceport", ""), el("descr", descr), el("target", null), ...tgt, el("interface", ifk || "wan"), el("poolopts", pool), el("ipprotocol", "inet"), sv ? el("protocol", sv.proto === "tcp_udp" ? "tcp/udp" : sv.proto) : null, el("destination", de.any ? [el("any", true)] : [el("network", de.address)]), sv && sv.dst ? el("dstport", sv.dst[0]) : null, dis || bad.length ? el("disabled", true) : null]));
      } else if (s && s.type === "static") {
        const m = A.asSpan(A.expand(ctx, [s.address])), rl = A.asSpan(A.expand(ctx, r.sources));
        if (!m || !rl || m.includes("-") || rl.includes("-")) bad.push("1:1 NAT needs one address on both sides");
        if (!ifk) bad.push("interface of the mapped side not mapped");
        S.natOne.push(el("onetoone", [el("external", m || "0.0.0.0"), el("descr", descr), el("interface", ifk || "wan"), el("ipprotocol", "inet"), el("source", [el("address", rl || "0.0.0.0")]), el("destination", [el("any", true)]), dis || bad.length ? el("disabled", true) : null]));
        if (s.bidirectional === false) notes.push("unidirectional static: pfSense 1:1 is bidirectional (use outbound NAT if needed)");
        notes.push(`external address ${m}: add it as a VIP`);
      }
      if (r.dnat && (!sv || !sv.dst) && !r.dnat.port) {
        // whole-address destination NAT -> 1:1 (pfSense port forwards need ports)
        const pre = A.asSpan(A.expand(ctx, r.destinations)), real = A.asSpan(A.expand(ctx, [r.dnat.address]));
        if (!pre || pre.includes("-") || !real || real.includes("-")) bad.push("1:1 NAT needs one address on both sides");
        const inK = (lab && lab.iface) || zoneKey(r.from) || "wan"; if (!zoneKey(r.from) && !lab) notes.push("inbound interface not resolved: wan assumed");
        S.natOne.push(el("onetoone", [el("external", pre || "0.0.0.0"), el("descr", descr), el("interface", inK), el("ipprotocol", "inet"), el("source", [el("address", real || "0.0.0.0")]), el("destination", [el("any", true)]), dis || bad.length ? el("disabled", true) : null]));
        notes.push(`whole-address destination NAT -> 1:1 NAT (also translates ${real}'s outbound traffic); external address ${pre}: add it as a VIP`);
      } else if (r.dnat) {
        const pre = A.asSpan(A.expand(ctx, r.destinations)); if (!pre || pre.includes("-")) bad.push("DNAT needs one original destination address");
        const real = A.asSpan(A.expand(ctx, [r.dnat.address])); if (!real || real.includes("-")) bad.push(`DNAT target ${r.dnat.address} must be one address`);
        if (!sv || !sv.dst) bad.push("port forward needs a TCP / UDP service with ports"); else if (sv.dst.length > 1) bad.push("port forward with several port lists");
        const inK = (lab && lab.iface) || zoneKey(r.from) || "wan"; if (!zoneKey(r.from) && !lab) notes.push("inbound interface not resolved: wan assumed");
        const so = nside(r.sources, "source");
        S.natPf.push(el("rule", [el("source", so.any ? [el("any", true)] : [el("address", so.address)]), el("destination", [el("address", pre || "0.0.0.0"), el("port", sv && sv.dst ? sv.dst[0] : "")]), el("ipprotocol", "inet"), el("protocol", sv ? (sv.proto === "tcp_udp" ? "tcp/udp" : sv.proto) : "tcp"), el("target", real || "0.0.0.0"), el("local-port", r.dnat.port || (sv && sv.dst ? sv.dst[0].split("-")[0] : "")), el("interface", inK), el("descr", descr), el("associated-rule-id", ""), dis || bad.length ? el("disabled", true) : null]));
      }
      if (!s && !r.dnat) { const so = nside(r.sources, "source"), de = nside(r.destinations, "destination"); S.natOut.push(el("rule", [el("source", [el("network", so.any ? "any" : so.address)]), el("descr", descr), el("nonat", true), el("interface", ifk || "wan"), el("ipprotocol", "inet"), el("destination", de.any ? [el("any", true)] : [el("network", de.address)]), dis ? el("disabled", true) : null])); notes.push("no-NAT -> outbound do-not-NAT rule"); }
      record(report, "natPolicies", r.name, bad.length ? C.MANUAL : lab ? C.APPROX : notes.some((n) => /VIP|wan assumed|bidirectional/.test(n)) ? C.APPROX : C.EXACT, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", lab ? "lab run: disabled" : "", ...notes].filter(Boolean).join("; "));
    }
    if (S.natOut.length) report.notes.push("pfSense outbound NAT is emitted in hybrid mode: the automatic rules stay and the converted rules come first.");
    // ---------- gateways / routes ----------
    const gws = new Map();
    const gwFor = (ip, ifn) => { if (gws.has(ip)) return gws.get(ip); const k = key.get(ifn) || [...key.entries()].find(([n]) => { const i = ctx.interfaces.find((x) => x.name === n); const c = i && i.ip ? A.cidrRange(i.ip) : null; const g = A.ip2n(ip); return c && g !== null && g >= c[0] && g <= c[1]; })?.[1]; if (!k) return null; const n = nm("gw", `${k.toUpperCase()}GW`); gws.set(ip, n); S.gateways.push(el("gateway_item", [el("interface", k), el("gateway", ip), el("name", n), el("weight", "1"), el("ipprotocol", "inet"), el("descr", `${P}${k} gateway`)])); return n; };
    for (const r of ctx.routes) {
      const ref = r.name || r.destination; const it = ctx.interfaces.find((i) => i.name === r.interface);
      if (it && it.kind === "tunnel") { record(report, "routes", ref, C.MANUAL, "route into a tunnel: IPsec Tunnel Maker builds the VTI; add its gateway and route"); continue; }
      if (r.enabled === false) { record(report, "routes", ref, C.APPROX, "disabled route not emitted"); continue; }
      if (r.vr && r.vr !== "default") { record(report, "routes", ref, C.MANUAL, `virtual router ${r.vr}: pfSense has one table`); continue; }
      if (lab) {
        // lab run on a shared pfSense: every route is saved DISABLED through one disabled FCT_ gateway on the lab
        // interface (no monitor, no static monitor route); the default gateway is never changed
        if (r.destination === "0.0.0.0/0" && !r.blackhole) { record(report, "routes", ref, C.APPROX, "lab run: default gateway not changed"); continue; }
        if (!r.blackhole && !r.gateway) { record(report, "routes", ref, C.MANUAL, "interface route without next hop: pfSense needs a gateway"); continue; }
        const g = r.blackhole ? "Null4" : `${P}LABGW`;
        if (!r.blackhole && !S.gateways.some((x) => x.includes(`<name>${P}LABGW</name>`))) S.gateways.push(el("gateway_item", [el("interface", lab.iface), el("gateway", lab.gw || "__LABGW__"), el("name", `${P}LABGW`), el("weight", "1"), el("ipprotocol", "inet"), el("descr", `${P}lab gateway (disabled)`), el("disabled", true), el("monitor_disable", true), el("action_disable", true), el("dpinger_dont_add_static_route", true)]));
        S.routes.push(el("route", [el("network", r.destination), el("gateway", g), el("descr", `${P}${ref}`), el("disabled", true)]));
        record(report, "routes", ref, C.APPROX, `lab run: disabled, via ${g}`); continue;
      }
      if (r.blackhole) { S.routes.push(el("route", [el("network", r.destination), el("gateway", "Null4"), el("descr", `${P}${ref}`)])); record(report, "routes", ref, C.EXACT, "blackhole -> Null4"); continue; }
      if (!r.gateway) { record(report, "routes", ref, it && it.mode === "dhcp" && r.destination === "0.0.0.0/0" ? C.EXACT : C.MANUAL, it && it.mode === "dhcp" ? "DHCP default gateway (dynamic)" : "interface route without next hop: pfSense needs a gateway"); continue; }
      const g = gwFor(r.gateway, r.interface); if (!g) { record(report, "routes", ref, C.MANUAL, `gateway ${r.gateway} is not on a mapped interface`); continue; }
      if (r.destination === "0.0.0.0/0") { if (!S.gateways.some((x) => x.startsWith("<defaultgw4>"))) S.gateways.push(el("defaultgw4", g)); record(report, "routes", ref, C.EXACT, `default gateway ${g}`); continue; }
      S.routes.push(el("route", [el("network", r.destination), el("gateway", g), el("descr", `${P}${ref}`)])); record(report, "routes", ref, Number(r.distance) > 1 ? C.APPROX : C.EXACT, Number(r.distance) > 1 ? `distance ${r.distance} not kept (set the gateway weight / group by hand)` : `via ${g}`);
    }
    for (const d of ctx.dynamicRouting) record(report, "dynamicRouting", d.name || d.key || "routing", C.MANUAL, "dynamic routing: install the FRR package and configure it by hand");
    // ---------- rest ----------
    for (const v of ctx.vpn) record(report, "vpn", v.name, v.kind === "unsupported" ? C.UNSUPPORTED : C.MANUAL, v.kind === "unsupported" ? v.reason : "IPsec: build it with IPsec Tunnel Maker (lab-tested pfSense renderer); FCT does not generate pfSense IPsec");
    const logs = ctx.logging.filter((l) => l.key === "syslog" && !lab).slice(0, 3);
    for (const l of ctx.logging) record(report, "logging", l.key === "syslog" ? l.server : l.key, l.key === "syslog" && !lab ? (logs.includes(l) ? (l.mode === "tcp" ? C.APPROX : C.EXACT) : C.MANUAL) : lab ? C.APPROX : C.MANUAL, l.key !== "syslog" ? `${l.key}: not converted` : lab ? "not loaded in the lab run" : !logs.includes(l) ? "pfSense keeps at most 3 remote syslog servers" : l.mode === "tcp" ? "pfSense remote syslog is UDP only" : "");
    if (logs.length && !S.syslog.length) S.syslog.push(el("enable", true), ...logs.map((l, i) => el(`remoteserver${i ? i + 1 : ""}`, `${l.server}${Number(l.port) && Number(l.port) !== 514 ? `:${l.port}` : ""}`)), el("filter", true), el("system", true), el("ipproto", "ipv4"));
    for (const u of ctx.users) record(report, "users", u.name || u.key, C.MANUAL, "users: create them in System > User Manager by hand");
    for (const p of ctx.profiles) record(report, "profiles", p.name || p.key, C.UNSUPPORTED, "security profiles: pfSense needs packages (Suricata / Snort, pfBlockerNG)");
    for (const h of ctx.ha) record(report, "ha", h.key, C.MANUAL, "HA is never enabled by the tool: set up CARP and pfsync by hand");
  }
}
