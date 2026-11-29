// IR -> VyOS 1.4 / 1.5 configuration commands (set lines for configure mode, then commit / save). Lab-tested on the
// VyOS rolling VM with FCT-prefixed groups, unattached named chains and disabled NAT rules.
// Model differences handled here (each one is recorded in the report):
// - Zones -> `firewall zone` with one named chain per zone pair (<FROM>-<TO>); a policy lands in every chain of its
//   zone pairs, in order. Established / related / invalid are handled once in `firewall global-options state-policy`.
// - Objects -> groups: IPv4 networks / hosts / ranges -> network-group (ranges split into CIDRs), FQDN -> domain-group.
//   VyOS ANDs an address-group and a network-group in one rule, so every rule side uses exactly one group or literal.
// - Services -> protocol + destination port lists (tcp_udp when both share ports); one rule per protocol otherwise.
// - VyOS filters after destination NAT: pre-NAT destinations are rewritten to the real address and port.
// - NAT: interface SNAT -> masquerade, pool -> translation address, static 1:1 -> nat static rule, DNAT -> nat destination.
// - IPsec is not generated: build the tunnels with IPsec Tunnel Maker (it has a lab-tested VyOS renderer).
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { makeNamer } from "../core/names.js";
import { TARGET_LIMITS } from "../core/limits.js";
import * as A from "../core/addrmath.js";
import * as LW from "../core/lower.js";

export const id = "vyos";
export const label = "VyOS 1.4 / 1.5 (set commands)";
const C = CONFIDENCE;
const q = (s) => `'${String(s).replace(/'/g, "")}'`;
const clean = (n) => String(n).replace(/[^A-Za-z0-9_-]/g, "_").replace(/^[_-]+/, "") || "fct";
const ICMPT = { 8: "echo-request", 0: "echo-reply", 3: "destination-unreachable", 11: "time-exceeded" };

export function planInterfaces(ir, opts = {}) {
  return LW.planGeneric(ir, opts, { ports: (n) => Array.from({ length: n }, (_, i) => `eth${i + 1}`), agg: (k) => `bond${k}`, lo: (k) => `dum${k}`, vlan: (p, v) => `${p}.${v}` });
}

export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->vyos`, TARGET_LIMITS.vyos || []); const guide = [];
  const lab = opts.lab || null; const P = lab ? lab.prefix : opts.namePrefix || "";
  const plan = planInterfaces(ir, opts); const T = (n) => (plan.byName[n] ? plan.byName[n].target : null);
  const L = [`# Firewall Conversion Tool: ${ir.source.vendor} -> VyOS 1.4 / 1.5. Paste in configure mode, review rules marked FCT-REVIEW (disabled), then commit and save.`];
  if (ir.contexts.length > 1) guide.push("Several source contexts: VyOS has one firewall; contexts are emitted with name prefixes. Use one router per context or VRFs and merge by hand.");
  ir.contexts.forEach((ctx) => { const pre = ir.contexts.length > 1 ? `${P}${clean(ctx.name)}-` : P; if (ir.contexts.length > 1) L.push(`# ===== context ${ctx.name} =====`); L.push(...emitContext(ctx, pre)); });
  for (const f of ir.findings) report.notes.push(f);
  guide.push("Paste the commands in configure mode on a lab VyOS first, then `compare`, `commit` and `save`.", "Rules marked FCT-REVIEW are disabled. Zones without a chain for a pair drop that traffic (default-action drop).", "IPsec tunnels are not generated: use IPsec Tunnel Maker and add the vti interfaces to the VPN zone.");
  return { files: { firewall: L.join("\n") + "\n" }, guide, report };

  function emitContext(ctx0, pre) {
    const fn = LW.lowerFortiNat(ctx0); for (const x of fn.records) record(report, "natPolicies", x.ref, x.ok ? C.APPROX : C.MANUAL, x.note);
    const ctx = LW.withImplicitZones(fn.ctx); for (const n of ctx.implicitNotes) report.notes.push(`${ctx.name}: ${n}`);
    const out = { sys: [], ifs: [], grp: [], fw: [], zone: [], nat: [], rt: [], log: [] };
    const namer = makeNamer({ maxLen: 31, clean }); const nm = (ns, n) => `${pre}${namer(ns, n, 31 - pre.length)}`;
    // ---------- system ----------
    for (const s of ctx.system) {
      if (lab) { record(report, "system", s.key, C.APPROX, "not loaded in the lab run"); continue; }
      if (s.key === "hostname") { out.sys.push(`set system host-name ${q(clean(s.value).slice(0, 63))}`); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "dns") { for (const d of s.servers || []) out.sys.push(`set system name-server ${q(d)}`); if (s.domain) out.sys.push(`set system domain-name ${q(s.domain)}`); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "ntp") { for (const d of s.servers || []) out.sys.push(`set service ntp server ${q(d)}`); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "timezone") { out.sys.push(`set system time-zone ${q(s.value)}`); record(report, "system", s.key, /\//.test(s.value) ? C.EXACT : C.MANUAL, /\//.test(s.value) ? "" : "not an Olson time zone name: set it by hand"); }
      else record(report, "system", s.key, C.MANUAL, `${s.key}: not converted`);
    }
    for (const m of ctx.management) record(report, "management", m.key, C.MANUAL, "management access: set service ssh / https and the input filter by hand");
    // ---------- interfaces ----------
    const ifName = new Map();
    const ifPath = (t) => { const [b, v] = t.split("."); const type = /^bond/.test(b) ? "bonding" : /^dum/.test(b) ? "dummy" : /^lo/.test(b) ? "loopback" : "ethernet"; return v ? `interfaces ${type} ${b} vif ${v}` : `interfaces ${type} ${b}`; };
    for (const i of ctx.interfaces) {
      const t = T(i.name);
      if (!t || t === "skip") { record(report, "interfaces", i.name, plan.byName[i.name] && (!plan.byName[i.name].used || plan.byName[i.name].covered) ? C.APPROX : C.MANUAL, plan.byName[i.name] && plan.byName[i.name].note || "not mapped to a target port"); continue; }
      ifName.set(i.name, t);
      if (lab) { record(report, "interfaces", i.name, C.APPROX, "not loaded in the lab run"); continue; }
      const p = ifPath(t); const notes = [];
      if (i.description) out.ifs.push(`set ${p} description ${q(String(i.description).slice(0, 100))}`);
      if (i.mode === "dhcp") out.ifs.push(`set ${p} address 'dhcp'`); else if (i.mode === "pppoe") notes.push("PPPoE: add interfaces pppoe by hand");
      for (const ip of [i.ip, ...(i.secondary || []).map((x) => x.ip)].filter(Boolean)) out.ifs.push(`set ${p} address ${q(ip)}`);
      if (i.kind === "aggregate") { for (const m of i.members || []) { const mt = T(m); if (mt && mt !== "skip") out.ifs.push(`set ${p} member interface ${q(mt)}`); } out.ifs.push(`set ${p} mode '802.3ad'`); }
      if (i.kind === "switch") notes.push(`bridge / switch ${i.name} -> ${t}; use interfaces bridge for several ports`);
      if (i.mtu) out.ifs.push(`set ${p} mtu ${q(i.mtu)}`); if (i.status === "down") out.ifs.push(`set ${p} disable`);
      if ((i.allowaccess || []).length) notes.push(`management access ${i.allowaccess.join(",")}: allow it in the input filter by hand`);
      record(report, "interfaces", i.name, notes.length ? C.APPROX : C.EXACT, [`-> ${t}`, ...notes].join("; "));
    }
    // ---------- groups ----------
    const groups = new Map(); // IR name -> { ref: "group network-group X" | "address 192.0.2.1", fqdn } | { bad }
    const groupOf = (name, forceGroup = false) => {
      const key = `${name}|${forceGroup}`; if (groups.has(key)) return groups.get(key);
      const r = LW.addrEntries(ctx, name);
      if (r.bad && !r.entries.length) { groups.set(key, { bad: r.bad }); return groups.get(key); }
      const ip = r.entries.filter((e) => e.kind !== "fqdn"), fq = r.entries.filter((e) => e.kind === "fqdn"); let res;
      if (ip.length && fq.length) res = { bad: `${name} mixes IP and FQDN entries (VyOS needs separate groups)` };
      else if (!forceGroup && r.entries.length === 1 && ip.length) res = { ref: `address ${q(ip[0].v.replace(/\/32$/, ""))}` };
      else if ([`${name}|true`, `${name}|false`].some((k) => groups.has(k) && groups.get(k).n)) res = groups.get([`${name}|true`, `${name}|false`].find((k) => groups.has(k) && groups.get(k).n));
      else if (fq.length) { const n = nm("dg", name); for (const e of fq) out.grp.push(`set firewall group domain-group ${n} address ${q(e.v)}`); res = { ref: `group domain-group ${q(n)}`, fqdn: true, n }; }
      else { const n = nm("ng", name); const cidrs = ip.flatMap((e) => (e.kind === "range" ? (() => { const [a, b] = e.v.split("-").map(A.ip2n); return LW.rangeToCidrs(a, b); })() : [e.v])); for (const c of [...new Set(cidrs)]) out.grp.push(`set firewall group network-group ${n} network ${q(c)}`); res = { ref: `group network-group ${q(n)}`, n }; }
      if (r.partial) res.partial = r.partial; if (r.note) res.note = r.note; groups.set(key, res); return res;
    };
    for (const a of ctx.addresses) { const r = groupOf(a.name, true); record(report, "addresses", a.name, r.bad ? C.UNSUPPORTED : r.fqdn ? C.APPROX : C.EXACT, r.bad || [`-> ${r.ref.replace(/'/g, "")}`, r.fqdn ? "domain-group (resolved by VyOS)" : ""].filter(Boolean).join("; ")); }
    for (const g of ctx.addressGroups) { const r = groupOf(g.name, true); record(report, "addressGroups", g.name, r.bad ? C.MANUAL : r.partial || r.note ? C.APPROX : C.EXACT, r.bad || [`-> ${r.ref.replace(/'/g, "")} (flattened)`, r.partial ? `not converted: ${r.partial}` : "", r.note || ""].filter(Boolean).join("; ")); }
    for (const s of ctx.services) { const r = LW.svcSpecs(ctx, s.name); record(report, "services", s.name, r.bad ? C.UNSUPPORTED : C.EXACT, r.bad || "protocol / port match in each rule"); }
    for (const g of ctx.serviceGroups) { const r = LW.svcSpecs(ctx, g.name); record(report, "serviceGroups", g.name, r.bad ? C.MANUAL : r.partial ? C.APPROX : C.EXACT, r.bad || r.partial || "inline: one rule per protocol"); }
    for (const a of ctx.applications || []) record(report, "applications", a.name || a.key, C.UNSUPPORTED, "custom application: VyOS has no App-ID");
    for (const s of ctx.schedules) record(report, "schedules", s.name, s.type === "recurring" ? C.APPROX : C.MANUAL, s.type === "recurring" ? "-> rule time (startdate / weekdays / starttime / stoptime)" : `${s.type} schedule not converted`);
    // ---------- zones ----------
    const zn = new Map(); for (const z of ctx.zones) zn.set(z.name, nm("zone", z.name).toUpperCase());
    for (const z of ctx.zones) {
      const n = zn.get(z.name); const mem = z.interfaces.map((i) => ifName.get(i)).filter(Boolean); const tun = z.interfaces.filter((i) => (ctx.interfaces.find((x) => x.name === i) || {}).kind === "tunnel");
      if (!lab) { for (const m of mem) out.zone.push(`set firewall zone ${n} member interface ${q(m)}`); out.zone.push(`set firewall zone ${n} default-action 'drop'`); if (z.intrazone === "allow") out.zone.push(`set firewall zone ${n} intra-zone-filtering action 'accept'`); }
      (z.implicit ? () => {} : record)(report, "zones", z.name, lab ? C.APPROX : tun.length || !mem.length ? C.APPROX : C.EXACT, [`-> zone ${n}`, lab ? "zone bindings not loaded in the lab run (the chains are)" : "", tun.length ? `tunnel members ${tun.join(",")}: add the IPsec Tunnel Maker vti interfaces` : "", !mem.length && !tun.length ? "no mapped member interface" : ""].filter(Boolean).join("; "));
    }
    if (!lab) out.fw.push("set firewall global-options state-policy established action 'accept'", "set firewall global-options state-policy related action 'accept'", "set firewall global-options state-policy invalid action 'drop'");
    for (const v of ctx.virtualRouters) record(report, "virtualRouters", v.name, v.name === "default" ? C.EXACT : C.APPROX, v.name === "default" ? "default table" : `-> vrf ${v.name}`);
    // ---------- policies ----------
    const rewrite = LW.dnatRewrites(ctx); const chains = new Map(); // "F|T" -> { name, n }
    const allZ = [...zn.keys()];
    const chainFor = (f, t) => { const k = `${f}|${t}`; if (!chains.has(k)) { const name = lab ? `${pre}${namer("chain", `${f}-${t}`, 28 - pre.length)}` : `${zn.get(f)}-${zn.get(t)}`.slice(0, 28); chains.set(k, { name, n: 0, f, t }); out.fw.push(`set firewall ipv4 name ${name} default-action 'drop'`); } return chains.get(k); };
    for (const p of ctx.securityPolicies) {
      const bad = [], notes = []; let conf = C.EXACT;
      if ((p.users || []).length) bad.push(`user match ${p.users.join(",")}`);
      if ((p.urlCategories || []).length) bad.push("URL categories");
      if ((p.applications || []).length) bad.push(`App-ID ${p.applications.join(",")}`);
      if (p.internetService) bad.push("internet service (ISDB)");
      if (p.serviceNegate) bad.push("negated service");
      if (p.profiles && Object.keys(p.profiles).length) { notes.push("security profiles not converted"); conf = C.APPROX; }
      const rw = rewrite(p); if (rw.notes.length) { notes.push(...rw.notes); conf = C.APPROX; }
      const side = (list, neg, dir) => {
        if (!list.length || list.includes("any") || list.includes("all")) { if (neg) bad.push(`negated any on ${dir}`); return []; }
        if (list.length === 1) { const r = groupOf(list[0]); if (r.bad) { bad.push(r.bad); return []; } if (r.partial) { notes.push(r.partial); conf = C.APPROX; } return [`${dir} ${neg ? r.ref.replace(/ '/, " '!") : r.ref}`]; }
        const ents = list.flatMap((x) => { const r = LW.addrEntries(ctx, x); if (r.bad && !r.entries.length) bad.push(r.bad); return r.entries; });
        if (ents.some((e) => e.kind === "fqdn") && ents.some((e) => e.kind !== "fqdn")) { bad.push(`${dir} mixes IP and FQDN objects (VyOS needs one group type per rule side)`); return []; }
        const n = nm(ents[0] && ents[0].kind === "fqdn" ? "dg" : "ng", `${p.name}-${dir.slice(0, 3)}`);
        if (ents[0] && ents[0].kind === "fqdn") { for (const e of ents) out.grp.push(`set firewall group domain-group ${n} address ${q(e.v)}`); return [`${dir} group domain-group ${q(`${neg ? "!" : ""}${n}`)}`]; }
        for (const c of [...new Set(ents.flatMap((e) => (e.kind === "range" ? (() => { const [a, b] = e.v.split("-").map(A.ip2n); return LW.rangeToCidrs(a, b); })() : [e.v])))]) out.grp.push(`set firewall group network-group ${n} network ${q(c)}`);
        return [`${dir} group network-group ${q(`${neg ? "!" : ""}${n}`)}`];
      };
      const S = side(p.sources, p.sourceNegate, "source"), D = side(rw.dsts, p.destinationNegate, "destination");
      let specs = []; let anySvc = false; const svcs = rw.services.filter((x) => x !== "application-default");
      for (const s of svcs) { const r = LW.svcSpecs(ctx, s); if (r.any) { anySvc = true; break; } if (r.bad) bad.push(r.bad); if (r.partial) { notes.push(r.partial); conf = C.APPROX; } specs.push(...r.specs); }
      if (!svcs.length) anySvc = true; specs = anySvc ? [null] : LW.mergeSpecs(specs); if (!specs.length) specs = [null];
      const svcLines = (s) => { if (!s) return []; if (s.proto === "icmp") return ["protocol 'icmp'", ...(s.icmpType != null ? (ICMPT[s.icmpType] && s.icmpCode == null ? [`icmp type-name '${ICMPT[s.icmpType]}'`] : [`icmp type '${s.icmpType}'`, ...(s.icmpCode != null ? [`icmp code '${s.icmpCode}'`] : [])]) : [])]; if (s.proto === "ip") return [`protocol '${s.ipProtocol}'`]; return [`protocol '${s.proto}'`, ...(s.dst ? [`destination port '${s.dst.map((x) => x.replace("-", "-")).join(",")}'`] : []), ...(s.src ? [`source port '${s.src}'`] : [])]; };
      if (specs.length > 1) notes.push(`${specs.length} rules per zone pair (one per protocol)`);
      // schedule
      let time = []; if (p.schedule && p.schedule !== "always") { const s = ctx.schedules.find((x) => x.name === p.schedule); if (!s || s.type !== "recurring") bad.push(`schedule ${p.schedule} not convertible`); else { const D2 = { sunday: "Sun", monday: "Mon", tuesday: "Tue", wednesday: "Wed", thursday: "Thu", friday: "Fri", saturday: "Sat" }; time = [`time starttime '${s.start}:00'`, `time stoptime '${s.end === "00:00" ? "23:59" : s.end}:00'`, ...((s.days || []).length && s.days.length < 7 ? [`time weekdays '${s.days.map((d) => D2[d]).join(",")}'`] : [])]; } }
      const froms = !p.fromInterfaces.length || p.fromInterfaces.includes("any") ? allZ : p.fromInterfaces.filter((z) => zn.has(z) || (bad.push(`zone ${z} not defined`), false));
      const tos = !p.toInterfaces.length || p.toInterfaces.includes("any") ? allZ : p.toInterfaces.filter((z) => zn.has(z) || (bad.push(`zone ${z} not defined`), false));
      if (p.fromInterfaces.includes("any") || p.toInterfaces.includes("any")) { notes.push("zone any -> every zone pair"); conf = conf === C.EXACT ? C.APPROX : conf; }
      const act = p.action === "accept" ? "accept" : /reset/.test(p.sourceAction || "") ? "reject" : "drop";
      const enabled = p.enabled && !bad.length;
      const desc = q(`${P}${p.name}${bad.length ? ` FCT-REVIEW: ${bad.join("; ")}` : ""}`.replace(/\s+/g, " ").slice(0, 250));
      let pairs = 0;
      for (const f of froms) for (const t of tos) {
        if (f === t && (ctx.zones.find((z) => z.name === f) || {}).intrazone === "allow" && !lab) continue;
        const ch = chainFor(f, t); pairs++;
        for (const s of specs) { ch.n += 10; const b = `set firewall ipv4 name ${ch.name} rule ${ch.n}`; out.fw.push(`${b} action '${act}'`, `${b} description ${desc}`, ...S.map((x) => `${b} ${x}`), ...D.map((x) => `${b} ${x}`), ...svcLines(s).map((x) => `${b} ${x}`), ...time.map((x) => `${b} ${x}`), ...(p.log === "all" ? [`${b} log`] : []), ...(enabled ? [] : [`${b} disable`])); }
      }
      if (!pairs) notes.push("no zone pair (intra-zone traffic is allowed on the zone)");
      record(report, "securityPolicies", p.name, bad.length ? C.MANUAL : conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", pairs > 1 ? `in ${pairs} zone-pair chains` : "", ...notes].filter(Boolean).join("; "));
    }
    if (!lab) for (const ch of chains.values()) out.zone.push(ch.f === ch.t ? `set firewall zone ${zn.get(ch.t)} intra-zone-filtering firewall name ${q(ch.name)}` : `set firewall zone ${zn.get(ch.t)} from ${zn.get(ch.f)} firewall name ${q(ch.name)}`);
    // ---------- NAT ----------
    let sn = lab ? lab.natBase : 100, dn = lab ? lab.natBase : 100, stn = lab ? lab.natBase : 100;
    for (const r of ctx.natPolicies) {
      if (r.kind !== "rule") { record(report, "natPolicies", r.name || r.kind, C.MANUAL, `FortiOS-native NAT (${r.kind}) is not lowered for VyOS yet`); continue; }
      const bad = [], notes = []; let conf = C.EXACT;
      const sideN = (list, dir) => { if (!list.length || list.includes("any")) return []; if (list.length > 1) { const ents = list.flatMap((x) => LW.addrEntries(ctx, x).entries); const n = nm("ng", `${r.name}-${dir.slice(0, 3)}`); for (const e of ents) out.grp.push(`set firewall group network-group ${n} network ${q(e.v)}`); return [`${dir} group network-group ${q(n)}`]; } const g = groupOf(list[0]); if (g.bad || g.fqdn) { bad.push(g.bad || "FQDN in a NAT rule"); return []; } return [`${dir} ${g.ref}`]; };
      const sv = (() => { if (!r.service || r.service === "any") return []; const x = LW.svcSpecs(ctx, r.service); if (x.bad) { bad.push(x.bad); return []; } const m = LW.mergeSpecs(x.specs); if (m.length > 1) { bad.push("NAT service with several protocols"); return []; } const s = m[0]; if (!s) return []; if (s.proto === "icmp" || s.proto === "ip") return [`protocol '${s.proto === "ip" ? s.ipProtocol : "icmp"}'`]; return [`protocol '${s.proto}'`, ...(s.dst ? [`destination port '${s.dst.join(",")}'`] : [])]; })();
      const ifOf = (i) => (lab ? lab.natIf : (i && ifName.get(i)) || null); const zoneIf = (zs) => { if (lab) return lab.natIf; if (!zs || zs.length !== 1) return null; const z = ctx.zones.find((x) => x.name === zs[0]); const m = z ? z.interfaces.map((i) => ifName.get(i)).filter(Boolean) : []; return m.length === 1 ? m[0] : null; };
      const lines = []; const s = r.snat;
      if (s && s.type !== "static") {
        const o = ifOf(r.toInterface) || ifOf(s.interface) || zoneIf(r.to); if (!o) bad.push("outbound interface not mapped");
        let tr = "masquerade"; if (s.type === "pool") { const span = A.asSpan(A.expand(ctx, s.addresses)); if (!span) bad.push("pool must be one address or contiguous range"); tr = span || "0.0.0.0"; }
        sn += lab ? 1 : 10; const b = `set nat source rule ${sn}`; lines.push(...[`description ${q(`${P}${r.name}`)}`, ...(o ? [`outbound-interface name ${q(o)}`] : []), ...sideN(r.sources, "source"), ...sideN(r.destinations, "destination"), ...sv, `translation address ${q(tr)}`].map((x) => `${b} ${x}`)); lines.b = b;
      }
      if (s && s.type === "static") {
        const m = A.expand(ctx, [s.address]), rl = A.expand(ctx, r.sources); const ms = m && m.length === 1 ? m[0] : null, rs = rl && rl.length === 1 ? rl[0] : null;
        if (!ms || !rs || ms[1] - ms[0] !== rs[1] - rs[0]) bad.push("static NAT needs equal-size single address / network on both sides");
        const cid = (x) => (x ? (x[0] === x[1] ? A.n2ip(x[0]) : LW.rangeToCidrs(x[0], x[1])[0]) : "0.0.0.0");
        const o = ifOf(r.toInterface) || zoneIf(r.to); if (!o) bad.push("interface of the mapped side not mapped");
        // nat static rules have no `disable` (lab, VyOS rolling 2026.11): an inactive rule is written commented out; the lab run skips them
        if (lab) notes.push("static NAT not loaded in the lab run (static rules cannot be disabled)");
        else { stn += 10; const b = `set nat static rule ${stn}`; const st = [`description ${q(`${P}${r.name}`)}`, `destination address ${q(cid(ms))}`, ...(o ? [`inbound-interface ${q(o)}`] : []), `translation address ${q(cid(rs))}`].map((x) => `${b} ${x}`); lines.push(...(!r.enabled || bad.length ? st.map((x) => `# FCT-REVIEW ${x}`) : st)); if (!r.enabled || bad.length) notes.push("static NAT cannot be disabled on VyOS: written commented out"); }
        if (s.bidirectional === false) notes.push("unidirectional static: VyOS static rules translate both directions");
      }
      if (r.dnat) {
        const pre = A.asSpan(A.expand(ctx, r.destinations)); if (!pre || pre.includes("-")) bad.push("DNAT needs one original destination address");
        const real = A.asSpan(A.expand(ctx, [r.dnat.address])); if (!real) bad.push(`DNAT target ${r.dnat.address} must be one address`);
        if (r.dnat.port && !sv.length) bad.push("port translation without an original service");
        const i = zoneIf(r.from);
        dn += lab ? 1 : 10; const b = `set nat destination rule ${dn}`; lines.push(...[`description ${q(`${P}${r.name}`)}`, ...(i ? [`inbound-interface name ${q(i)}`] : []), `destination address ${q(pre || "0.0.0.0")}`, ...sideN(r.sources, "source"), ...sv, `translation address ${q(real || "0.0.0.0")}`, ...(r.dnat.port ? [`translation port '${r.dnat.port}'`] : [])].map((x) => `${b} ${x}`)); lines.b2 = b;
        if (!i) notes.push("inbound interface not set (several or unmapped)");
      }
      if (!s && !r.dnat) { sn += lab ? 1 : 10; const b = `set nat source rule ${sn}`; lines.push(...[`description ${q(`${P}${r.name}`)}`, ...sideN(r.sources, "source"), ...sideN(r.destinations, "destination"), "exclude"].map((x) => `${b} ${x}`)); lines.b = b; notes.push("no-NAT -> source rule exclude"); }
      out.nat.push(...lines); if ((!r.enabled || bad.length || lab)) for (const b of [lines.b, lines.b2].filter(Boolean)) out.nat.push(`${b} disable`);
      record(report, "natPolicies", r.name, bad.length ? C.MANUAL : lab ? C.APPROX : conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", lab ? "lab run: disabled" : "", ...notes].filter(Boolean).join("; "));
    }
    // ---------- routes ----------
    for (const r of ctx.routes) {
      const ref = r.name || r.destination; const it = ctx.interfaces.find((i) => i.name === r.interface);
      const vrf = lab ? lab.vrf : r.vr && r.vr !== "default" ? clean(r.vr) : null; const base = vrf ? `set vrf name ${vrf} protocols static route ${r.destination}` : `set protocols static route ${r.destination}`;
      if (it && it.kind === "tunnel") { record(report, "routes", ref, C.MANUAL, "route into a tunnel: IPsec Tunnel Maker builds the vti and its route"); continue; }
      if (r.enabled === false) { record(report, "routes", ref, C.APPROX, "disabled route not emitted"); continue; }
      if (r.blackhole) out.rt.push(`${base} blackhole distance '${Math.min(Math.max(Number(r.distance) || 1, 1), 255)}'`);
      else if (r.gateway) out.rt.push(`${base} next-hop ${r.gateway} distance '${Math.min(Math.max(Number(r.distance) || 1, 1), 255)}'`);
      else if (r.interface && ifName.get(r.interface)) { const i = ctx.interfaces.find((x) => x.name === r.interface); if (i && i.mode === "dhcp") { out.rt.push(`${base} dhcp-interface ${q(ifName.get(r.interface))}`); } else out.rt.push(`${base} interface ${ifName.get(r.interface)}`); }
      else { record(report, "routes", ref, C.MANUAL, "route without next hop or mapped interface"); continue; }
      record(report, "routes", ref, lab ? C.APPROX : C.EXACT, lab ? `lab run: in vrf ${lab.vrf}` : "");
    }
    if (lab && ctx.routes.length) out.rt.unshift(`set vrf name ${lab.vrf} table '${lab.table}'`);
    else for (const v of ctx.virtualRouters.filter((x) => x.name !== "default")) out.rt.unshift(`set vrf name ${clean(v.name)} table '${1000 + ctx.virtualRouters.indexOf(v)}'`);
    for (const d of ctx.dynamicRouting) record(report, "dynamicRouting", d.name || d.key || "routing", C.MANUAL, "dynamic routing: configure protocols bgp / ospf by hand");
    // ---------- rest ----------
    for (const v of ctx.vpn) record(report, "vpn", v.name, v.kind === "unsupported" ? C.UNSUPPORTED : C.MANUAL, v.kind === "unsupported" ? v.reason : "IPsec: build it with IPsec Tunnel Maker (lab-tested VyOS renderer); FCT does not generate VyOS IPsec");
    for (const l of ctx.logging) { if (l.key !== "syslog" || lab) { record(report, "logging", l.key === "syslog" ? l.server : l.key, lab ? C.APPROX : C.MANUAL, lab ? "not loaded in the lab run" : `${l.key}: not converted`); continue; } out.log.push(`set system syslog remote ${l.server} facility all level 'info'`, ...(Number(l.port) && Number(l.port) !== 514 ? [`set system syslog remote ${l.server} port '${l.port}'`] : []), ...(l.mode === "tcp" ? [`set system syslog remote ${l.server} protocol 'tcp'`] : [])); record(report, "logging", l.server, C.EXACT); }
    for (const u of ctx.users) record(report, "users", u.name || u.key, C.MANUAL, "users: create system login users by hand");
    for (const p of ctx.profiles) record(report, "profiles", p.name || p.key, C.UNSUPPORTED, "security profiles have no VyOS equivalent");
    for (const h of ctx.ha) record(report, "ha", h.key, C.MANUAL, "HA is never enabled by the tool: use high-availability vrrp by hand");
    return [...out.sys, ...out.ifs, ...out.grp, ...out.fw, ...out.zone, ...out.nat, ...out.rt, ...out.log];
  }
}
