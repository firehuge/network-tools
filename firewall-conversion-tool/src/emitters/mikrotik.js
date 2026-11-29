// IR -> MikroTik RouterOS 7 script (paste into the terminal or /import). Lab-tested on the CHR (RouterOS 7.24) with
// FCT-prefixed address lists, interface lists and rules in an unreferenced chain.
// Model differences handled here (each one is recorded in the report):
// - Zones -> interface lists; policies -> chain=forward rules in order (in-interface-list / out-interface-list).
//   RouterOS forwards everything by default: the script starts with established/related accept + invalid drop and
//   ends with a drop-all, like the source's default deny.
// - Objects -> address lists (groups flattened; RouterOS lists cannot nest). Services are per rule: one rule per
//   protocol (tcp/udp ports as comma lists, ICMP type:code, IP protocol number).
// - RouterOS filters after destination NAT: pre-NAT destinations are rewritten to the real address and port.
// - NAT: interface SNAT -> masquerade, pool -> src-nat, static 1:1 -> netmap (both directions), DNAT -> dst-nat.
// - IPsec is not generated: build the tunnels with IPsec Tunnel Maker (it has a lab-tested MikroTik renderer).
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { makeNamer } from "../core/names.js";
import { TARGET_LIMITS } from "../core/limits.js";
import * as A from "../core/addrmath.js";
import * as LW from "../core/lower.js";

export const id = "mikrotik";
export const label = "MikroTik RouterOS 7 (script)";
const C = CONFIDENCE;
const q = (s) => (/^[A-Za-z0-9._:/,@+-]+$/.test(String(s)) ? String(s) : `"${String(s).replace(/["\\$]/g, (m) => `\\${m}`)}"`);
const clean = (n) => String(n).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^[._-]+/, "") || "fct";
const DAYS = { sunday: "sun", monday: "mon", tuesday: "tue", wednesday: "wed", thursday: "thu", friday: "fri", saturday: "sat" };

export function planInterfaces(ir, opts = {}) {
  return LW.planGeneric(ir, opts, { ports: (n) => Array.from({ length: n }, (_, i) => `ether${i + 2}`), agg: (k) => `bond${k + 1}`, lo: (k) => `lo${k}`, vlan: (p, v) => `${p}.${v}` });
}

export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->mikrotik`, TARGET_LIMITS.mikrotik || []); const guide = [];
  const lab = opts.lab || null; const P = lab ? lab.prefix : opts.namePrefix || "";
  const plan = planInterfaces(ir, opts); const T = (n) => (plan.byName[n] ? plan.byName[n].target : null);
  const L = [`# Firewall Conversion Tool: ${ir.source.vendor} -> MikroTik RouterOS 7. Review rules with FCT-REVIEW comments (disabled) before use.`];
  if (ir.contexts.length > 1) { guide.push("Several source contexts (VDOM / vsys / context): RouterOS has one firewall; each context is a section with its own prefix. Use one router per context or merge by hand."); }
  ir.contexts.forEach((ctx, ci) => { const pre = ir.contexts.length > 1 ? `${P}${clean(ctx.name)}-` : P; if (ir.contexts.length > 1) L.push(`# ===== context ${ctx.name} =====`); L.push(...emitContext(ctx, pre)); });
  for (const f of ir.findings) report.notes.push(f);
  guide.push("Run the script on a lab RouterOS first (/import file=converted.rsc verbose=yes) or paste it into the terminal; it adds and never removes. Check the interface mapping (the script renames nothing: map the target ports in the grid).",
    "The forward chain starts with established/related accept and invalid drop and ends with a drop-all. Rules marked FCT-REVIEW are disabled.",
    "IPsec tunnels are not generated: use IPsec Tunnel Maker, then check that the VPN interface list matches the tunnel interfaces.");
  return { files: { firewall: L.join("\n") + "\n" }, guide, report };

  function emitContext(ctx0, pre) {
    const fn = LW.lowerFortiNat(ctx0); for (const x of fn.records) record(report, "natPolicies", x.ref, x.ok ? C.APPROX : C.MANUAL, x.note);
    const ctx = LW.withImplicitZones(fn.ctx); for (const n of ctx.implicitNotes) report.notes.push(`${ctx.name}: ${n}`);
    const out = { sys: [], ifs: [], lists: [], members: [], addr: [], al: [], rt: [], filt: [], nat: [], log: [] };
    const namer = makeNamer({ maxLen: 63, clean }); const nm = (ns, n) => `${pre}${namer(ns, n, 63 - pre.length)}`;
    const chain = lab ? lab.chain : "forward"; const sch = lab ? lab.natChain : null;
    // ---------- system ----------
    for (const s of ctx.system) {
      if (lab) { record(report, "system", s.key, C.APPROX, "not loaded in the lab run"); continue; }
      if (s.key === "hostname") { out.sys.push(`/system identity set name=${q(s.value)}`); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "dns" && (s.servers || []).length) { out.sys.push(`/ip dns set servers=${s.servers.join(",")}`); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "ntp" && (s.servers || []).length) { out.sys.push("/system ntp client set enabled=yes", ...s.servers.map((x) => `/system ntp client servers add address=${q(x)}`)); record(report, "system", s.key, C.EXACT); }
      else if (s.key === "timezone") { out.sys.push(`/system clock set time-zone-name=${q(s.value)}`); record(report, "system", s.key, /\//.test(s.value) ? C.EXACT : C.MANUAL, /\//.test(s.value) ? "" : "time zone is not an Olson name: set it by hand"); }
      else record(report, "system", s.key, C.MANUAL, `${s.key}: not converted`);
    }
    for (const m of ctx.management) record(report, "management", m.key, C.MANUAL, "management access: set /ip service and the input chain by hand");
    // ---------- interfaces ----------
    const ifName = new Map();
    for (const i of ctx.interfaces) {
      const t = T(i.name);
      if (!t || t === "skip") { record(report, "interfaces", i.name, plan.byName[i.name] && (!plan.byName[i.name].used || plan.byName[i.name].covered) ? C.APPROX : C.MANUAL, plan.byName[i.name] && plan.byName[i.name].note || "not mapped to a target port"); continue; }
      ifName.set(i.name, t);
      if (lab) { record(report, "interfaces", i.name, C.APPROX, "not loaded in the lab run"); continue; }
      const notes = [];
      if (i.kind === "vlan") out.ifs.push(`/interface vlan add name=${q(t)} interface=${q(T(i.parent))} vlan-id=${i.vlanId}${i.description ? ` comment=${q(i.description)}` : ""}`);
      else if (i.kind === "aggregate") out.ifs.push(`/interface bonding add name=${q(t)} mode=802.3ad slaves=${(i.members || []).map((m) => T(m)).filter((x) => x && x !== "skip").join(",") || "ether-unmapped"}`);
      else if (i.kind === "loopback") { out.ifs.push(`/interface bridge add name=${q(t)} comment=${q(`loopback ${i.name}`)}`); notes.push("loopback -> bridge without ports (RouterOS convention)"); }
      else { if (i.description) out.ifs.push(`/interface ethernet set [ find default-name=${t} ] comment=${q(i.description)}`); if (i.kind === "switch") notes.push(`bridge / switch ${i.name} -> port ${t}; add more ports to a bridge by hand`); }
      if (i.mtu) out.ifs.push(`/interface ${i.kind === "vlan" ? "vlan" : i.kind === "aggregate" ? "bonding" : "ethernet"} set [ find name=${t} ] mtu=${i.mtu}`);
      if (i.status === "down") out.ifs.push(`/interface set [ find name=${t} ] disabled=yes`);
      if (i.mode === "dhcp") out.ifs.push(`/ip dhcp-client add interface=${q(t)} add-default-route=yes disabled=no`);
      else if (i.mode === "pppoe") notes.push("PPPoE: add /interface pppoe-client by hand");
      for (const ip of [i.ip, ...(i.secondary || []).map((x) => x.ip)].filter(Boolean)) out.ifs.push(`/ip address add address=${ip} interface=${q(t)}`);
      if ((i.allowaccess || []).length) notes.push(`management access ${i.allowaccess.join(",")}: allow it in the input chain by hand`);
      record(report, "interfaces", i.name, notes.length ? C.APPROX : C.EXACT, [`-> ${t}`, ...notes].join("; "));
    }
    // ---------- zones -> interface lists ----------
    const zl = new Map();
    for (const z of ctx.zones) {
      const n = nm("list", z.name); zl.set(z.name, n); out.lists.push(`/interface list add name=${q(n)}${z.description ? ` comment=${q(z.description)}` : ""}`);
      const mem = z.interfaces.map((i) => ifName.get(i)).filter(Boolean);
      if (!lab) for (const m of mem) out.members.push(`/interface list member add list=${q(n)} interface=${q(m)}`);
      const tun = z.interfaces.filter((i) => (ctx.interfaces.find((x) => x.name === i) || {}).kind === "tunnel");
      (z.implicit ? () => {} : record)(report, "zones", z.name, lab ? C.APPROX : tun.length ? C.APPROX : C.EXACT, [`-> interface list ${n}`, lab ? "members not loaded in the lab run" : "", tun.length ? `tunnel members ${tun.join(",")}: add the IPsec Tunnel Maker interfaces to this list` : ""].filter(Boolean).join("; "));
    }
    for (const v of ctx.virtualRouters) record(report, "virtualRouters", v.name, v.name === "default" ? C.EXACT : C.APPROX, v.name === "default" ? "main table" : `routing table ${v.name} (fib); assign interfaces with /ip vrf or routing rules by hand`);
    // ---------- address lists ----------
    const lists = new Map(); // IR name -> list name | { bad }
    const listOf = (name) => {
      if (lists.has(name)) return lists.get(name);
      const r = LW.addrEntries(ctx, name);
      if (r.bad && !r.entries.length) { lists.set(name, { bad: r.bad }); return lists.get(name); }
      const n = nm("al", name); for (const e of r.entries) out.al.push(`/ip firewall address-list add list=${q(n)} address=${e.v}${e.kind === "fqdn" ? "" : ""}`);
      lists.set(name, { n, partial: r.partial, note: r.note, fqdn: r.entries.some((e) => e.kind === "fqdn") }); return lists.get(name);
    };
    for (const a of ctx.addresses) { const r = listOf(a.name); record(report, "addresses", a.name, r.bad ? C.UNSUPPORTED : r.fqdn ? C.APPROX : C.EXACT, r.bad ? r.bad : [`-> address list ${r.n}`, r.fqdn ? "FQDN entry: RouterOS resolves it with its DNS client" : ""].filter(Boolean).join("; ")); }
    for (const g of ctx.addressGroups) { const r = listOf(g.name); record(report, "addressGroups", g.name, r.bad ? C.MANUAL : r.partial || r.note ? C.APPROX : C.EXACT, r.bad || [`-> address list ${r.n} (flattened)`, r.partial ? `members not converted: ${r.partial}` : "", r.note || ""].filter(Boolean).join("; ")); }
    for (const s of ctx.services) { const r = LW.svcSpecs(ctx, s.name); record(report, "services", s.name, r.bad ? C.UNSUPPORTED : C.EXACT, r.bad || "inline protocol / port match in each rule"); }
    for (const g of ctx.serviceGroups) { const r = LW.svcSpecs(ctx, g.name); record(report, "serviceGroups", g.name, r.bad ? C.MANUAL : r.partial ? C.APPROX : C.EXACT, r.bad || r.partial || "inline: one rule per protocol"); }
    for (const a of ctx.applications || []) record(report, "applications", a.name || a.key, C.UNSUPPORTED, "custom application: RouterOS has no App-ID (layer7-protocol regex is not a replacement)");
    // ---------- schedules -> time= ----------
    const timeOf = new Map();
    for (const s of ctx.schedules) {
      if (s.type === "recurring") { const d = (s.days || []).map((x) => DAYS[x]).filter(Boolean); const end = s.end === "00:00" ? "23:59:59" : `${s.end}:00`; timeOf.set(s.name, `${s.start}:00-${end}${d.length && d.length < 7 ? `,${d.join(",")}` : ""}`); record(report, "schedules", s.name, C.EXACT, "-> time= matcher on each rule"); }
      else record(report, "schedules", s.name, C.MANUAL, `${s.type} schedule: RouterOS rules take one daily time window (time=); not converted`);
    }
    // ---------- routes ----------
    const tables = new Set();
    for (const r of ctx.routes) {
      const ref = r.name || r.destination; const tbl = lab ? lab.table : r.vr && r.vr !== "default" ? clean(r.vr) : null;
      if (tbl && !tables.has(tbl)) { tables.add(tbl); out.rt.push(`/routing table add name=${q(tbl)} fib`); }
      const it = ctx.interfaces.find((i) => i.name === r.interface);
      if (it && it.kind === "tunnel") { record(report, "routes", ref, C.MANUAL, "route into a tunnel: IPsec Tunnel Maker builds the tunnel and its route"); continue; }
      const gw = r.blackhole ? null : r.gateway || (r.interface && ifName.get(r.interface)) || null;
      if (!r.blackhole && !gw) { record(report, "routes", ref, C.MANUAL, "route without next hop or mapped interface (DHCP default route: the DHCP client adds it)"); continue; }
      out.rt.push(`/ip route add dst-address=${r.destination}${r.blackhole ? " blackhole" : ` gateway=${gw}`} distance=${Math.min(Math.max(Number(r.distance) || 1, 1), 255)}${tbl ? ` routing-table=${q(tbl)}` : ""}${r.enabled === false ? " disabled=yes" : ""}${r.comment || P ? ` comment=${q(`${P}${r.comment || r.name || r.destination}`.slice(0, 250))}` : ""}`);
      record(report, "routes", ref, lab ? C.APPROX : C.EXACT, lab ? `lab run: loaded in routing table ${lab.table}` : r.gateway ? "" : "interface route");
    }
    for (const d of ctx.dynamicRouting) record(report, "dynamicRouting", d.name || d.key || "bgp", C.MANUAL, "dynamic routing: configure /routing bgp / ospf by hand");
    // ---------- filter ----------
    const rewrite = LW.dnatRewrites(ctx);
    out.filt.push(`/ip firewall filter add chain=${chain} action=accept connection-state=established,related,untracked comment=${q(`${P || "FCT "}stateful`)}`, `/ip firewall filter add chain=${chain} action=drop connection-state=invalid comment=${q(`${P || "FCT "}invalid`)}`);
    let k = 0;
    for (const p of ctx.securityPolicies) {
      const bad = [], notes = []; let conf = C.EXACT;
      if ((p.users || []).length) bad.push(`user match ${p.users.join(",")}`);
      if ((p.urlCategories || []).length) bad.push("URL categories");
      if ((p.applications || []).length && !(p.services || []).includes("application-default")) bad.push(`App-ID ${p.applications.join(",")}`);
      if ((p.applications || []).length && (p.services || []).includes("application-default")) bad.push(`App-ID ${p.applications.join(",")} with application-default (no port equivalent here)`);
      if (p.internetService) bad.push("internet service (ISDB)");
      if (p.serviceNegate) bad.push("negated service");
      if (p.profiles && Object.keys(p.profiles).length) { notes.push("security profiles not converted"); conf = C.APPROX; }
      const rw = rewrite(p); if (rw.notes.length) { notes.push(...rw.notes); conf = C.APPROX; }
      const side = (list, neg, dir, base) => {
        if (!list.length || list.includes("any") || list.includes("all")) return neg ? (bad.push(`negated any on ${dir}`), "") : "";
        let n;
        if (list.length === 1) { const r = listOf(list[0]); if (r.bad) { bad.push(r.bad); return ""; } n = r.n; if (r.partial) { notes.push(`${list[0]}: ${r.partial}`); conf = C.APPROX; } }
        else { n = nm("al", `${p.name}-${dir}`); const ents = []; for (const x of list) { const r = LW.addrEntries(ctx, x); if (r.bad && !r.entries.length) bad.push(r.bad); ents.push(...r.entries); } for (const e of ents) out.al.push(`/ip firewall address-list add list=${q(n)} address=${e.v}`); notes.push(`${dir} -> address list ${n}`); }
        return ` ${dir}-address-list=${neg ? "!" : ""}${q(n)}`;
      };
      const src = side(p.sources, p.sourceNegate, "src"), dst = side(rw.dsts, p.destinationNegate, "dst");
      // services
      let specs = []; let anySvc = false;
      for (const s of rw.services.filter((x) => x !== "application-default")) { const r = LW.svcSpecs(ctx, s); if (r.any) { anySvc = true; break; } if (r.bad) bad.push(r.bad); if (r.partial) { notes.push(r.partial); conf = C.APPROX; } specs.push(...r.specs); }
      if (!rw.services.filter((x) => x !== "application-default").length) anySvc = true;
      specs = anySvc ? [null] : LW.mergeSpecs(specs).flatMap((s) => (s.proto === "tcp_udp" ? [{ ...s, proto: "tcp" }, { ...s, proto: "udp" }] : [s]));
      if (!specs.length) specs = [null];
      const svcPart = (s) => { if (!s) return ""; if (s.proto === "icmp") return ` protocol=icmp${s.icmpType != null ? ` icmp-options=${s.icmpType}${s.icmpCode != null ? `:${s.icmpCode}` : ""}` : ""}`; if (s.proto === "ip") return ` protocol=${s.ipProtocol}`; return ` protocol=${s.proto}${s.dst ? ` dst-port=${s.dst.join(",")}` : ""}${s.src ? ` src-port=${s.src}` : ""}`; };
      if (specs.length > 1) { notes.push(`${specs.length} rules (one per protocol / port set)`); }
      // zones
      const zones = (list) => (!list.length || list.includes("any") ? [null] : list.map((z) => zl.get(z) || (bad.push(`zone ${z} not defined`), null)).filter((x, i, a) => a.indexOf(x) === i));
      const froms = zones(p.fromInterfaces), tos = zones(p.toInterfaces);
      if (froms.length * tos.length > 1) notes.push(`${froms.length * tos.length} zone pairs -> one rule each`);
      let time = ""; if (p.schedule && p.schedule !== "always") { const t = timeOf.get(p.schedule); if (!t) bad.push(`schedule ${p.schedule} not convertible`); else time = ` time=${t}`; }
      const rst = p.action !== "accept" && /reset/.test(p.sourceAction || "");
      const actOf = (s) => (p.action === "accept" ? "accept" : !rst ? "drop" : s && s.proto === "tcp" ? "reject reject-with=tcp-reset" : "reject reject-with=icmp-admin-prohibited");
      if (rst) notes.push("reset -> reject: tcp-reset for TCP-only rules, ICMP admin-prohibited otherwise (RouterOS accepts tcp-reset only with protocol=tcp, lab)");
      const enabled = p.enabled && !bad.length;
      const cmt = q(`${P}${p.name}${bad.length ? ` FCT-REVIEW: ${bad.join("; ")}` : ""}`.replace(/\s+/g, " ").slice(0, 250));
      for (const f of froms) for (const t of tos) for (const s of specs) { k++; out.filt.push(`/ip firewall filter add chain=${chain} action=${actOf(s)}${f ? ` in-interface-list=${q(f)}` : ""}${t ? ` out-interface-list=${q(t)}` : ""}${src}${dst}${svcPart(s)}${time}${p.log === "all" ? ` log=yes log-prefix=${q(String(p.name).slice(0, 20))}` : ""}${enabled ? "" : " disabled=yes"} comment=${cmt}`); }
      record(report, "securityPolicies", p.name, bad.length ? C.MANUAL : conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }
    out.filt.push(`/ip firewall filter add chain=${chain} action=drop comment=${q(`${P || "FCT "}default deny`)}`);
    // ---------- NAT ----------
    for (const r of ctx.natPolicies) {
      if (r.kind !== "rule") { record(report, "natPolicies", r.name || r.kind, C.MANUAL, `FortiOS-native NAT (${r.kind}) is not lowered for RouterOS yet: rebuild as dst-nat / src-nat`); continue; }
      const bad = [], notes = []; let conf = C.EXACT;
      const one = (list, dir) => { if (!list.length || list.includes("any")) return ""; if (list.length === 1) { const r2 = listOf(list[0]); if (r2.bad) { bad.push(r2.bad); return ""; } return ` ${dir}-address-list=${q(r2.n)}`; } const n = nm("al", `${r.name}-${dir}`); for (const x of list) for (const e of LW.addrEntries(ctx, x).entries) out.al.push(`/ip firewall address-list add list=${q(n)} address=${e.v}`); return ` ${dir}-address-list=${q(n)}`; };
      const sp = (() => { if (!r.service || r.service === "any") return [""]; const x = LW.svcSpecs(ctx, r.service); if (x.bad) { bad.push(x.bad); return [""]; } return LW.mergeSpecs(x.specs).flatMap((s) => (s.proto === "tcp_udp" ? [{ ...s, proto: "tcp" }, { ...s, proto: "udp" }] : [s])).map((s) => (s.proto === "icmp" ? " protocol=icmp" : s.proto === "ip" ? ` protocol=${s.ipProtocol}` : ` protocol=${s.proto}${s.dst ? ` dst-port=${s.dst.join(",")}` : ""}`)); })();
      const outIf = (() => { const i = r.toInterface || (r.snat && r.snat.interface); if (i && ifName.get(i) && !lab) return ` out-interface=${q(ifName.get(i))}`; if (r.to && r.to.length === 1 && zl.get(r.to[0])) return ` out-interface-list=${q(zl.get(r.to[0]))}`; return ""; })();
      const inIf = r.from && r.from.length === 1 && zl.get(r.from[0]) ? ` in-interface-list=${q(zl.get(r.from[0]))}` : "";
      const cm = (x) => q(`${P}${r.name}${x || ""}${bad.length ? ` FCT-REVIEW: ${bad.join("; ")}` : ""}`.slice(0, 250));
      const lines = [];
      const s = r.snat;
      if (s) {
        const src = one(r.sources, "src"), dst = one(r.destinations, "dst");
        if (s.type === "interface") { if (!outIf) bad.push("masquerade needs an egress interface"); for (const x of sp) lines.push(`chain=${sch ? sch.src : "srcnat"} action=masquerade${outIf}${src}${dst}${x}`); }
        else if (s.type === "pool") { const ents = s.addresses.flatMap((a) => LW.addrEntries(ctx, a).entries); const sp2 = A.expand(ctx, s.addresses); const span = A.asSpan(sp2); if (!span) bad.push("NAT pool must be one address or one contiguous range"); for (const x of sp) lines.push(`chain=${sch ? sch.src : "srcnat"} action=src-nat to-addresses=${span || (ents[0] || {}).v || "0.0.0.0"}${outIf}${src}${dst}${x}`); if (!s.pat) notes.push("non-PAT pool -> src-nat (RouterOS translates ports when needed)"); }
        else if (s.type === "static") { const m = A.expand(ctx, [s.address]); const real = A.expand(ctx, r.sources); const ms = m && m.length === 1 ? m[0] : null; const rs = real && real.length === 1 ? real[0] : null; if (!ms || !rs || ms[1] - ms[0] !== rs[1] - rs[0]) { bad.push("static NAT needs equal-size single address / network on both sides"); } const toA = ms ? (ms[0] === ms[1] ? A.n2ip(ms[0]) : LW.rangeToCidrs(ms[0], ms[1])[0]) : "0.0.0.0"; const fromA = rs ? (rs[0] === rs[1] ? A.n2ip(rs[0]) : LW.rangeToCidrs(rs[0], rs[1])[0]) : "0.0.0.0"; lines.push(`chain=${sch ? sch.src : "srcnat"} action=netmap src-address=${fromA} to-addresses=${toA}${outIf}`); if (s.bidirectional !== false) { lines.push(`chain=${sch ? sch.dst : "dstnat"} action=netmap dst-address=${toA} to-addresses=${fromA}`); notes.push("bidirectional static -> netmap in srcnat and dstnat"); } }
      }
      if (r.dnat) {
        const src = one(r.sources, "src"); const pre = A.expand(ctx, r.destinations); const preIp = A.asSpan(pre);
        if (!preIp || preIp.includes("-")) bad.push("DNAT needs a single original destination address");
        const real = A.asSpan(A.expand(ctx, [r.dnat.address])); if (!real) bad.push(`DNAT target ${r.dnat.address} must be one address or range`);
        if (r.dnat.port && (!r.service || r.service === "any")) bad.push("port translation without an original service");
        for (const x of sp) lines.push(`chain=${sch ? sch.dst : "dstnat"} action=dst-nat dst-address=${preIp || "0.0.0.0"}${inIf}${src}${x} to-addresses=${real || "0.0.0.0"}${r.dnat.port ? ` to-ports=${r.dnat.port}` : ""}`);
      }
      if (!s && !r.dnat) { record(report, "natPolicies", r.name, C.APPROX, "no-NAT rule: RouterOS needs an accept rule before the srcnat rules"); lines.push(`chain=${sch ? sch.src : "srcnat"} action=accept${one(r.sources, "src")}${one(r.destinations, "dst")}`); }
      const en = r.enabled && !bad.length && !lab;
      for (const l of lines) out.nat.push(`/ip firewall nat add ${l}${en ? "" : " disabled=yes"} comment=${cm()}`);
      if (s || r.dnat) record(report, "natPolicies", r.name, bad.length ? C.MANUAL : lab ? C.APPROX : conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", lab ? "lab run: disabled, in an unreferenced chain" : "", ...notes].filter(Boolean).join("; "));
    }
    // ---------- VPN / logging / rest ----------
    for (const v of ctx.vpn) record(report, "vpn", v.name, v.kind === "unsupported" ? C.UNSUPPORTED : C.MANUAL, v.kind === "unsupported" ? v.reason : "IPsec: build it with IPsec Tunnel Maker (lab-tested MikroTik renderer); FCT does not generate RouterOS IPsec");
    for (const l of ctx.logging) {
      if (l.key !== "syslog" || lab) { record(report, "logging", l.key === "syslog" ? l.server : l.key, lab ? C.APPROX : C.MANUAL, lab ? "not loaded in the lab run" : `${l.key}: not converted`); continue; }
      const n = clean(`fct-${l.server}`).slice(0, 30); out.log.push(`/system logging action add name=${n} target=remote remote=${l.server} remote-port=${l.port || 514}${l.mode === "tcp" ? " remote-protocol=tcp" : ""}`, `/system logging add action=${n} topics=firewall`, `/system logging add action=${n} topics=info`); record(report, "logging", l.server, C.EXACT);
    }
    for (const u of ctx.users) record(report, "users", u.name || u.key, C.MANUAL, "users: create /user entries by hand");
    for (const p of ctx.profiles) record(report, "profiles", p.name || p.key, C.UNSUPPORTED, "security profiles have no RouterOS equivalent");
    for (const h of ctx.ha) record(report, "ha", h.key, C.MANUAL, "HA is never enabled by the tool: use VRRP on RouterOS by hand");
    return [...out.sys, ...out.ifs, ...out.lists, ...out.members, ...out.al, ...out.rt, ...out.filt, ...out.nat, ...out.log];
  }
}
