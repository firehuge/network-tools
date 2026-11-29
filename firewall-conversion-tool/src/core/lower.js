// Shared lowering helpers for the stateful-filter targets (RouterOS, VyOS, pfSense): flatten IR objects into literal
// values, flatten services into protocol / port specs, rewrite pre-NAT destinations to real ones (these targets filter
// after destination NAT), plan target interfaces. Import as a namespace: `import * as LW from "../core/lower.js"`.
import * as A from "./addrmath.js";

// PAN-OS predefined services that IR policies may name without defining them
export const PREDEF_SVC = { "service-http": [{ proto: "tcp", dst: ["80", "8080"], src: null }], "service-https": [{ proto: "tcp", dst: ["443"], src: null }] };

export const rangeToCidrs = (s, e) => { const out = []; while (s <= e) { let size = 1; let p = 32; while (p > 0 && s % (size * 2) === 0 && s + size * 2 - 1 <= e) { size *= 2; p--; } out.push(`${A.n2ip(s)}/${p}`); s += size; } return out; };

// IR address or group name -> { entries: [{ kind: "cidr" | "range" | "fqdn", v }], bad }
export function addrEntries(ctx, name, depth = 0) {
  if (name === "any" || name === "all") return { entries: [{ kind: "cidr", v: "0.0.0.0/0" }], any: true };
  if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(name)) return { entries: [{ kind: "cidr", v: name.includes("/") ? name : `${name}/32` }] };
  const a = ctx.addresses.find((x) => x.name === name);
  if (a) {
    if (a.type === "ip-netmask") return { entries: [{ kind: "cidr", v: a.value }] };
    if (a.type === "ip-range") return { entries: [{ kind: "range", v: a.value }] };
    if (a.type === "fqdn") return { entries: [{ kind: "fqdn", v: a.value }] };
    return { entries: [], bad: `${a.type} address ${name}${a.reason ? ` (${a.reason})` : ""}` };
  }
  const g = ctx.addressGroups.find((x) => x.name === name);
  if (!g) return { entries: [], bad: `address ${name} not defined` };
  if (depth > 10) return { entries: [], bad: `group ${name} nested too deep` };
  if (g.dynamicFilter) return { entries: [], bad: `dynamic group ${name}` };
  if (g.exclude && g.exclude.length) {
    const r = A.expand(ctx, [name]); if (!r) return { entries: [], bad: `exclusion group ${name} with non-IP members` };
    return { entries: r.flatMap(([s, e]) => (s === e ? [{ kind: "cidr", v: `${A.n2ip(s)}/32` }] : rangeToCidrs(s, e).length <= 8 ? rangeToCidrs(s, e).map((v) => ({ kind: "cidr", v })) : [{ kind: "range", v: `${A.n2ip(s)}-${A.n2ip(e)}` }])), note: `exclusion group ${name} expanded to ranges` };
  }
  const out = []; const bad = [];
  for (const m of g.members) { const r = addrEntries(ctx, m, depth + 1); out.push(...r.entries); if (r.bad) bad.push(r.bad); }
  return { entries: out, bad: !out.length && bad.length ? bad.join("; ") : null, partial: out.length && bad.length ? bad.join("; ") : null };
}

// IR service or service group name -> { specs: [{ proto: "tcp"|"udp"|"sctp"|"icmp"|"ip", dst: [ports] | null, src, icmpType, icmpCode, ipProtocol }], bad }
export function svcSpecs(ctx, name, depth = 0) {
  if (name === "any" || name === "ALL" || name === "all") return { specs: [], any: true };
  if (name.startsWith("__port:")) { const [port, proto] = name.slice(7).split("/"); return { specs: [{ proto, dst: [port], src: null }] }; }
  if (PREDEF_SVC[name] && !ctx.services.some((x) => x.name === name)) return { specs: PREDEF_SVC[name].map((x) => ({ ...x })) };
  const s = ctx.services.find((x) => x.name === name);
  if (s) {
    if (s.protocol === "ports" || (!s.protocol && ((s.tcp || []).length || (s.udp || []).length))) {
      const specs = [];
      for (const p of ["tcp", "udp", "sctp"]) {
        const bySrc = new Map(); for (const e of s[p] || []) { const k = e.src || ""; if (!bySrc.has(k)) bySrc.set(k, []); bySrc.get(k).push(e.dst === "1-65535" || e.dst === "0-65535" ? null : String(e.dst)); }
        for (const [src, dst] of bySrc) specs.push({ proto: p, dst: dst.includes(null) ? null : dst, src: src && src !== "1-65535" && src !== "0-65535" ? src : null });
      }
      return specs.length ? { specs } : { specs: [], bad: `service ${name} has no ports` };
    }
    if (s.protocol === "icmp") return { specs: [{ proto: "icmp", icmpType: s.icmpType ?? null, icmpCode: s.icmpCode ?? null }] };
    if (s.protocol === "ip") return Number(s.ipProtocol) === 0 ? { specs: [], any: true } : { specs: [{ proto: "ip", ipProtocol: Number(s.ipProtocol) }] };
    return { specs: [], bad: `service ${name}: ${s.reason || s.protocol} not convertible` };
  }
  const g = ctx.serviceGroups.find((x) => x.name === name);
  if (!g) return { specs: [], bad: `service ${name} not defined` };
  if (depth > 10) return { specs: [], bad: `service group ${name} nested too deep` };
  const out = []; const bad = [];
  for (const m of g.members) { const r = svcSpecs(ctx, m, depth + 1); if (r.any) return { specs: [], any: true }; out.push(...r.specs); if (r.bad) bad.push(r.bad); }
  return { specs: out, bad: !out.length && bad.length ? bad.join("; ") : null, partial: out.length && bad.length ? bad.join("; ") : null };
}

// merge specs: same proto + src -> one spec with all dst ports; tcp+udp with identical ports -> proto "tcp_udp"
export function mergeSpecs(specs) {
  const m = new Map(); const rest = [];
  for (const s of specs) {
    if (!["tcp", "udp", "sctp"].includes(s.proto)) { if (!rest.some((r) => JSON.stringify(r) === JSON.stringify(s))) rest.push(s); continue; }
    const k = `${s.proto}|${s.src || ""}`; const cur = m.get(k);
    if (!cur) m.set(k, { ...s, dst: s.dst ? [...s.dst] : null }); else if (cur.dst === null || s.dst === null) cur.dst = null; else for (const d of s.dst) if (!cur.dst.includes(d)) cur.dst.push(d);
  }
  const out = [...m.values()];
  const t = out.find((s) => s.proto === "tcp"), u = out.find((s) => s.proto === "udp");
  if (t && u && (t.src || "") === (u.src || "") && JSON.stringify(t.dst) === JSON.stringify(u.dst)) return [{ ...t, proto: "tcp_udp" }, ...out.filter((s) => s !== t && s !== u), ...rest];
  return [...out, ...rest];
}

// pre-NAT destination -> real address rewrites for targets that filter after destination NAT
// Does policy service `s` match the NAT's original service `natSvc` exactly (same name, or one protocol + one port equal
// to a lowered "__port:P/proto")? Then the policy's service is rewritten to the real port.
export function sameSvc(ctx, s, natSvc) {
  if (s === natSvc) return true;
  const a = svcSpecs(ctx, s), b = svcSpecs(ctx, natSvc);
  if (a.any || b.any || a.bad || b.bad || a.specs.length !== 1 || b.specs.length !== 1) return false;
  const x = a.specs[0], y = b.specs[0];
  return x.proto === y.proto && !x.src && !y.src && Array.isArray(x.dst) && Array.isArray(y.dst) && x.dst.length === 1 && y.dst.length === 1 && x.dst[0] === y.dst[0];
}

export function dnatRewrites(ctx) {
  const rw = [];
  for (const r of ctx.natPolicies) {
    if (r.kind !== "rule" || !r.enabled) continue;
    if (r.dnat && r.destinations.length === 1 && r.destinations[0] !== "any") rw.push({ pre: r.destinations[0], real: r.dnat.address, port: r.dnat.port, from: r.from, svc: r.service });
    if (r.snat && r.snat.type === "static" && r.snat.bidirectional !== false && r.sources.length === 1) rw.push({ pre: r.snat.address, real: r.sources[0], port: null, from: r.to });
  }
  const same = (x, y) => { if (x === y) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [y]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };
  const svcProto = (name) => { const sd = ctx.services.find((x) => x.name === name); return sd && sd.protocol === "ports" && !(sd.tcp || []).length && (sd.udp || []).length ? "udp" : "tcp"; };
  return (p) => {
    let dsts = [...p.destinations]; let services = [...p.services]; const notes = [];
    if (!dsts.includes("any")) for (const w of rw) {
      if (!dsts.some((d) => same(d, w.pre))) continue;
      dsts = dsts.map((d) => (same(d, w.pre) ? w.real : d)); notes.push(`destination ${w.pre} -> real ${w.real} (the target filters after destination NAT)`);
      if (w.port && w.svc && w.svc !== "any" && services.some((s) => sameSvc(ctx, s, w.svc))) { const pr = /^__port:/.test(w.svc) ? w.svc.split("/")[1] : svcProto(w.svc); services = services.map((s) => (sameSvc(ctx, s, w.svc) ? `__port:${w.port}/${pr}` : s)); notes.push(`service ${w.svc.replace(/^__port:/, "")} -> real port ${w.port}`); }
    }
    return { dsts: [...new Set(dsts)], services, notes };
  };
}

// networks reachable through a zone (connected + routed), or null when the zone holds the default route
export function zoneNets(ctx, z) {
  const zi = (ctx.zones.find((x) => x.name === z) || { interfaces: [z] }).interfaces;
  if (ctx.routes.some((r) => r.destination === "0.0.0.0/0" && zi.includes(r.interface))) return null;
  const nets = []; for (const i of ctx.interfaces) if (zi.includes(i.name)) for (const ip of [i.ip, ...(i.secondary || []).map((x) => x.ip)].filter(Boolean)) { const c = A.cidrRange(ip); if (c) nets.push(`${A.n2ip(c[0])}/${ip.split("/")[1]}`); }
  for (const r of ctx.routes) if (zi.includes(r.interface) && !r.blackhole) nets.push(r.destination);
  return nets.length ? [...new Set(nets)] : null;
}

// generic interface plan. cfg: { ports(n) -> default port list, agg(k), lo(k), vlan(parentTarget, vid), sub: true }
export function planGeneric(ir, opts, cfg) {
  const ports = opts.targetPorts && opts.targetPorts.length ? opts.targetPorts : cfg.ports(8);
  const map = opts.interfaceMap || {}; const taken = new Set(Object.values(map).filter((v) => v && v !== "skip"));
  const free = ports.filter((p) => !taken.has(p)); const rows = []; const byName = {}; let ag = 0, lo = 0;
  for (const ctx of ir.contexts) {
    const used = (n) => ctx.zones.some((z) => z.interfaces.includes(n)) || ctx.routes.some((r) => r.interface === n) || ctx.interfaces.some((i) => i.parent === n || (i.members || []).includes(n)) || !!ctx.interfaces.find((i) => i.name === n && (i.ip || i.mode === "dhcp"));
    for (const i of ctx.interfaces) {
      const row = { ctx: ctx.name, name: i.name, kind: i.kind, ip: i.ip || (i.mode === "dhcp" ? "dhcp" : ""), zone: (ctx.zones.find((z) => z.interfaces.includes(i.name)) || {}).name || "", used: used(i.name), target: null, note: "" };
      if (i.unsupportedMode) { row.target = "skip"; row.note = `${i.unsupportedMode}: not converted`; }
      else if (map[i.name] && (i.kind === "physical" || i.kind === "switch")) row.target = map[i.name];
      else if (i.kind === "physical" || i.kind === "switch") { if (i.role === "ha") { row.target = "skip"; row.note = "HA link: configure HA manually"; } else if (i.kind === "physical" && ctx.interfaces.some((s) => s.kind === "switch" && (s.members || []).includes(i.name))) { row.target = "skip"; row.covered = true; row.note = "bridge / switch member: the bridge interface is mapped instead"; } else { row.target = free.shift() || "skip"; if (row.target === "skip") row.note = "no free target port"; else if (i.kind === "switch") row.note = `bridge / switch ${i.members.join(",")} -> one port`; } }
      else if (i.kind === "aggregate") row.target = cfg.agg(ag++);
      else if (i.kind === "loopback") { row.target = cfg.lo(lo++); }
      else if (i.kind === "vlan") row.target = null;
      else if (i.kind === "tunnel") { row.target = "skip"; row.note = "tunnel: build it with IPsec Tunnel Maker (FCT does not generate IPsec for this target)"; }
      else { row.target = "skip"; row.note = `${i.kind}: not converted`; }
      rows.push(row); byName[i.name] = row;
    }
    for (const row of rows.filter((r) => r.ctx === ctx.name && r.kind === "vlan" && !r.target)) { const i = ctx.interfaces.find((x) => x.name === row.name); const p = byName[i.parent]; row.target = p && p.target && p.target !== "skip" ? cfg.vlan(p.target, i.vlanId) : "skip"; if (row.target === "skip") row.note = "parent interface not mapped"; }
  }
  return { rows, byName, ports };
}

// Policies and NAT rules may name interfaces instead of zones (FortiOS, ASA nameif). Returns a ctx copy where every
// referenced interface that is not in a zone gets a zone of its own, and an interface that is in a zone resolves to
// that zone. `notes` lists the re-mappings for the report.
export function withImplicitZones(ctx) {
  const zoneOfIf = new Map(); for (const z of ctx.zones) for (const i of z.interfaces) if (!zoneOfIf.has(i)) zoneOfIf.set(i, z.name);
  const names = new Set(ctx.zones.map((z) => z.name)); const extra = []; const notes = [];
  const res = (n) => {
    if (n === "any" || names.has(n)) return n;
    if (zoneOfIf.has(n)) { notes.push(`interface ${n} -> its zone ${zoneOfIf.get(n)}`); return zoneOfIf.get(n); }
    if (ctx.interfaces.some((i) => i.name === n)) { names.add(n); extra.push({ name: n, interfaces: [n], intrazone: "deny", description: `interface ${n}`, mode: "layer3", implicit: true, vendorExt: {} }); return n; }
    return n;
  };
  const uniq = (a) => [...new Set(a)];
  const securityPolicies = ctx.securityPolicies.map((p) => ({ ...p, fromInterfaces: uniq(p.fromInterfaces.map(res)), toInterfaces: uniq(p.toInterfaces.map(res)) }));
  const natPolicies = ctx.natPolicies.map((r) => (r.kind === "rule" ? { ...r, from: uniq((r.from || []).map(res)), to: uniq((r.to || []).map(res)) } : r));
  return { ...ctx, zones: [...ctx.zones, ...extra], securityPolicies, natPolicies, implicitNotes: uniq(notes) };
}

// FortiOS-native NAT (VIPs, IP pools, per-policy NAT) -> canonical NAT rules, for targets that filter on real
// addresses. VIPs become an address object holding the external IP (policies keep naming it; dnatRewrites then maps it
// to the real address) plus a destination NAT rule; natSourceVip adds the matching source NAT; policies with nat enable
// get a source NAT rule (interface or IP pool) right after the destination rules. Central SNAT is left MANUAL.
// Returns { ctx, records: [{ ref, ok, note }] }: lowered VIPs are reported through their NAT rule (same name); records
// cover VIP groups, pools and VIPs that were not lowered.
// FortiOS static routes may name an address object (set dstaddr) instead of a prefix; the IR keeps destination
// 0.0.0.0/0 plus dstaddr. Targets without named route destinations get one route per resolved prefix.
export function expandRouteDsts(ctx) {
  if (!ctx.routes.some((r) => r.dstaddr)) return ctx;
  const routes = ctx.routes.flatMap((r) => {
    if (!r.dstaddr) return [r];
    const rr = A.expand(ctx, [r.dstaddr]);
    if (!rr || A.isAny(rr)) return [{ ...r, enabled: false, comment: `FCT-REVIEW: named destination ${r.dstaddr} could not be resolved` }];
    return rr.flatMap(([s, e]) => rangeToCidrs(s, e)).map((d, k) => ({ ...r, name: `${r.name || "route"}${k ? `-${k + 1}` : ""}`, destination: d, dstaddr: null }));
  });
  return { ...ctx, routes };
}

export function lowerFortiNat(ctx0) {
  const ctx = expandRouteDsts(ctx0);
  const nat = ctx.natPolicies; if (!nat.some((r) => ["vip", "vipgrp", "ippool"].includes(r.kind)) && !ctx.securityPolicies.some((p) => p.nat)) return { ctx, records: [] };
  const addresses = [...ctx.addresses]; const addressGroups = [...ctx.addressGroups]; const rules = []; const records = []; const rest = [];
  const lit = (ip) => (ip.includes("/") ? ip : `${ip}/32`);
  const defRt = ctx.routes.find((x) => x.destination === "0.0.0.0/0" && x.interface); const defIf = defRt ? defRt.interface : null;
  const usedBy = (n) => ctx.securityPolicies.filter((p) => p.destinations.includes(n));
  for (const r of nat) {
    if (r.kind === "vip") {
      const bad = r.type && r.type !== "static-nat" ? `VIP type ${r.type}` : (r.mappedip || []).length !== 1 || /-/.test(r.mappedip[0]) && A.ip2n(r.mappedip[0].split("-")[0]) !== A.ip2n(r.mappedip[0].split("-")[1]) ? "VIP with several mapped addresses" : /-/.test(r.extip || "") ? "VIP with an external range" : null;
      if (bad) { records.push({ ref: r.name, ok: false, note: `${bad}: not lowered` }); continue; }
      const real = r.mappedip[0].split("-")[0];
      if (!addresses.some((a) => a.name === r.name)) addresses.push({ name: r.name, type: "ip-netmask", value: lit(r.extip), description: `FortiOS VIP ${r.name} external address`, vendorExt: {} });
      let from = r.extintf && r.extintf !== "any" ? [r.extintf] : [...new Set(usedBy(r.name).flatMap((p) => p.fromInterfaces))].filter((z) => z !== "any");
      if (!from.length && defIf) from = [defIf];
      rules.push({ kind: "rule", name: r.name, enabled: true, description: `FortiOS VIP ${r.name}`, from: from.length ? from : ["any"], to: ["any"], toInterface: null, sources: (r.srcFilter || []).length ? r.srcFilter : ["any"], destinations: [r.name], service: r.portforward && r.extport ? `__port:${r.extport}/${r.protocol || "tcp"}` : "any", snat: null, dnat: { address: real, port: r.portforward && r.mappedport && r.mappedport !== r.extport ? r.mappedport : null } });
      if (r.natSourceVip) rules.push({ kind: "rule", name: `${r.name}-snat`, enabled: true, description: `FortiOS VIP ${r.name} source NAT`, from: ["any"], to: from.length ? from : ["any"], toInterface: null, sources: [real], destinations: ["any"], service: "any", snat: { type: "pool", addresses: [r.name] }, dnat: null });
    } else if (r.kind === "vipgrp") { if (!addressGroups.some((g) => g.name === r.name)) addressGroups.push({ name: r.name, members: r.members || [], exclude: [], description: `FortiOS VIP group ${r.name}`, vendorExt: {} }); records.push({ ref: r.name, ok: true, note: "VIP group -> address group of the VIP external addresses" }); }
    else if (r.kind === "ippool") { if (!addresses.some((a) => a.name === r.name)) addresses.push(r.startip === r.endip ? { name: r.name, type: "ip-netmask", value: lit(r.startip), description: `FortiOS IP pool ${r.name}`, vendorExt: {} } : { name: r.name, type: "ip-range", value: `${r.startip}-${r.endip}`, description: `FortiOS IP pool ${r.name}`, vendorExt: {} }); }
    if (r.kind === "ippool") records.push({ ref: r.name, ok: r.type === "overload" || r.type === "one-to-one", note: r.type === "overload" || r.type === "one-to-one" ? `pool ${r.startip}-${r.endip} used by the policy source NAT rules` : `pool type ${r.type}: not lowered` });
    else if (r.kind !== "vip" && r.kind !== "vipgrp") rest.push(r);
  }
  const pools = new Map(nat.filter((r) => r.kind === "ippool").map((r) => [r.name, r]));
  for (const p of ctx.securityPolicies) {
    if (!p.nat || p.action !== "accept") continue;
    const pool = p.ippool && p.poolnames.length ? pools.get(p.poolnames[0]) : null;
    rules.push({ kind: "rule", name: `${p.name}-nat`, enabled: p.enabled, description: `FortiOS policy ${p.name} source NAT`, from: p.fromInterfaces, to: p.toInterfaces, toInterface: p.toInterfaces.length === 1 ? p.toInterfaces[0] : null, sources: p.sources, destinations: p.destinations.filter((d) => !nat.some((v) => v.kind === "vip" && v.name === d)).length ? p.destinations : ["any"], service: "any", snat: pool ? { type: "pool", addresses: [pool.name] } : { type: "interface", interface: p.toInterfaces.length === 1 ? p.toInterfaces[0] : null }, dnat: null, fromPolicy: true });
  }
  return { ctx: { ...ctx, addresses, addressGroups, natPolicies: [...rules, ...rest] }, records };
}
