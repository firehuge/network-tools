// IR -> Ubiquiti UniFi Network 9.x import plan (JSON). UniFi gateways are configured through the controller, so the
// output is a reviewed list of objects to create in the UniFi Network application (or through its API), referenced
// by name: networkconf, firewallgroup, firewall_zone, firewall_policy, portforward, nat, routing (docs/UNIFI.md).
// Doc-inferred and simulated (UniFi Network API / help center); no UniFi gateway is lab-tested. Model differences (each one is recorded in the report):
// - Interfaces -> networks (VLANs on the gateway's LAN; the first untagged one stays untagged); WAN interfaces
//   (default route, DHCP / PPPoE) become WAN settings, not networks.
// - Zones -> the built-in External zone (WAN zones), the built-in Vpn zone (tunnel zones) and custom zones for the rest.
// - Policies need one zone pair: "any" fans out over every zone. A side takes ANY, a list of IPs, or one IP group
//   (several objects are flattened into an FCT_ group). Services -> protocol + destination ports or one port group;
//   mixed protocols are split into one policy per protocol. FQDN, users and App-ID have no portable form (disabled).
// - UniFi filters after destination NAT and opens port-forwarded traffic itself: pre-NAT destinations are rewritten.
// - NAT: port-based DNAT from a WAN zone -> port forwards; interface SNAT -> UniFi's automatic masquerade (or a custom
//   MASQUERADE rule when scoped); pool SNAT -> custom SNAT; whole-address DNAT -> custom DNAT; static 1:1 -> DNAT + SNAT.
// - IPsec is not generated (build tunnels in UniFi Site-to-Site VPN by hand or with IPsec Tunnel Maker's settings).
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { TARGET_LIMITS } from "../core/limits.js";
import * as A from "../core/addrmath.js";
import * as LW from "../core/lower.js";

export const id = "unifi";
export const label = "Ubiquiti UniFi Network 9.x (import plan JSON)";
const C = CONFIDENCE;
const clean = (n) => String(n).replace(/[^A-Za-z0-9 _.-]/g, "_").trim().slice(0, 64) || "fct";
const DAYS3 = { sunday: "sun", monday: "mon", tuesday: "tue", wednesday: "wed", thursday: "thu", friday: "fri", saturday: "sat" };
const PROTO_NAMES = { 1: "icmp", 47: "gre", 50: "esp", 51: "ah", 132: "sctp", 2: "igmp", 89: "ospf", 112: "vrrp" };

export function planInterfaces(ir, opts = {}) {
  return LW.planGeneric(ir, opts, { ports: (n) => Array.from({ length: n }, (_, i) => `port${i + 1}`), agg: (k) => `lag${k}`, lo: (k) => `lo${k}`, vlan: (p, v) => `${p}.${v}` });
}

export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->unifi`, TARGET_LIMITS.unifi || []); const guide = [];
  const plan = { _comment: `Firewall Conversion Tool: ${ir.source.vendor} -> UniFi Network 9.x import plan. Objects reference each other by name. Review every entry with _fct_review, then create them in the UniFi Network application (Settings > Networks / Policy Engine / Routing) or through its API. Doc-inferred: no UniFi lab.`, _fct_format: "unifi-network-import-plan", networkconf: [], firewallgroup: [], firewall_zone: [], firewall_policy: [], portforward: [], nat: [], routing: [] };
  if (ir.contexts.length > 1) guide.push("Several source contexts: UniFi has one site firewall per gateway; contexts are emitted with name prefixes. Use one UniFi site per context.");
  ir.contexts.forEach((ctx0) => emitContext(ctx0, ir.contexts.length > 1 ? `${clean(ctx0.name)}-` : ""));
  for (const f of ir.findings) report.notes.push(f);
  guide.push("Create the networks first, then the firewall groups, custom zones, policies (in index order), port forwards, NAT rules and routes.", "Entries with _fct_review are disabled or need a decision: read the note before enabling them.", "UniFi keeps its own built-in policies (return traffic, Gateway zone access): they are not in this plan.");
  return { files: { firewall: JSON.stringify(plan, null, 1) + "\n" }, guide, report };

  function emitContext(ctx0, pre) {
    const fn = LW.lowerFortiNat(ctx0); for (const x of fn.records) record(report, "natPolicies", x.ref, x.ok ? C.APPROX : C.MANUAL, x.note);
    const ctx = LW.withImplicitZones(fn.ctx); for (const n of ctx.implicitNotes) report.notes.push(`${ctx.name}: ${n}`);
    const N = (n) => `${pre}${clean(n)}`.slice(0, 64);
    // ---------- system / logging / other sections ----------
    for (const s of ctx.system) record(report, "system", s.key, C.MANUAL, "system settings: set them in the UniFi Network application");
    for (const s of ctx.management) record(report, "management", s.key || s.name || "management", C.MANUAL, "management access is controller-managed (Gateway zone)");
    for (const l of ctx.logging) record(report, "logging", l.server || l.key, C.MANUAL, "UniFi syslog: Settings > CyberSecure / System logging (SIEM server)");
    for (const d of ctx.dynamicRouting) record(report, "dynamicRouting", d.name || d.key || "routing", C.MANUAL, "dynamic routing: UniFi supports OSPF / BGP only on some gateways (upload an FRR config): by hand");
    for (const v of ctx.vpn) record(report, "vpn", v.name, v.kind === "unsupported" ? C.UNSUPPORTED : C.MANUAL, v.kind === "unsupported" ? v.reason : "IPsec: create it in Settings > VPN > Site-to-Site (IKE / ESP settings by hand)");
    for (const x of [...ctx.users, ...ctx.profiles, ...ctx.ha, ...ctx.applications]) record(report, x.kind === "ha" ? "ha" : "profiles", x.name || x.key || "item", C.UNSUPPORTED, "no UniFi equivalent in this plan");
    // ---------- networks / WAN ----------
    const isWan = (i) => i.role === "wan" || i.mode === "dhcp" || i.mode === "pppoe" || ctx.routes.some((r) => r.destination === "0.0.0.0/0" && r.interface === i.name);
    const netOf = new Map(); let untagged = false; let autoVlan = 100;
    for (const i of ctx.interfaces) {
      if (i.kind === "tunnel") { record(report, "interfaces", i.name, C.MANUAL, "tunnel interface: UniFi creates it with the Site-to-Site VPN"); continue; }
      if (isWan(i)) { record(report, "interfaces", i.name, C.APPROX, `WAN: set it in Settings > Internet (${i.mode === "static" && i.ip ? `static ${i.ip}` : i.mode})`); netOf.set(i.name, "WAN"); continue; }
      if (!i.ip) { record(report, "interfaces", i.name, C.APPROX, i.kind === "aggregate" || i.kind === "physical" || i.kind === "switch" ? "port without an address: a switch / uplink port in UniFi" : "no address: not a network"); continue; }
      const c = A.cidrRange(i.ip); const notes = [];
      let vlan = i.vlanId || null;
      if (!vlan) { if (!untagged) untagged = true; else { vlan = autoVlan++; notes.push(`separate untagged port on the source: VLAN ${vlan} assigned (or give the network its own gateway port)`); } }
      const name = N(i.alias || i.description && i.description.length < 30 && !/UniFi network/.test(i.description) ? i.alias || i.name : i.name);
      plan.networkconf.push({ name, purpose: "corporate", vlan_enabled: !!vlan, ...(vlan ? { vlan } : {}), ip_subnet: i.ip, enabled: i.status !== "down", _fct_source: i.name, ...(notes.length ? { _fct_review: notes.join("; ") } : {}) });
      netOf.set(i.name, name); record(report, "interfaces", i.name, notes.length ? C.APPROX : C.EXACT, [`network ${name}${vlan ? ` (VLAN ${vlan})` : ""}`, ...notes].join("; "));
      for (const s of i.secondary || []) record(report, "interfaces", `${i.name} ${s.ip}`, C.MANUAL, "secondary address: UniFi networks have one gateway address");
      void c;
    }
    // ---------- zones ----------
    const zmap = new Map(); // IR zone -> UniFi zone name
    for (const z of ctx.zones) {
      const ifs = z.interfaces; const wan = ifs.some((n) => netOf.get(n) === "WAN"); const tun = ifs.length && ifs.every((n) => (ctx.interfaces.find((i) => i.name === n) || {}).kind === "tunnel");
      if (wan) { zmap.set(z.name, "External"); record(report, "zones", z.name, ifs.every((n) => netOf.get(n) === "WAN") ? C.EXACT : C.APPROX, "-> built-in External zone"); continue; }
      if (tun) { zmap.set(z.name, "Vpn"); record(report, "zones", z.name, C.APPROX, "-> built-in Vpn zone"); continue; }
      const nets = ifs.map((n) => netOf.get(n)).filter((x) => x && x !== "WAN");
      const name = N(z.name); zmap.set(z.name, name);
      plan.firewall_zone.push({ name, network_names: nets, ...(nets.length ? {} : { _fct_review: "zone without a network: add one or drop the zone" }) });
      record(report, "zones", z.name, nets.length ? C.EXACT : C.APPROX, `custom zone ${name}${nets.length ? "" : " (no network)"}`);
    }
    const allZones = [...new Set([...zmap.values()])];
    // ---------- groups ----------
    const groupsMade = new Map();
    const mkGroup = (name, entries, kind = "address-group") => { if (groupsMade.has(name)) return name; groupsMade.set(name, true); plan.firewallgroup.push({ name, group_type: kind, group_members: entries }); return name; };
    const ipEntries = (names, bad) => { const out = []; for (const n of names) { const r = LW.addrEntries(ctx, n); if (r.bad) bad.push(r.bad); for (const e of r.entries) { if (e.kind === "fqdn") bad.push(`FQDN ${e.v} has no UniFi IP-group form`); else out.push(e.v.replace(/\/32$/, "")); } } return [...new Set(out)]; };
    for (const a of ctx.addresses) record(report, "addresses", a.name, a.type === "ip-netmask" || a.type === "ip-range" ? C.EXACT : C.MANUAL, a.type === "ip-netmask" || a.type === "ip-range" ? "inline IP or IP group member" : `${a.type}: no UniFi IP form`);
    for (const g of ctx.addressGroups) { const bad = []; const e = ipEntries([g.name], bad); if (e.length) mkGroup(N(g.name), e); record(report, "addressGroups", g.name, bad.length ? (e.length ? C.APPROX : C.MANUAL) : C.EXACT, bad.length ? bad.join("; ") : `IP group ${N(g.name)} (flattened)`); }
    for (const s of ctx.services) { const r = LW.svcSpecs(ctx, s.name); record(report, "services", s.name, r.bad ? C.UNSUPPORTED : C.EXACT, r.bad || "protocol + port in each policy"); }
    for (const g of ctx.serviceGroups) { const r = LW.svcSpecs(ctx, g.name); record(report, "serviceGroups", g.name, r.bad ? C.MANUAL : C.EXACT, r.bad || "port group per protocol"); }
    for (const s of ctx.schedules) record(report, "schedules", s.name, s.type === "recurring" ? C.EXACT : C.MANUAL, s.type === "recurring" ? "policy schedule EVERY_WEEK" : `${s.type} schedule: set it on the policy by hand`);
    // ---------- policies ----------
    const rewrite = LW.dnatRewrites(ctx); let index = 10000;
    const sideOf = (list, neg, dir, pname, bad) => {
      if (!list.length || list.includes("any") || list.includes("all")) { if (neg) bad.push(`negated any on ${dir}`); return { matching_target: "ANY" }; }
      if (list.length === 1 && ctx.addressGroups.some((g) => g.name === list[0]) && groupsMade.has(N(list[0]))) return { matching_target: "IP", matching_target_type: "OBJECT", ip_group: N(list[0]), ...(neg ? { match_opposite_ips: true } : {}) };
      const e = ipEntries(list, bad); if (!e.length) return { matching_target: "ANY" };
      if (e.length <= 8) return { matching_target: "IP", matching_target_type: "SPECIFIC", ips: e, ...(neg ? { match_opposite_ips: true } : {}) };
      return { matching_target: "IP", matching_target_type: "OBJECT", ip_group: mkGroup(N(`FCT_${pname}-${dir.slice(0, 3)}`), e), ...(neg ? { match_opposite_ips: true } : {}) };
    };
    for (const p of ctx.securityPolicies) {
      const bad = [], notes = []; let conf = C.EXACT;
      if ((p.users || []).length) bad.push(`user match ${p.users.join(",")}`);
      if ((p.applications || []).length) bad.push(`App-ID ${p.applications.join(",")} (use UniFi app-based policies by hand)`);
      if ((p.urlCategories || []).length) bad.push("URL categories (use UniFi content filtering)");
      if (p.internetService) bad.push("internet service (ISDB)");
      if (p.serviceNegate) bad.push("negated service");
      if (p.profiles && Object.keys(p.profiles).length) { notes.push("security profiles not converted (UniFi CyberSecure is per site)"); conf = C.APPROX; }
      const rw = rewrite(p); if (rw.notes.length) { notes.push(...rw.notes); conf = C.APPROX; }
      const src = sideOf(p.sources, p.sourceNegate, "source", p.name, bad), dst = sideOf(rw.dsts, p.destinationNegate, "destination", p.name, bad);
      // services -> per-protocol specs
      let anySvc = false; let specs = [];
      for (const s of rw.services) { const r = LW.svcSpecs(ctx, s); if (r.any) { anySvc = true; break; } if (r.bad) bad.push(r.bad); if (r.partial) { notes.push(r.partial); conf = C.APPROX; } specs.push(...r.specs); }
      if (!rw.services.length) anySvc = true;
      const merged = anySvc ? [null] : LW.mergeSpecs(specs);
      const byProto = new Map(); for (const sp of merged) { if (!sp) { byProto.set("all", null); continue; } const k = sp.proto === "tcp_udp" ? "tcp_udp" : sp.proto; if (!byProto.has(k)) byProto.set(k, []); if (sp.dst) byProto.get(k).push(...sp.dst); if (sp.src) notes.push("source port match not converted"); if (sp.type != null) notes.push("ICMP type not kept (UniFi matches the protocol)"); if (sp.proto === "ip" || /^\d+$/.test(String(sp.proto))) { const num = Number(sp.ipProtocol ?? sp.proto); if (!PROTO_NAMES[num]) bad.push(`IP protocol ${num} has no UniFi protocol name`); else { byProto.delete(k); byProto.set(PROTO_NAMES[num], []); } } }
      if (byProto.size > 1) { notes.push(`split into ${byProto.size} UniFi policies (one per protocol)`); if (conf === C.EXACT) conf = C.APPROX; }
      const fromZ = p.fromInterfaces.includes("any") || !p.fromInterfaces.length ? allZones : [...new Set(p.fromInterfaces.map((z) => zmap.get(z)).filter(Boolean))];
      const toZ = p.toInterfaces.includes("any") || !p.toInterfaces.length ? allZones : [...new Set(p.toInterfaces.map((z) => zmap.get(z)).filter(Boolean))];
      if (!fromZ.length || !toZ.length) bad.push("zone not mapped");
      if (p.fromInterfaces.includes("any") || p.toInterfaces.includes("any")) { notes.push("zone any -> one policy per UniFi zone pair"); if (conf === C.EXACT) conf = C.APPROX; }
      let schedule = { mode: "ALWAYS" };
      if (p.schedule && p.schedule !== "always") { const s = ctx.schedules.find((x) => x.name === p.schedule); if (s && s.type === "recurring") schedule = { mode: "EVERY_WEEK", repeat_on_days: (s.days || []).map((d) => DAYS3[d]).filter(Boolean), time_all_day: false, time_range_start: s.start, time_range_end: s.end }; else bad.push(`schedule ${p.schedule} not convertible`); }
      const action = p.action === "accept" ? "ALLOW" : p.sourceAction === "reset-both" || p.sourceAction === "reset-client" ? "REJECT" : "BLOCK";
      const enabled = p.enabled && !bad.length; let n = 0;
      for (const fz of fromZ.length ? fromZ : ["?"]) for (const tz of toZ.length ? toZ : ["?"]) for (const [proto, ports] of byProto) {
        n++; const pol = { name: N(`${p.name || p.id}${fromZ.length * toZ.length * byProto.size > 1 ? `-${n}` : ""}`), enabled, action, index: (index += 10), protocol: proto, ip_version: "IPV4", logging: !!p.log && p.log !== "disable", source: { zone: fz, ...src }, destination: { zone: tz, ...dst }, schedule, description: [p.comment || "", ...notes].filter(Boolean).join(" | ").slice(0, 250) };
        if (proto && ports && ports.length) { const uniq = [...new Set(ports)]; if (uniq.length <= 1) Object.assign(pol.destination, { port_matching_type: "SPECIFIC", port: uniq.join(",") }); else Object.assign(pol.destination, { port_matching_type: "OBJECT", port_group: mkGroup(N(`FCT_${p.name || p.id}-${proto}`), uniq, "port-group") }); }
        if (bad.length) pol._fct_review = `emitted DISABLED: ${bad.join("; ")}`;
        plan.firewall_policy.push(pol);
      }
      if (n > 12) notes.push(`${n} UniFi policies generated`);
      record(report, "securityPolicies", p.name || p.id, bad.length ? C.MANUAL : conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }
    // ---------- NAT ----------
    const wanZones = new Set([...zmap.entries()].filter(([, v]) => v === "External").map(([k]) => k));
    const one = (names) => { const r = A.expand(ctx, names); return A.asSpan(r); };
    for (const r of ctx.natPolicies) {
      if (r.kind !== "rule") { record(report, "natPolicies", r.name || r.kind, C.MANUAL, `${r.kind}: rebuild by hand`); continue; }
      const notes = [], bad = []; const nm = N(r.name);
      const sv = (() => { if (!r.service || r.service === "any") return null; const x = LW.svcSpecs(ctx, r.service); if (x.bad) { bad.push(x.bad); return null; } const m = LW.mergeSpecs(x.specs); if (m.length > 1) { bad.push("NAT service with several protocols"); return null; } return m[0] || null; })();
      const srcs = r.sources.includes("any") ? null : ipEntries(r.sources, bad);
      if (r.dnat && sv && sv.dst && (r.from || []).some((z) => wanZones.has(z) || z === "any")) {
        const pre = r.destinations.includes("any") ? "any" : one(r.destinations); const real = one([r.dnat.address]);
        if (!real || real.includes("-")) bad.push("port forward needs one internal address");
        plan.portforward.push({ name: nm, enabled: r.enabled && !bad.length, pfwd_interface: "wan", src: srcs ? srcs.join(",") : "any", destination_ip: pre && !pre.includes("-") ? pre : "any", dst_port: sv.dst.join(","), fwd: real || "0.0.0.0", fwd_port: String(r.dnat.port || sv.dst[0]), proto: sv.proto === "tcp_udp" ? "tcp_udp" : sv.proto, ...(bad.length ? { _fct_review: bad.join("; ") } : {}) });
        notes.push("port forward on WAN (UniFi adds the allow rule itself)");
      } else if (r.dnat) {
        const pre = one(r.destinations), real = one([r.dnat.address]); if (!pre || !real) bad.push("DNAT needs one address on both sides");
        plan.nat.push({ description: nm, enabled: r.enabled && !bad.length, type: "DNAT", in_interface: "wan", destination_filter: { address: pre || "" , ...(sv && sv.dst ? { port: sv.dst.join(",") } : {}) }, ...(srcs ? { source_filter: { address: srcs.join(",") } } : {}), ip_address: real || "", ...(r.dnat.port ? { port: String(r.dnat.port) } : {}), protocol: sv ? sv.proto : "all", ...(bad.length ? { _fct_review: bad.join("; ") } : {}) });
        notes.push("custom DNAT rule (Network 9 NAT table)");
      }
      if (r.snat) {
        const s = r.snat;
        if (s.type === "interface") {
          if (!srcs && r.destinations.includes("any")) notes.push("UniFi masquerades to the WAN automatically: no rule needed");
          else plan.nat.push({ description: nm, enabled: r.enabled && !bad.length, type: "MASQUERADE", out_interface: "wan", ...(srcs ? { source_filter: { address: srcs.join(",") } } : {}), ...(r.destinations.includes("any") ? {} : { destination_filter: { address: ipEntries(r.destinations, bad).join(",") } }), protocol: "all" });
        } else if (s.type === "pool") {
          const span = one(s.addresses); if (!span) bad.push("pool must be one address or range");
          plan.nat.push({ description: nm, enabled: r.enabled && !bad.length, type: "SNAT", out_interface: "wan", ...(srcs ? { source_filter: { address: srcs.join(",") } } : {}), ip_address: span || "", protocol: "all", ...(bad.length ? { _fct_review: bad.join("; ") } : {}) });
        } else if (s.type === "static") {
          const m = one([s.address]), rl = one(r.sources); if (!m || !rl) bad.push("1:1 NAT needs one address on both sides");
          plan.nat.push({ description: `${nm}-out`, enabled: r.enabled && !bad.length, type: "SNAT", out_interface: "wan", source_filter: { address: rl || "" }, ip_address: m || "", protocol: "all" });
          if (s.bidirectional !== false) plan.nat.push({ description: `${nm}-in`, enabled: r.enabled && !bad.length, type: "DNAT", in_interface: "wan", destination_filter: { address: m || "" }, ip_address: rl || "", protocol: "all" });
          notes.push("static 1:1 -> custom SNAT (+ DNAT when bidirectional)");
        }
      }
      if (!r.snat && !r.dnat) { notes.push("no-NAT rule: UniFi has no exclude rule (order custom NAT rules instead)"); bad.push("no-NAT"); }
      record(report, "natPolicies", r.name, bad.length ? C.MANUAL : C.APPROX, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }
    // ---------- routes ----------
    for (const r of ctx.routes) {
      const ref = r.name || r.destination; const it = ctx.interfaces.find((i) => i.name === r.interface);
      if (r.destination === "0.0.0.0/0" && !r.blackhole) { record(report, "routes", ref, C.APPROX, "default route: set by the WAN configuration"); continue; }
      if (it && it.kind === "tunnel") { record(report, "routes", ref, C.MANUAL, "route into a tunnel: UniFi adds it with the Site-to-Site VPN remote networks"); continue; }
      if (r.vr && r.vr !== "default") { record(report, "routes", ref, C.MANUAL, `virtual router ${r.vr}: UniFi has one table`); continue; }
      const e = { name: N(ref), enabled: r.enabled !== false, type: "static-route", "static-route_network": r.destination, "static-route_distance": Number(r.distance) || 1 };
      if (r.blackhole) e["static-route_type"] = "blackhole";
      else if (r.gateway) { e["static-route_type"] = "nexthop-route"; e["static-route_nexthop"] = r.gateway; }
      else if (r.interface && netOf.get(r.interface)) { e["static-route_type"] = "interface-route"; e["static-route_interface"] = netOf.get(r.interface); }
      else { record(report, "routes", ref, C.MANUAL, "route without next hop or mapped interface"); continue; }
      plan.routing.push(e); record(report, "routes", ref, C.EXACT, e["static-route_type"]);
    }
  }
}
