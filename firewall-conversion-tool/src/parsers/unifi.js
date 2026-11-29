// Ubiquiti UniFi Network source parser (UniFi gateways: UDM / UCG / UXG / Cloud Gateway, Network 9.x zone-based
// firewall). Input is one JSON object that bundles the controller's API lists (format "unifi-network-export"):
//   networkconf, firewallgroup, firewall_zone, firewall_policy, portforward, nat, routing (see docs/UNIFI.md).
// Model notes (doc-inferred from the UniFi Network API / help center; simulated, no UniFi lab):
// - Networks -> interfaces (one L3 interface per network, VLAN when vlan_enabled); WAN networks -> wan / wan2.
// - Zones -> zones over their networks. The Gateway zone (traffic to the gateway itself) is not converted.
// - Firewall groups: address-group -> address group, port-group -> per-protocol service group, IPv6 -> unsupported.
// - Policies (ordered by index): ANY / IP (specific or group) / NETWORK targets convert; CLIENT, MAC, REGION, APP and
//   WEB targets have no portable form: the policy is kept disabled with a finding. Predefined policies are skipped.
// - Port forwards -> destination NAT from the WAN zone; custom NAT (Network 9) MASQUERADE / SNAT / DNAT -> NAT rules.
// - Site-to-site VPN networks become a VPN zone with a tunnel placeholder (IPsec Tunnel Maker builds tunnels).
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "unifi";
export const label = "Ubiquiti UniFi Network (zone-based firewall JSON export)";

export function detect(text) {
  const t = String(text).slice(0, 4000);
  return /"_fct_format"\s*:\s*"unifi-network-export"/.test(t) || (/"firewall_policy"\s*:/.test(t) && /"networkconf"\s*:/.test(t));
}

const DAYMAP = { sun: "sunday", mon: "monday", tue: "tuesday", wed: "wednesday", thu: "thursday", fri: "friday", sat: "saturday" };
const clean = (s) => String(s).trim().replace(/\s+/g, "_").replace(/[^A-Za-z0-9_.-]/g, "_");

export function parse(text) {
  const j = JSON.parse(text); const meta = j.meta || {};
  const ir = emptyIR({ vendor: "unifi", format: "unifi-network-export (JSON)", version: meta.network_version || null, hostname: meta.hostname || null });
  const ctx = emptyContext(meta.site || "default"); ir.contexts.push(ctx);
  const X = { unifi: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: ctx.name, ref, message, sourceLine: null });
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X, ...o });

  // ---------- networks -> interfaces ----------
  const nets = new Map(); const ifOfNet = new Map(); const subnetOf = new Map();
  let wanN = 0;
  for (const n of j.networkconf || []) {
    nets.set(n._id, n);
    if (n.purpose === "wan") {
      const name = wanN === 0 ? "wan" : `wan${wanN + 1}`; wanN++;
      const ip = n.wan_type === "static" && n.wan_ip && n.wan_netmask ? `${n.wan_ip}/${maskLen(n.wan_netmask)}` : null;
      ctx.interfaces.push(mkIf({ name, kind: "physical", description: n.name, mode: n.wan_type === "static" ? "static" : n.wan_type || "dhcp", ip, status: n.enabled === false ? "down" : "up", role: "wan" }));
      ifOfNet.set(n._id, name);
      if (n.wan_gateway) ctx.routes.push({ name: `default-${name}`, vr: "default", destination: "0.0.0.0/0", gateway: n.wan_gateway, interface: name, distance: wanN === 1 ? 1 : 10, priority: 0, blackhole: false, enabled: n.enabled !== false, comment: `${n.name} gateway`, vendorExt: X });
      else ctx.routes.push({ name: `default-${name}`, vr: "default", destination: "0.0.0.0/0", gateway: null, interface: name, distance: wanN === 1 ? 1 : 10, priority: 0, blackhole: false, enabled: n.enabled !== false, comment: `${n.name} (DHCP / PPPoE default route)`, vendorExt: X });
      continue;
    }
    if (n.purpose === "site-vpn" || n.purpose === "remote-user-vpn" || n.purpose === "vpn-client") {
      if (n.purpose !== "site-vpn") { finding("vpn", n.name, `${n.purpose} network not converted`); continue; }
      const name = `vpn-${clean(n.name)}`.slice(0, 15);
      ctx.interfaces.push(mkIf({ name, kind: "tunnel", description: `UniFi site-to-site VPN ${n.name}`, synthetic: true })); ifOfNet.set(n._id, name);
      for (const r of n.remote_subnets || []) ctx.routes.push({ name: `vpn-${clean(n.name)}-${r}`, vr: "default", destination: r, gateway: null, interface: name, distance: 1, priority: 0, blackhole: false, enabled: n.enabled !== false, comment: `remote network of ${n.name}`, vendorExt: X });
      ctx.vpn.push({ kind: "unsupported", name: n.name, reason: `UniFi ${n.vpn_type || "site-to-site"} VPN to ${n.ipsec_peer_ip || "?"}: build the tunnel with IPsec Tunnel Maker (UniFi keeps its IKE settings in the controller)`, vendorExt: X });
      continue;
    }
    const name = clean(n.name).slice(0, 15) || n._id;
    ctx.interfaces.push(mkIf({ name, kind: n.vlan_enabled ? "vlan" : "physical", vlanId: n.vlan_enabled ? Number(n.vlan) : null, parent: n.vlan_enabled ? "lan" : null, description: `UniFi network ${n.name} (${n.purpose || "corporate"})`, ip: n.ip_subnet || null, status: n.enabled === false ? "down" : "up" }));
    ifOfNet.set(n._id, name); if (n.ip_subnet) { const r = A.cidrRange(n.ip_subnet); if (r) subnetOf.set(n._id, `${A.n2ip(r[0])}/${n.ip_subnet.split("/")[1]}`); }
  }
  if (ctx.interfaces.some((i) => i.parent === "lan")) ctx.interfaces.unshift(mkIf({ name: "lan", kind: "physical", description: "UniFi LAN port / switch uplink (VLAN parent)" }));

  // ---------- zones ----------
  const zoneName = new Map(); const gwZones = new Set();
  for (const z of j.firewall_zone || []) {
    if (z.zone_key === "gateway") { gwZones.add(z._id); finding("management", z.name, "Gateway zone (traffic to the gateway itself) is not converted", "info"); continue; }
    const name = clean(z.name).toUpperCase().slice(0, 15); zoneName.set(z._id, name);
    ctx.zones.push({ name, interfaces: (z.network_ids || []).map((id) => ifOfNet.get(id)).filter(Boolean), intrazone: "allow", description: `UniFi zone ${z.name}${z.zone_key ? ` (${z.zone_key})` : " (custom)"}`, vendorExt: X });
  }

  // ---------- objects ----------
  const addrNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: X, ...a }); } return a.name; };
  const lit = (v) => {
    v = String(v).trim();
    if (/^\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+$/.test(v)) return newAddr({ name: `R-${v}`, type: "ip-range", value: v });
    if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) { const c = v.includes("/") ? v : `${v}/32`; const r = A.cidrRange(c); const norm = r ? `${A.n2ip(r[0])}/${c.split("/")[1]}` : c; if (norm === "0.0.0.0/0") return "any"; return newAddr({ name: norm.endsWith("/32") ? `H-${norm.slice(0, -3)}` : `N-${norm}`, type: "ip-netmask", value: norm }); }
    if (v.includes(":")) return newAddr({ name: `V6-${v}`, type: "unsupported", value: v, reason: "IPv6 address (IPv6 is not converted)" });
    return newAddr({ name: v, type: "fqdn", value: v });
  };
  const groups = new Map();
  for (const g of j.firewallgroup || []) {
    const name = clean(g.name);
    if (g.group_type === "address-group") { const members = (g.group_members || []).map(lit).filter((m) => m !== "any"); ctx.addressGroups.push({ name, members, exclude: [], description: `UniFi address group ${g.name}`, vendorExt: X }); groups.set(g._id, { kind: "addr", name }); }
    else if (g.group_type === "port-group") groups.set(g._id, { kind: "port", name, ports: (g.group_members || []).map(String) });
    else { groups.set(g._id, { kind: "unsupported", name }); finding("addressGroups", g.name, `${g.group_type} not converted (IPv6)`); }
  }
  const svcNames = new Set();
  const newSvc = (name, proto, ports) => { if (!svcNames.has(name)) { svcNames.add(name); const e = ports.map((p) => ({ dst: p, src: null })); ctx.services.push({ name, protocol: "ports", tcp: proto === "tcp" || proto === "tcp_udp" ? e : [], udp: proto === "udp" || proto === "tcp_udp" ? e : [], sctp: [], description: "", category: "", vendorExt: X }); } return name; };
  const portGroupSvc = (g, proto) => { const gn = `${g.name}-${proto}`; if (!ctx.serviceGroups.some((x) => x.name === gn)) ctx.serviceGroups.push({ name: gn, members: g.ports.map((p) => newSvc(`${proto}-${p}`, proto, [p])), description: `UniFi port group ${g.name} (${proto})`, vendorExt: X }); return gn; };
  const schedules = new Map();
  const schedFor = (s, pname, notes) => {
    if (!s || !s.mode || s.mode === "ALWAYS") return "always";
    if (s.mode === "EVERY_DAY" || s.mode === "EVERY_WEEK") {
      const days = s.mode === "EVERY_DAY" ? Object.values(DAYMAP) : (s.repeat_on_days || []).map((d) => DAYMAP[String(d).slice(0, 3).toLowerCase()]).filter(Boolean);
      const start = s.time_all_day ? "00:00" : s.time_range_start || "00:00", end = s.time_all_day ? "23:59" : s.time_range_end || "23:59";
      const key = `${days.join(",")}|${start}|${end}`; if (!schedules.has(key)) { const n = `sched-${schedules.size + 1}`; schedules.set(key, n); ctx.schedules.push({ name: n, type: "recurring", days, start, end, vendorExt: X }); }
      return schedules.get(key);
    }
    notes.push(`schedule mode ${s.mode} not converted`); return null;
  };

  // ---------- policies ----------
  const sideOf = (s, notes, bad, svcSide) => {
    const out = { list: ["any"], neg: !!s.match_opposite_ips };
    const t = s.matching_target || "ANY";
    if (t === "ANY") out.list = ["any"];
    else if (t === "IP") {
      if (s.matching_target_type === "OBJECT" || s.ip_group_id) { const g = groups.get(s.ip_group_id); if (!g || g.kind !== "addr") bad.push(`IP group ${s.ip_group_id} not convertible`); else out.list = [g.name]; }
      else { const l = (s.ips || []).map(lit).filter((x) => x !== "any"); out.list = l.length ? l : ["any"]; }
    } else if (t === "NETWORK") {
      const l = (s.network_ids || []).map((id) => subnetOf.get(id)).filter(Boolean).map(lit); if (!l.length) bad.push("network target without a subnet"); else out.list = l;
    } else bad.push(`${t} matching target has no portable form`);
    if (out.neg && out.list[0] === "any") out.neg = false;
    return out;
  };
  const BASE = { uuid: null, applications: [], appCategories: [], appGroups: [], urlCategories: [], users: [], fsso: [], internetService: false, internetServiceNames: [], logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, ruleType: "universal", tags: [], serviceNegate: false };
  const policies = (j.firewall_policy || []).slice().sort((a, b) => (a.index || 0) - (b.index || 0));
  for (const p of policies) {
    const name = clean(p.name).slice(0, 63);
    if (p.predefined) { finding("securityPolicies", p.name, "predefined (system) policy not converted: the target has its own defaults", "info"); continue; }
    const notes = [], bad = [];
    if (gwZones.has(p.destination && p.destination.zone_id)) { finding("management", p.name, "policy to the Gateway zone (management traffic to the gateway) not converted", "info"); continue; }
    const fz = zoneName.get(p.source && p.source.zone_id), tz = zoneName.get(p.destination && p.destination.zone_id);
    if (!fz || !tz) bad.push("source or destination zone not found");
    if (p.ip_version === "IPV6") { finding("securityPolicies", p.name, "IPv6-only policy not converted"); continue; }
    if (p.ip_version === "BOTH") notes.push("IPv4 part only (IPv6 not converted)");
    const S = sideOf(p.source || {}, notes, bad), D = sideOf(p.destination || {}, notes, bad);
    // service
    const proto = String(p.protocol || "all").toLowerCase(); let services = ["any"];
    const d = p.destination || {}; const sp = p.source || {};
    if (sp.port_matching_type && sp.port_matching_type !== "ANY") notes.push("source port match not converted");
    if (["tcp", "udp", "tcp_udp"].includes(proto)) {
      if (d.port_matching_type === "OBJECT" || d.port_group_id) { const g = groups.get(d.port_group_id); if (!g || g.kind !== "port") bad.push("port group not convertible"); else services = proto === "tcp_udp" ? [portGroupSvc(g, "tcp"), portGroupSvc(g, "udp")] : [portGroupSvc(g, proto)]; }
      else if (d.port_matching_type === "SPECIFIC" && d.port) { const ports = String(d.port).split(",").map((x) => x.trim()).filter(Boolean); services = [newSvc(`${proto}-${ports.join("_")}`, proto, ports)]; }
      else services = [newSvc(`${proto}-all`, proto, ["1-65535"])];
    } else if (proto === "icmp") { const n = "icmp-any"; if (!svcNames.has(n)) { svcNames.add(n); ctx.services.push({ name: n, protocol: "icmp", icmpType: null, icmpCode: null, tcp: [], udp: [], sctp: [], description: "", category: "", vendorExt: X }); } services = [n]; }
    else if (proto !== "all") { bad.push(`protocol ${proto} not converted`); }
    const schedule = schedFor(p.schedule, name, notes) || "always";
    if (p.connection_state_type && p.connection_state_type !== "ALL") notes.push(`connection state ${p.connection_state_type} not converted (targets are stateful)`);
    const action = p.action === "ALLOW" ? "accept" : "deny";
    const enabled = p.enabled !== false && !bad.length;
    if (bad.length) finding("securityPolicies", p.name, `emitted DISABLED: ${bad.join("; ")}`);
    ctx.securityPolicies.push({ id: p._id, name, uuid: null, enabled, fromInterfaces: [fz || "any"], toInterfaces: [tz || "any"], sources: S.list, destinations: D.list, sourceNegate: S.neg, destinationNegate: D.neg, serviceNegate: false, services,
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action, sourceAction: p.action === "REJECT" ? "reset-both" : p.action === "BLOCK" ? "drop" : "allow", schedule, users: [], fsso: [], internetService: false, internetServiceNames: [],
      log: p.logging ? "all" : "disable", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [p.description || "", bad.length ? `FCT-REVIEW: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { unifi: { id: p._id, index: p.index } } });
  }
  if ((j.firewallrule || []).length) finding("securityPolicies", "legacy-rules", `${j.firewallrule.length} legacy (pre-zone) firewall rules not converted: migrate the site to the zone-based firewall first`);

  // ---------- NAT ----------
  const zoneOfIf = (ifn) => { const z = ctx.zones.find((x) => x.interfaces.includes(ifn)); return z ? z.name : ifn; };
  const zoneOfIp = (ip) => { const n = A.ip2n(ip); for (const [id, s] of subnetOf) { const r = A.cidrRange(s); if (r && n >= r[0] && n <= r[1]) return zoneOfIf(ifOfNet.get(id)); } return "any"; };
  const wanIfs = ctx.interfaces.filter((i) => i.role === "wan");
  for (const f of j.portforward || []) {
    const notes = []; const ifs = f.pfwd_interface === "both" ? wanIfs : wanIfs.filter((i) => i.name === (f.pfwd_interface === "wan2" ? "wan2" : "wan"));
    const proto = f.proto === "tcp_udp" ? "tcp_udp" : f.proto || "tcp"; const svc = newSvc(`${proto}-${f.dst_port}`, proto, String(f.dst_port).split(",").map((x) => x.trim()));
    let dsts = ["any"];
    if (f.destination_ip && f.destination_ip !== "any") dsts = [lit(f.destination_ip)];
    else { const st = ifs.filter((i) => i.ip); if (st.length) dsts = st.map((i) => lit(i.ip.split("/")[0])); else notes.push("WAN address is dynamic: set the public address on the target"); }
    const port = /^\d+$/.test(String(f.fwd_port || "")) ? Number(f.fwd_port) : null; if (f.fwd_port && !port && f.fwd_port !== f.dst_port) notes.push(`forward port ${f.fwd_port} not converted`);
    ctx.natPolicies.push({ kind: "rule", name: `pf-${clean(f.name)}`.slice(0, 63), enabled: f.enabled !== false, description: [f.name, ...notes].join(" | "), toInterface: null, service: svc, natType: "ipv4", from: ifs.length ? [...new Set(ifs.map((i) => zoneOfIf(i.name)))] : ["any"], to: [zoneOfIp(f.fwd)], sources: f.src && f.src !== "any" ? [lit(f.src)] : ["any"], destinations: dsts, snat: null, dnat: { address: lit(f.fwd), port: port && String(port) !== String(f.dst_port) ? port : null }, vendorExt: X });
    // UniFi opens the WAN -> LAN path for a port forward automatically: make it explicit
    ctx.securityPolicies.push({ ...BASE, id: `pf-${f._id}`, name: `pf-${clean(f.name)}`.slice(0, 63), enabled: f.enabled !== false, fromInterfaces: ifs.length ? [...new Set(ifs.map((i) => zoneOfIf(i.name)))] : ["any"], toInterfaces: [zoneOfIp(f.fwd)], sources: f.src && f.src !== "any" ? [lit(f.src)] : ["any"], destinations: dsts, sourceNegate: false, destinationNegate: false, services: [svc], action: "accept", sourceAction: "allow", schedule: "always", log: f.log ? "all" : "disable", comment: "FCT: UniFi allows port-forwarded traffic implicitly; explicit rule added (pre-NAT destination)", vendorExt: { unifi: { portforward: f._id } } });
  }
  for (const n of j.nat || []) {
    const name = `nat-${clean(n.description || n._id)}`.slice(0, 63); const t = String(n.type || "").toUpperCase(); const notes = [];
    const outIf = ifOfNet.get(n.out_interface) || (n.out_interface === "wan" ? "wan" : null); const inIf = ifOfNet.get(n.in_interface) || null;
    const sf = n.source_filter || {}, df = n.destination_filter || {};
    const srcs = sf.address ? [lit(sf.address)] : ["any"], dsts = df.address ? [lit(df.address)] : ["any"];
    const proto = String(n.protocol || "all").toLowerCase(); let svc = "any"; if (["tcp", "udp"].includes(proto) && (df.port || n.port)) svc = newSvc(`${proto}-${df.port || n.port}`, proto, [String(df.port || n.port)]);
    if (sf.port) notes.push("source port filter not converted");
    let snat = null, dnat = null;
    if (t === "MASQUERADE") snat = { type: "interface", interface: outIf, ip: null };
    else if (t === "SNAT") snat = n.ip_address ? { type: "pool", addresses: [lit(n.ip_address)], pat: true, fallback: false } : null;
    else if (t === "DNAT") dnat = n.ip_address ? { address: lit(n.ip_address), port: n.port && /^\d+$/.test(String(n.port)) ? Number(n.port) : null } : null;
    if (!snat && !dnat) { finding("natPolicies", name, `custom NAT type ${t || "?"} without a translation not converted`); continue; }
    ctx.natPolicies.push({ kind: "rule", name, enabled: n.enabled !== false, description: [n.description || "", ...notes].filter(Boolean).join(" | "), toInterface: outIf, service: svc, natType: "ipv4", from: inIf ? [zoneOfIf(inIf)] : srcs[0] !== "any" ? [zoneOfIp(sf.address.split("/")[0])] : ["any"], to: outIf ? [zoneOfIf(outIf)] : ["any"], sources: srcs, destinations: dsts, snat, dnat, vendorExt: X });
  }
  if (wanIfs.length) finding("natPolicies", "auto-masquerade", "UniFi masquerades internal networks to the WAN automatically; that implicit NAT is not in the export: add an interface SNAT rule on the target if needed", "info");

  // ---------- routes ----------
  for (const r of j.routing || []) {
    if (r.type && r.type !== "static-route") continue;
    const t = r["static-route_type"] || "nexthop-route"; const dst = r["static-route_network"];
    if (!dst) continue;
    ctx.routes.push({ name: clean(r.name || dst), vr: "default", destination: dst, gateway: t === "nexthop-route" ? r["static-route_nexthop"] || null : null, interface: t === "interface-route" ? ifOfNet.get(r["static-route_interface"]) || r["static-route_interface"] || null : null, distance: Number(r["static-route_distance"]) || 1, priority: 0, blackhole: t === "blackhole", enabled: r.enabled !== false, comment: r.name || "", vendorExt: X });
  }
  ir.findings.push({ severity: "info", section: "general", context: ctx.name, ref: "unifi", message: "UniFi source: doc-inferred and simulated (no UniFi lab); WiFi, client devices, traffic rules and threat management are not converted", sourceLine: null });
  return ir;
}

function maskLen(m) { return String(m).split(".").reduce((n, o) => n + (Number(o) >>> 0).toString(2).replace(/0/g, "").length, 0); }
