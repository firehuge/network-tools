// PAN-OS / Panorama configuration -> IR. Accepts the XML export (running-config.xml, `show config running`, Panorama
// export) or set-format lines (`set cli config-output-format set`). Panorama device groups become contexts; the first
// template supplies interfaces, zones and routing. Anything not understood is reported with a finding.
import * as X from "../core/xml.js";
import { emptyIR, emptyContext, addFinding } from "../core/ir.js";
import * as PX from "../core/panos-xml.js";

export const id = "panos";
export const label = "Palo Alto Networks PAN-OS / Panorama (XML export or set commands)";

export function detect(text) {
  const head = text.slice(0, 4000);
  if (/<config\b[^>]*version=/.test(head) && /<devices>|<shared>|<mgt-config>/.test(text.slice(0, 200000))) return true;
  return /^set (deviceconfig|network|rulebase|address|zone|device-group|template|shared|vsys) /m.test(head);
}

const PREDEF_SERVICES = { "service-http": { tcp: ["80", "8080"] }, "service-https": { tcp: ["443"] } };
const DAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
const MGMT_KEYS = ["ping", "https", "http", "ssh", "telnet", "snmp", "response-pages", "userid-service", "http-ocsp"];

function toRoot(text) {
  if (/^\s*</.test(text)) return X.parseXml(text);
  const panorama = /^set (device-group|template) /m.test(text);
  return X.parseXml(PX.toXml(PX.setLinesToTree(text, panorama ? "panorama" : "firewall")));
}

export function parse(text) {
  const root = toRoot(text);
  const cfg = X.kid(root, "config");
  if (!cfg) throw new Error("no <config> root: not a PAN-OS configuration");
  const ver = cfg.attrs.version || null;
  const dev = X.entries(cfg, "devices")[0] || null;
  const isPanorama = !!(X.at(dev, "device-group") || X.at(dev, "template") || X.at(cfg, "panorama"));
  const ir = emptyIR({ vendor: id, format: X.kid(root, "config") && /^\s*</.test(text) ? "panos-xml" : "panos-set", version: ver, hostname: null });
  ir.source.panorama = isPanorama;
  const finding = (ctx, section, ref, message, severity = "warning") => addFinding(ir, { severity, section, context: ctx ? ctx.name : null, ref, message });
  const shared = X.kid(cfg, "shared");

  if (isPanorama) {
    const tpls = X.entries(dev, "template"); const tpl = tpls[0] || null;
    const tdev = tpl ? X.entries(tpl, "config/devices")[0] : null;
    if (tpls.length > 1) finding(null, "system", "templates", `${tpls.length} templates found; network settings are taken from ${X.ename(tpl)} only`);
    const tvsys = tdev ? X.entries(tdev, "vsys") : [];
    const dgs = X.entries(dev, "device-group");
    if (!dgs.length) ir.contexts.push(emptyContext("default", "device-group"));
    for (const dg of dgs) {
      const ctx = emptyContext(X.ename(dg), "device-group"); ir.contexts.push(ctx);
      const parentDg = X.txt(dg, "parent-dg"); if (parentDg) finding(ctx, "system", X.ename(dg), `child of device group ${parentDg}: parent objects are not merged in yet`);
      if (tdev) { parseNetwork(X.kid(tdev, "network"), ctx); for (const v of tvsys) parseZones(v, ctx); }
      for (const scope of [shared, dg]) parseObjects(scope, ctx, scope === shared);
      for (const scope of [shared, dg]) for (const rb of ["pre-rulebase", "post-rulebase"]) parseRules(X.kid(scope, rb), ctx, rb);
      if (tdev) parseVpn(X.kid(tdev, "network"), ctx);
    }
    if (tdev) parseSystem(X.kid(tdev, "deviceconfig"), ir.contexts[0]);
  } else {
    const vsyses = X.entries(dev, "vsys");
    const multi = vsyses.length > 1;
    for (const v of vsyses.length ? vsyses : [null]) {
      const ctx = emptyContext(v ? X.ename(v) : "vsys1", multi ? "vsys" : "single"); ir.contexts.push(ctx);
      if (multi && X.txt(v, "display-name")) ctx.displayName = X.txt(v, "display-name");
      const imported = v ? X.members(v, "import/network/interface") : [];
      parseNetwork(X.kid(dev, "network"), ctx, multi ? new Set(imported) : null);
      if (v) parseZones(v, ctx);
      parseObjects(shared, ctx, true); if (v) parseObjects(v, ctx, false);
      if (v) parseRules(X.kid(v, "rulebase"), ctx, "rulebase");
      parseVpn(X.kid(dev, "network"), ctx, multi ? new Set(imported) : null);
    }
    parseSystem(X.kid(dev, "deviceconfig"), multi ? ir.shared : ir.contexts[0]);
  }
  const hn = [...ir.contexts, ir.shared].flatMap((c) => c.system).find((s) => s.key === "hostname"); if (hn) ir.source.hostname = hn.value;
  parseLogging(shared, ir.contexts.length > 1 ? ir.shared : ir.contexts[0]);
  for (const ctx of ir.contexts) resolveInterfaceAddresses(ctx);
  return ir;

  // ---------- network ----------
  function parseNetwork(net, ctx, only) {
    if (!net) return;
    const take = (n) => !only || only.has(n);
    const profiles = new Map(X.entries(net, "profiles/interface-management-profile").map((p) => [X.ename(p), MGMT_KEYS.filter((k) => X.yes(p, k))]));
    const l3 = (e, name, kind, extra = {}) => {
      const L = kind === "physical" || kind === "aggregate" ? X.kid(e, "layer3") : e;
      const ips = L ? X.entries(L, "ip").map(X.ename) : [];
      const it = { name, kind, alias: "", description: X.txt(e, "comment", ""), status: X.txt(e, "link-state") === "down" ? "down" : "up",
        mode: L && X.yes(L, "dhcp-client/enable") ? "dhcp" : L && X.kid(L, "pppoe") ? "pppoe" : "static", ip: ips[0] || null, secondary: ips.slice(1).map((ip) => ({ ip, allowaccess: [] })),
        allowaccess: L ? profiles.get(X.txt(L, "interface-management-profile")) || [] : [], vlanId: null, parent: null, members: [], mtu: L && X.txt(L, "mtu") ? Number(X.txt(L, "mtu")) : null,
        remoteIp: null, vendorExt: { panos: { mgmtProfile: L ? X.txt(L, "interface-management-profile") : null } }, ...extra };
      if (L && X.kid(L, "dhcp-client") && !X.txt(L, "dhcp-client/enable")) it.mode = "dhcp";
      return it;
    };
    const aggMembers = new Map();
    for (const e of X.entries(net, "interface/ethernet")) {
      const n = X.ename(e); const ag = X.txt(e, "aggregate-group");
      if (ag) { if (!aggMembers.has(ag)) aggMembers.set(ag, []); aggMembers.get(ag).push(n); if (take(ag)) ctx.interfaces.push({ ...l3(e, n, "physical"), ip: null, secondary: [] }); continue; }
      if (!take(n) && !X.entries(e, "layer3/units").some((u) => take(X.ename(u)))) continue;
      if (X.kid(e, "layer2") || X.kid(e, "virtual-wire") || X.kid(e, "tap") || X.kid(e, "decrypt-mirror")) {
        const mode = ["layer2", "virtual-wire", "tap", "decrypt-mirror"].find((m) => X.kid(e, m));
        ctx.interfaces.push({ ...l3(e, n, "physical"), mode: "static", ip: null, unsupportedMode: mode });
        finding(ctx, "interfaces", n, `${mode} interface: only layer3 interfaces are converted`); continue;
      }
      if (X.kid(e, "ha")) { ctx.interfaces.push({ ...l3(e, n, "physical"), role: "ha" }); finding(ctx, "ha", n, "HA interface: configure HA on the target manually", "info"); continue; }
      ctx.interfaces.push(l3(e, n, "physical"));
      for (const u of X.entries(e, "layer3/units")) if (take(X.ename(u))) ctx.interfaces.push(l3(u, X.ename(u), "vlan", { parent: n, vlanId: Number(X.txt(u, "tag") || 0) || null, description: X.txt(u, "comment", "") }));
    }
    for (const e of X.entries(net, "interface/aggregate-ethernet")) {
      const n = X.ename(e); if (!take(n)) continue;
      const it = l3(e, n, "aggregate", { members: aggMembers.get(n) || [] }); it.vendorExt.panos.lacp = X.yes(e, "layer3/lacp/enable"); ctx.interfaces.push(it);
      for (const u of X.entries(e, "layer3/units")) if (take(X.ename(u))) ctx.interfaces.push(l3(u, X.ename(u), "vlan", { parent: n, vlanId: Number(X.txt(u, "tag") || 0) || null }));
    }
    for (const u of X.entries(net, "interface/loopback/units")) if (take(X.ename(u))) ctx.interfaces.push(l3(u, X.ename(u), "loopback"));
    for (const u of X.entries(net, "interface/tunnel/units")) if (take(X.ename(u))) ctx.interfaces.push(l3(u, X.ename(u), "tunnel"));
    for (const u of X.entries(net, "interface/vlan/units")) if (take(X.ename(u))) { ctx.interfaces.push({ ...l3(u, X.ename(u), "vlan"), unsupportedMode: "vlan-interface" }); finding(ctx, "interfaces", X.ename(u), "layer2 VLAN interface (SVI): not converted"); }
    // virtual routers (legacy engine) and logical routers (advanced routing engine)
    const vrs = X.entries(net, "virtual-router"); const lrs = X.entries(net, "logical-router");
    if (lrs.length) finding(ctx, "routes", "logical-router", "advanced routing engine (logical routers) is read for static routes only");
    for (const vr of [...vrs, ...lrs]) {
      const vn = X.ename(vr); const ifs = X.members(vr, "interface").filter(take);
      if (only && !ifs.length) continue;
      ctx.virtualRouters.push({ name: vn, interfaces: ifs, vendorExt: { panos: {} } });
      const statics = [...X.entries(vr, "routing-table/ip/static-route"), ...X.entries(X.entries(vr, "vrf")[0] || null, "routing-table/ip/static-route")];
      for (const r of statics) {
        const nh = X.kid(r, "nexthop");
        const route = { name: X.ename(r), vr: vn, destination: X.txt(r, "destination"), gateway: X.txt(nh, "ip-address") || X.txt(nh, "ipv4-address"), interface: X.txt(r, "interface"),
          distance: Number(X.txt(r, "admin-dist", "10")), priority: Number(X.txt(r, "metric", "10")), blackhole: !!X.kid(nh, "discard"), enabled: true, comment: "", vendorExt: { panos: {} } };
        if (X.kid(nh, "next-vr")) { route.nextVr = X.txt(nh, "next-vr"); finding(ctx, "routes", route.name, `next-hop is virtual router ${route.nextVr}: inter-VR routing needs manual design on the target`); }
        if (X.kid(nh, "fqdn")) { route.unsupported = "FQDN next-hop"; finding(ctx, "routes", route.name, "FQDN next-hop is not converted"); }
        if (route.destination && !/^[\d.]+\/\d+$/.test(route.destination) && !/^[\d.]+$/.test(route.destination)) route.dstaddr = route.destination;
        ctx.routes.push(route);
      }
      const bgp = X.kid(X.kid(vr, "protocol"), "bgp");
      if (bgp && X.yes(bgp, "enable")) {
        const b = { kind: "bgp", name: `bgp-${vn}`, vr: vn, as: X.txt(bgp, "local-as"), routerId: X.txt(bgp, "router-id"), neighbors: [], networks: [], redistribute: [], vendorExt: { panos: {} } };
        for (const pg of X.entries(bgp, "peer-group")) for (const p of X.entries(pg, "peer")) {
          b.neighbors.push({ ip: X.txt(p, "peer-address/ip"), remoteAs: X.txt(p, "peer-as"), description: `${X.ename(pg)}/${X.ename(p)}`, multihop: Number(X.txt(p, "connection-options/multihop", "0")) > 1,
            ttl: X.txt(p, "connection-options/multihop") ? Number(X.txt(p, "connection-options/multihop")) : null, updateSource: X.txt(p, "local-address/interface"), password: !!X.txt(p, "connection-options/authentication"),
            shutdown: X.txt(p, "enable") === "no", line: null });
        }
        for (const r of X.entries(bgp, "redist-rules")) { if (X.txt(r, "enable") === "no") continue; const n = X.ename(r); if (/^[\d.]+\/\d+$/.test(n)) b.networks.push(n); else b.redistribute.push({ source: n, routeMap: null }); }
        for (const k of ["policy/import", "policy/export", "policy/aggregation", "policy/conditional-advertisement"]) if (X.entries(bgp, `${k}/rules`).length) finding(ctx, "dynamicRouting", b.name, `BGP ${k.replace("policy/", "")} policies need manual conversion`);
        ctx.dynamicRouting.push(b);
      }
      for (const proto of ["ospf", "ospfv3", "rip"]) { const p = X.kid(X.kid(vr, "protocol"), proto); if (p && X.yes(p, "enable")) ctx.dynamicRouting.push({ kind: proto, name: `${proto}-${vn}`, unsupported: true, vendorExt: { panos: {} } }); }
    }
  }
  function parseZones(v, ctx) {
    for (const z of X.entries(v, "zone")) {
      const net = X.kid(z, "network"); const mode = net ? ["layer3", "layer2", "virtual-wire", "tap", "tunnel", "external"].find((m) => X.kid(net, m)) : null;
      ctx.zones.push({ name: X.ename(z), interfaces: mode ? X.members(net, mode) : [], intrazone: "allow", description: "", mode: mode || "layer3", vendorExt: { panos: { protectionProfile: X.txt(net, "zone-protection-profile") } } });
      if (mode && mode !== "layer3") finding(ctx, "zones", X.ename(z), `${mode} zone: not converted`);
    }
  }

  // ---------- objects ----------
  function parseObjects(scope, ctx, isShared) {
    if (!scope) return;
    const origin = isShared ? "shared" : ctx.name;
    const has = (list, n) => list.some((x) => x.name === n);
    for (const a of X.entries(scope, "address")) {
      const n = X.ename(a); if (has(ctx.addresses, n)) continue;
      const base = { name: n, description: X.txt(a, "description", ""), tags: X.members(a, "tag"), vendorExt: { panos: { origin } } };
      if (X.kid(a, "ip-netmask")) { const v = X.txt(a, "ip-netmask"); ctx.addresses.push({ ...base, type: v.includes(":") ? "unsupported" : "ip-netmask", value: v.includes("/") ? v : `${v}/32` }); if (v.includes(":")) finding(ctx, "addresses", n, "IPv6 address: not converted yet"); }
      else if (X.kid(a, "ip-range")) ctx.addresses.push({ ...base, type: "ip-range", value: X.txt(a, "ip-range") });
      else if (X.kid(a, "fqdn")) ctx.addresses.push({ ...base, type: "fqdn", value: X.txt(a, "fqdn") });
      else if (X.kid(a, "ip-wildcard")) ctx.addresses.push({ ...base, type: "wildcard", value: X.txt(a, "ip-wildcard") });
      else { ctx.addresses.push({ ...base, type: "unsupported", value: "" }); finding(ctx, "addresses", n, "address type not recognized"); }
    }
    for (const g of X.entries(scope, "address-group")) {
      const n = X.ename(g); if (has(ctx.addressGroups, n)) continue;
      const dyn = X.txt(g, "dynamic/filter");
      ctx.addressGroups.push({ name: n, members: X.members(g, "static"), exclude: [], description: X.txt(g, "description", ""), dynamicFilter: dyn, vendorExt: { panos: { origin } } });
      if (dyn) finding(ctx, "addressGroups", n, `dynamic address group (filter ${dyn}): tag-based membership has no static equivalent`);
    }
    for (const r of X.entries(scope, "region")) finding(ctx, "addresses", X.ename(r), "custom region object: not converted");
    for (const s of X.entries(scope, "service")) {
      const n = X.ename(s); if (has(ctx.services, n)) continue;
      const svc = { name: n, description: X.txt(s, "description", ""), category: "", protocol: "ports", tcp: [], udp: [], sctp: [], vendorExt: { panos: { origin } } };
      for (const proto of ["tcp", "udp", "sctp"]) {
        const p = X.at(s, `protocol/${proto}`); if (!p) continue;
        const src = X.txt(p, "source-port");
        svc[proto] = (X.txt(p, "port", "") || "").split(",").filter(Boolean).map((d) => ({ dst: d.trim(), src: src || null }));
        if (X.kid(p, "override")) svc.timeoutOverride = true;
      }
      ctx.services.push(svc);
    }
    for (const g of X.entries(scope, "service-group")) { const n = X.ename(g); if (!has(ctx.serviceGroups, n)) ctx.serviceGroups.push({ name: n, members: X.members(g, "members"), description: "", vendorExt: { panos: { origin } } }); }
    for (const g of X.entries(scope, "application-group")) ctx.applications.push({ kind: "group", name: X.ename(g), members: X.members(g, "members"), vendorExt: { panos: { origin } } });
    for (const f of X.entries(scope, "application-filter")) ctx.applications.push({ kind: "filter", name: X.ename(f), categories: X.members(f, "category"), vendorExt: { panos: { origin } } });
    for (const a of X.entries(scope, "application")) ctx.applications.push({ kind: "custom", name: X.ename(a), vendorExt: { panos: { origin } } });
    for (const s of X.entries(scope, "schedule")) parseSchedule(s, ctx);
    for (const p of X.entries(scope, "profile-group")) ctx.profiles.push({ kind: "profile-group", name: X.ename(p), vendorExt: { panos: { origin } } });
    for (const t of ["virus", "spyware", "vulnerability", "url-filtering", "file-blocking", "wildfire-analysis", "data-filtering", "dns-security"]) for (const p of X.entries(scope, `profiles/${t}`)) ctx.profiles.push({ kind: t, name: X.ename(p), vendorExt: { panos: { origin } } });
  }
  function parseSchedule(s, ctx) {
    const n = X.ename(s); const st = X.kid(s, "schedule-type");
    const nr = X.members(st, "non-recurring");
    if (nr.length) {
      // 2026/01/01@08:00-2026/01/31@18:00 -> FortiOS-style "HH:MM YYYY/MM/DD"
      const conv = (v) => { const m = v.match(/(\d{4}\/\d{2}\/\d{2})@(\d{2}:\d{2})/); return m ? `${m[2]} ${m[1]}` : v; };
      const [a, b] = nr[0].split("-").length === 2 ? nr[0].split("-") : [nr[0], nr[0]];
      ctx.schedules.push({ name: n, type: "onetime", start: conv(a), end: conv(b), vendorExt: { panos: {} } });
      if (nr.length > 1) finding(ctx, "schedules", n, "several non-recurring ranges: only the first is used");
      return;
    }
    const windows = []; // {days, start, end}
    const daily = X.members(st, "recurring/daily");
    for (const r of daily) { const [a, b] = r.split("-"); windows.push({ days: [...DAYS], start: a, end: b }); }
    for (const d of DAYS) for (const r of X.members(st, `recurring/weekly/${d}`)) { const [a, b] = r.split("-"); const w = windows.find((x) => x.start === a && x.end === b && x.weekly); if (w) w.days.push(d); else windows.push({ days: [d], start: a, end: b, weekly: true }); }
    if (windows.length === 1) ctx.schedules.push({ name: n, type: "recurring", days: windows[0].days, start: windows[0].start, end: windows[0].end, vendorExt: { panos: {} } });
    else if (windows.length > 1) {
      const subs = windows.map((w, i) => ({ name: `${n}-${i + 1}`, type: "recurring", days: w.days, start: w.start, end: w.end, derived: n, vendorExt: { panos: {} } }));
      ctx.schedules.push(...subs, { name: n, type: "group", members: subs.map((x) => x.name), vendorExt: { panos: { splitWindows: true } } });
    } else finding(ctx, "schedules", n, "schedule type not recognized");
  }

  // ---------- rules ----------
  function parseRules(rb, ctx, where) {
    if (!rb) return;
    for (const r of X.entries(rb, "security/rules")) {
      const action = X.txt(r, "action", "allow");
      const ruleType = X.txt(r, "rule-type", "universal");
      const p = {
        id: X.ename(r), name: X.ename(r), uuid: r.attrs.uuid || null, enabled: !X.yes(r, "disabled"),
        fromInterfaces: X.members(r, "from"), toInterfaces: X.members(r, "to"), sources: X.members(r, "source"), destinations: X.members(r, "destination"),
        sourceNegate: X.yes(r, "negate-source"), destinationNegate: X.yes(r, "negate-destination"), serviceNegate: false,
        services: X.members(r, "service"), applications: X.members(r, "application").filter((a) => a !== "any"), appCategories: [], appGroups: [], urlCategories: X.members(r, "category").filter((c) => c !== "any"),
        action: action === "allow" ? "accept" : "deny", sourceAction: action, schedule: X.txt(r, "schedule") || "always",
        users: X.members(r, "source-user").filter((u) => u !== "any"), fsso: [], internetService: false, internetServiceNames: [],
        log: X.txt(r, "log-end") === "no" ? "disable" : "all", logStart: X.yes(r, "log-start"),
        nat: false, ippool: false, poolnames: [], profiles: {}, comment: X.txt(r, "description", ""), ruleType, rulebase: where, tags: X.members(r, "tag"),
        vendorExt: { panos: { rulebase: where, logSetting: X.txt(r, "log-setting") } },
      };
      const ps = X.kid(r, "profile-setting");
      if (ps) { const grp = X.members(ps, "group"); if (grp.length) p.profiles["profile-group"] = grp[0]; for (const c of X.kids(X.kid(ps, "profiles"))) p.profiles[c.tag] = X.members(c)[0]; }
      if (ruleType !== "universal") p.ruleTypeNote = ruleType;
      if (X.kid(r, "source-hip") && X.members(r, "source-hip").some((x) => x !== "any")) p.hip = true;
      ctx.securityPolicies.push(p);
    }
    for (const r of X.entries(rb, "nat/rules")) {
      const st = X.kid(r, "source-translation"); const dt = X.kid(r, "destination-translation"); const ddt = X.kid(r, "dynamic-destination-translation");
      let snat = null;
      if (st) {
        const dip = X.kid(st, "dynamic-ip-and-port"), dyn = X.kid(st, "dynamic-ip"), sta = X.kid(st, "static-ip");
        if (dip && X.kid(dip, "interface-address")) snat = { type: "interface", interface: X.txt(dip, "interface-address/interface"), ip: X.txt(dip, "interface-address/ip") || X.txt(dip, "interface-address/floating-ip") };
        else if (dip) snat = { type: "pool", addresses: X.members(dip, "translated-address"), pat: true };
        else if (dyn) snat = { type: "pool", addresses: X.members(dyn, "translated-address"), pat: false, fallback: !!X.kid(dyn, "fallback") };
        else if (sta) snat = { type: "static", address: X.txt(sta, "translated-address"), bidirectional: X.yes(sta, "bi-directional") };
      }
      let dnat = null;
      if (dt) dnat = { address: X.txt(dt, "translated-address"), port: X.txt(dt, "translated-port") ? Number(X.txt(dt, "translated-port")) : null };
      else if (ddt) dnat = { address: X.txt(ddt, "translated-address"), port: X.txt(ddt, "translated-port") ? Number(X.txt(ddt, "translated-port")) : null, dynamic: X.txt(ddt, "distribution", "round-robin") };
      ctx.natPolicies.push({ kind: "rule", name: X.ename(r), enabled: !X.yes(r, "disabled"), description: X.txt(r, "description", ""), from: X.members(r, "from"), to: X.members(r, "to"), toInterface: X.txt(r, "to-interface"),
        sources: X.members(r, "source"), destinations: X.members(r, "destination"), service: X.txt(r, "service", "any"), snat, dnat, natType: X.txt(r, "nat-type", "ipv4"), vendorExt: { panos: { rulebase: where } } });
    }
    for (const t of ["pbf", "decryption", "qos", "application-override", "authentication", "dos", "tunnel-inspect", "sdwan", "network-packet-broker"]) {
      const n = X.entries(rb, `${t}/rules`).length;
      if (n) finding(ctx, t === "pbf" ? "routes" : "profiles", `${where}/${t}`, `${n} ${t} rule(s): not converted (rebuild on the target)`);
    }
  }

  // ---------- VPN ----------
  function parseVpn(net, ctx, only) {
    if (!net) return;
    const ikeP = new Map(X.entries(net, "ike/crypto-profiles/ike-crypto-profiles").map((p) => [X.ename(p), p]));
    const espP = new Map(X.entries(net, "ike/crypto-profiles/ipsec-crypto-profiles").map((p) => [X.ename(p), p]));
    const life = (p) => { const l = X.kid(p, "lifetime"); if (!l) return null; for (const [k, m] of [["seconds", 1], ["minutes", 60], ["hours", 3600], ["days", 86400]]) if (X.txt(l, k)) return Number(X.txt(l, k)) * m; return null; };
    const props = (encs, hashes) => encs.flatMap((e) => { const en = ENC[e]; if (!en) return [`unsupported:${e}`]; if (/gcm/.test(en)) return [en]; return hashes.filter((h) => h !== "non-auth" && h !== "none").map((h) => `${en}-${HASH[h] || h}`); });
    const tunnels = X.entries(net, "tunnel/ipsec");
    for (const g of X.entries(net, "ike/gateway")) {
      const n = X.ename(g); const ver = X.txt(g, "protocol/version", "ikev1");
      const pn = X.txt(g, ver === "ikev1" ? "protocol/ikev1/ike-crypto-profile" : "protocol/ikev2/ike-crypto-profile") || X.txt(g, "protocol/ikev1/ike-crypto-profile") || "default";
      const prof = ikeP.get(pn);
      const lif = X.txt(g, "local-address/interface");
      if (only && lif && !only.has(lif)) continue;
      const tun = tunnels.find((t) => X.txt(t, "auto-key/ike-gateway") === n || X.entries(t, "auto-key/ike-gateway").some((x) => X.ename(x) === n));
      ctx.vpn.push({ kind: "ike-gateway", name: n, interface: lif, localIp: X.txt(g, "local-address/ip"), remoteGw: X.txt(g, "peer-address/ip") || X.txt(g, "peer-address/fqdn"),
        type: X.kid(X.kid(g, "peer-address"), "dynamic") ? "dynamic" : "static", ikeVersion: ver === "ikev1" ? "1" : "2", ikeVersionRaw: ver,
        mode: X.txt(g, "protocol/ikev1/exchange-mode", "main") === "aggressive" ? "aggressive" : "main",
        proposals: prof ? props(X.members(prof, "encryption"), X.members(prof, "hash")) : (pn === "default" ? ["aes128-sha1", "3des-sha1"] : []), dhGroups: prof ? X.members(prof, "dh-group").map((d) => d.replace(/^group/, "")) : ["2"],
        lifetime: prof ? life(prof) || 28800 : 28800, localId: X.txt(g, "local-id/id"), peerId: X.txt(g, "peer-id/id"),
        authmethod: X.kid(X.kid(g, "authentication"), "certificate") ? "signature" : "psk", hasPsk: !!X.kid(X.kid(g, "authentication"), "pre-shared-key"),
        natTraversal: X.yes(g, "protocol-common/nat-traversal/enable") ? "enable" : "disable", dpd: X.yes(g, "protocol/ikev1/dpd/enable") || X.yes(g, "protocol/ikev2/dpd/enable") ? "on-idle" : "on-demand",
        passive: X.yes(g, "protocol-common/passive-mode"), tunnelInterface: tun ? X.txt(tun, "tunnel-interface") : null, profileName: pn, vendorExt: { panos: {} } });
      if (!prof && pn !== "default") finding(ctx, "vpn", n, `IKE crypto profile ${pn} not found`);
      if (tun) {
        const ep = espP.get(X.txt(tun, "auto-key/ipsec-crypto-profile") || "default");
        const esp = ep ? { props: props(X.members(ep, "esp/encryption"), X.members(ep, "esp/authentication")), dh: X.txt(ep, "dh-group", "group2"), life: life(ep) || 3600 } : { props: ["aes128-sha1", "3des-sha1"], dh: "group2", life: 3600 };
        const pids = X.entries(tun, "auto-key/proxy-id");
        const mk = (pn2, local, remote, proto) => ctx.vpn.push({ kind: "ipsec-tunnel", name: pn2, phase1: n, proposals: esp.props, pfs: esp.dh !== "no-pfs", dhGroups: esp.dh !== "no-pfs" ? [esp.dh.replace(/^group/, "")] : [],
          lifetime: esp.life, local, remote, protocol: proto, autoNegotiate: true, tunnel: X.ename(tun), vendorExt: { panos: {} } });
        if (!pids.length) mk(X.ename(tun), "0.0.0.0/0", "0.0.0.0/0", null);
        for (const p of pids) mk(`${X.ename(tun)}-${X.ename(p)}`, X.txt(p, "local", "0.0.0.0/0"), X.txt(p, "remote", "0.0.0.0/0"), X.kid(p, "protocol") && !X.kid(X.kid(p, "protocol"), "any") ? "restricted" : null);
        if (X.kid(tun, "tunnel-monitor") && X.yes(tun, "tunnel-monitor/enable")) finding(ctx, "vpn", X.ename(tun), "tunnel monitor: configure DPD / link monitor on the target", "info");
      }
    }
    for (const t of tunnels) if (!X.txt(t, "auto-key/ike-gateway") && !X.entries(t, "auto-key/ike-gateway").length) ctx.vpn.push({ kind: "unsupported", name: X.ename(t), reason: X.kid(t, "manual-key") ? "manual-key IPsec" : X.kid(t, "global-protect-satellite") ? "GlobalProtect satellite" : "IPsec tunnel without IKE gateway", vendorExt: { panos: {} } });
  }

  // ---------- system ----------
  function parseSystem(dc, ctx) {
    if (!dc) return;
    const sys = X.kid(dc, "system");
    if (X.txt(sys, "hostname")) ctx.system.push({ key: "hostname", value: X.txt(sys, "hostname"), vendorExt: { panos: {} } });
    if (X.txt(sys, "timezone")) ctx.system.push({ key: "timezone", value: X.txt(sys, "timezone"), vendorExt: { panos: {} } });
    const dns = [X.txt(sys, "dns-setting/servers/primary"), X.txt(sys, "dns-setting/servers/secondary")].filter(Boolean);
    if (dns.length || X.txt(sys, "domain")) ctx.system.push({ key: "dns", servers: dns, domain: X.txt(sys, "domain"), vendorExt: { panos: {} } });
    const ntp = [X.txt(sys, "ntp-servers/primary-ntp-server/ntp-server-address"), X.txt(sys, "ntp-servers/secondary-ntp-server/ntp-server-address")].filter(Boolean);
    if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: { panos: {} } });
    if (X.txt(sys, "login-banner")) ctx.management.push({ key: "login-banner", value: X.txt(sys, "login-banner"), vendorExt: { panos: {} } });
    if (X.txt(sys, "ip-address")) ctx.management.push({ key: "mgmt-ip", value: `${X.txt(sys, "ip-address")}/${X.txt(sys, "netmask") || "32"}`, gateway: X.txt(sys, "default-gateway"), vendorExt: { panos: {} } });
    if (X.kid(dc, "high-availability") && X.yes(dc, "high-availability/enabled")) ctx.ha.push({ key: "ha", mode: X.txt(dc, "high-availability/group/mode/active-passive") !== null || X.kid(X.at(dc, "high-availability/group/mode"), "active-passive") ? "a-p" : "a-a", group: X.txt(dc, "high-availability/group/group-id"), hbdev: [], monitor: [], vendorExt: { panos: {} } });
  }
  function parseLogging(sh, ctx) {
    for (const p of X.entries(sh, "log-settings/syslog")) for (const s of X.entries(p, "server").slice(0, 1)) ctx.logging.push({ key: "syslog", server: X.txt(s, "server"), port: X.txt(s, "port", "514"), mode: (X.txt(s, "transport", "UDP") || "UDP").toLowerCase(), facility: (X.txt(s, "facility", "LOG_USER") || "").replace(/^LOG_/, "").toLowerCase(), profile: X.ename(p), vendorExt: { panos: {} } });
  }
  // PAN-OS lets interface IPs name an address object; resolve them to the literal value.
  function resolveInterfaceAddresses(ctx) {
    const byName = new Map(ctx.addresses.map((a) => [a.name, a]));
    for (const i of ctx.interfaces) {
      for (const holder of [i, ...i.secondary]) if (holder.ip && !/^[\d.]+(\/\d+)?$/.test(holder.ip)) { const a = byName.get(holder.ip); if (a && a.type === "ip-netmask") holder.ip = a.value; else finding(ctx, "interfaces", i.name, `interface address ${holder.ip} is not a literal or ip-netmask object`); }
      if (i.ip && !i.ip.includes("/")) i.ip = `${i.ip}/32`;
    }
    for (const r of ctx.routes) if (r.gateway && !/^[\d.]+$/.test(r.gateway)) { const a = byName.get(r.gateway); if (a && a.type === "ip-netmask") r.gateway = a.value.split("/")[0]; }
    for (const r of ctx.routes) if (r.dstaddr) { const a = byName.get(r.dstaddr); if (a && a.type === "ip-netmask") { r.destination = a.value; delete r.dstaddr; } }
  }
}

// PAN-OS crypto names -> IR proposal vocabulary (FortiOS-style, see docs/IR.md)
const ENC = { "aes-128-cbc": "aes128", "aes-192-cbc": "aes192", "aes-256-cbc": "aes256", "aes-128-gcm": "aes128gcm", "aes-256-gcm": "aes256gcm", "3des": "3des", des: "des" };
const HASH = { md5: "md5", sha1: "sha1", sha256: "sha256", sha384: "sha384", sha512: "sha512" };
