// IR -> FortiOS CLI (FortiGate 7.x), for paste into the CLI console or "restore partial".
// Rules: every IR item is record()ed exactly once; anything that would widen or silently change behavior is
// emitted with "set status disable" and an "FCT-REVIEW:" comment, and flagged manual. NAT is rendered in policy
// mode (VIPs + per-policy NAT); see docs/PANOS-FORTIGATE.md for the mapping table.
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { makeNamer } from "../core/names.js";
import { TARGET_LIMITS, VENDOR_LABEL } from "../core/limits.js";
import * as A from "../core/addrmath.js";

export const id = "fortigate";
export const label = "Fortinet FortiGate / FortiOS 7.x (CLI)";
const C = CONFIDENCE;

// FortiOS CLI quoting: always quote names; escape backslash and double quote.
const fq = (s) => `"${String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const fqs = (list) => list.map(fq).join(" ");
const cidrParts = (c) => { const [ip, p = "32"] = String(c).split("/"); return [ip, A.prefixToMask(Number(p))]; };
const PROTO = { aes128: "aes128", aes192: "aes192", aes256: "aes256", aes128gcm: "aes128gcm", aes256gcm: "aes256gcm", "3des": "3des", des: "des" };
// App-ID -> FortiOS factory-default service, used only for "application-default" rules (approximate: port match, not L7)
export const APP_SERVICES = {
  ssl: ["HTTPS"], "web-browsing": ["HTTP"], ssh: ["SSH"], dns: ["DNS"], ping: ["PING"], icmp: ["ALL_ICMP"], ntp: ["NTP"], smtp: ["SMTP"], ftp: ["FTP"],
  "ms-rdp": ["RDP"], ldap: ["LDAP"], snmp: ["SNMP"], syslog: ["SYSLOG"], kerberos: ["KERBEROS"], "ms-ds-smb": ["SMB"], mysql: ["MYSQL"], "mssql-db": ["MS-SQL"],
  telnet: ["TELNET"], imap: ["IMAP"], pop3: ["POP3"], bgp: ["BGP"], ike: ["IKE"], tftp: ["TFTP"], dhcp: ["DHCP"], radius: ["RADIUS"], "ipsec-esp": ["ESP"], gre: ["GRE"],
};
const MGMT = { ping: "ping", https: "https", http: "http", ssh: "ssh", telnet: "telnet", snmp: "snmp" };

// FortiOS config scripts drop names containing "#" (lab, 7.4.9: Sophos system hosts like #Port2 were not created)
const fName = (n) => String(n).replace(/^#+(.+)$/, "$1-addr").replace(/["\\#]/g, "_").replace(/[()<>']/g, "").replace(/ {2,}/g, " ").trim() || "fct";
const ifClean = (n) => String(n).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^[^A-Za-z0-9]+/, "") || "fct";

// ---------- interface plan ----------
export function planInterfaces(ir, opts = {}) {
  const ports = opts.targetPorts && opts.targetPorts.length ? opts.targetPorts : Array.from({ length: 8 }, (_, i) => `port${i + 1}`);
  const map = opts.interfaceMap || {};
  const rows = []; const byName = {};
  const taken = new Set(Object.values(map).filter((v) => v && v !== "skip" && v !== "MGT"));
  let free = ports.filter((p) => !taken.has(p));
  const used = (ctx, n) => ctx.zones.some((z) => z.interfaces.includes(n)) || ctx.routes.some((r) => r.interface === n) || ctx.securityPolicies.some((p) => p.fromInterfaces.includes(n) || p.toInterfaces.includes(n))
    || ctx.vpn.some((v) => v.interface === n || v.tunnelInterface === n) || ctx.interfaces.some((i) => i.parent === n || (i.members || []).includes(n)) || !!ctx.interfaces.find((i) => i.name === n && i.ip);
  let agg = 0, lo = 0, vl = 0;
  for (const ctx of ir.contexts) {
    for (const i of ctx.interfaces) {
      const row = { ctx: ctx.name, name: i.name, kind: i.kind, ip: i.ip || (i.mode === "dhcp" ? "dhcp" : ""), zone: (ctx.zones.find((z) => z.interfaces.includes(i.name)) || {}).name || "", used: used(ctx, i.name), target: null, note: "" };
      if (i.unsupportedMode) { row.target = "skip"; row.note = `${i.unsupportedMode}: not converted`; }
      else if (map[i.name] && (i.kind === "physical" || i.kind === "switch")) row.target = map[i.name];
      else if (i.kind === "physical") {
        const memberOf = ctx.interfaces.find((a) => a.kind === "aggregate" && (a.members || []).includes(i.name));
        if (i.role === "ha") { row.target = "skip"; row.note = "HA link: configure HA manually"; }
        else { row.target = free.shift() || "skip"; if (row.target === "skip") row.note = "no free target port"; if (memberOf) row.note = `member of ${memberOf.name}`; }
      } else if (i.kind === "aggregate") row.target = ifClean(`agg${++agg}`);
      else if (i.kind === "loopback") row.target = ifClean(`lo${++lo}`);
      else if (i.kind === "vlan") row.target = null;
      else if (i.kind === "tunnel") {
        const g = ctx.vpn.find((v) => v.kind === "ike-gateway" && v.tunnelInterface === i.name);
        row.target = g ? tunnelName(g.name) : "skip"; row.note = g ? `IPsec phase1 ${tunnelName(g.name)} interface` : "tunnel without an IKE gateway: not converted";
      } else { row.target = "skip"; row.note = `${i.kind}: not converted`; }
      rows.push(row); byName[i.name] = row;
    }
    for (const row of rows.filter((r) => r.ctx === ctx.name && r.kind === "vlan" && !r.target)) {
      const i = ctx.interfaces.find((x) => x.name === row.name); const p = byName[i.parent];
      row.target = p && p.target && p.target !== "skip" ? ifClean(`${p.target.slice(0, 9)}.${i.vlanId || ++vl}`).slice(0, 15) : "skip";
      if (row.target === "skip") row.note = "parent interface not mapped";
    }
  }
  return { rows, byName, ports };
}
const tunnelName = (n) => ifClean(n).slice(0, 15);

// ---------- main ----------
export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->fortigate`, TARGET_LIMITS.fortigate); const guide = [];
  const SRCL = VENDOR_LABEL[ir.source.vendor] || ir.source.vendor;
  const plan = planInterfaces(ir, opts);
  const T = (n) => (plan.byName[n] ? plan.byName[n].target : null);
  const isData = (t) => t && t !== "skip" && t !== "MGT";
  const multi = ir.contexts.length > 1;
  const vdomOf = (ci) => ifClean(opts.vdomMap && opts.vdomMap[ir.contexts[ci].name] || (multi ? ir.contexts[ci].name : "root")).slice(0, 11);
  const out = { global: [], vdom: ir.contexts.map(() => []) };
  const tunnelIfs = ir.contexts.map(() => []);
  let line = (ci) => (s) => (ci === null ? out.global : out.vdom[ci]).push(s);

  ir.contexts.forEach((ctx, ci) => emitContext(ctx, ci));
  emitSystem(multi ? ir.shared : null);

  // assemble
  const L = [];
  L.push(`# Firewall Conversion Tool: ${ir.source.vendor} -> FortiOS 7.x. Review FCT-REVIEW comments and disabled policies before use.`);
  if (multi) {
    guide.unshift("Multi-VDOM output: enable it first (config system global / set vdom-mode multi-vdom), then paste the global part and each VDOM part.");
    L.push("config global", ...out.global.map((s) => `  ${s}`), "end");
    L.push("config vdom");
    ir.contexts.forEach((ctx, ci) => { L.push(`edit ${vdomOf(ci)}`, ...out.vdom[ci], "next"); });
    L.push("end");
  } else L.push(...out.global, ...out.vdom[0]);
  guide.push("Paste into the FortiGate CLI (or System > Settings > restore a partial config) on a lab unit first; then review every policy whose comment starts with FCT-REVIEW (they are disabled).");
  for (const s of [...ir.findings]) report.notes.push(s);
  return { files: { firewall: L.join("\n") + "\n" }, guide, report };

  function emitSystem(sharedCtx) {
    const sys = [...ir.contexts.flatMap((c) => c.system), ...(sharedCtx ? sharedCtx.system : [])];
    const mgmt = [...ir.contexts.flatMap((c) => c.management), ...(sharedCtx ? sharedCtx.management : [])];
    const logs = [...ir.contexts.flatMap((c) => c.logging), ...(sharedCtx ? sharedCtx.logging : [])];
    const G = [];
    for (const s of sys) {
      const ref = s.name || s.key;
      if (s.key === "hostname") { const h = String(s.value).replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 35); G.push("config system global", `    set hostname ${fq(h)}`, "end"); record(report, "system", ref, h === s.value ? C.EXACT : C.APPROX, h === s.value ? "" : `sanitized to ${h}`); }
      else if (s.key === "dns") { const d = ["config system dns"]; if (s.servers[0]) d.push(`    set primary ${s.servers[0]}`); if (s.servers[1]) d.push(`    set secondary ${s.servers[1]}`); if (s.domain) d.push(`    set domain ${fq(s.domain)}`); d.push("end"); G.push(...d); record(report, "system", ref, s.servers.length ? C.EXACT : C.APPROX, s.servers.length ? "" : "domain only"); }
      else if (s.key === "ntp") { G.push("config system ntp", "    set ntpsync enable", "    set type custom", "    config ntpserver", ...s.servers.flatMap((x, i) => ["        edit 0", `            set server ${fq(x)}`, "        next"]), "    end", "end"); record(report, "system", ref, C.EXACT); }
      else if (s.key === "timezone") { record(report, "system", ref, C.MANUAL, `timezone ${s.value}: set it in System > Settings (FortiOS timezone names/indexes differ by version)`); guide.push(`Set the timezone to the equivalent of ${s.value}.`); }
      else record(report, "system", ref, C.MANUAL, `${s.key}: not converted to FortiOS`);
    }
    for (const m of mgmt) {
      const ref = m.name || m.key;
      if (m.key === "login-banner") { record(report, "management", ref, C.MANUAL, "login banner: set config system replacemsg admin pre_admin-disclaimer-text and enable pre-login-banner"); }
      else if (m.key === "mgmt-ip") { record(report, "management", ref, C.MANUAL, "dedicated management address: set it on the FortiGate mgmt port (or an in-band port) from the console"); guide.push(`Management address ${m.value} (gateway ${m.gateway || "-"}): configure on the FortiGate management interface from the console first.`); }
      else record(report, "management", ref, C.MANUAL, `${m.key}: recreate admin access settings manually`);
    }
    const sl = logs.find((l) => l.key === "syslog");
    for (const l of logs) {
      if (l === sl) { G.push("config log syslogd setting", "    set status enable", `    set server ${fq(l.server)}`, `    set port ${l.port || 514}`, `    set mode ${l.mode === "tcp" ? "reliable" : "udp"}`, ...(l.facility && /^(local[0-7]|user|daemon|auth)$/.test(l.facility) ? [`    set facility ${l.facility}`] : []), "end"); record(report, "logging", l.profile || "syslog", C.EXACT); }
      else record(report, "logging", l.profile || l.key, C.MANUAL, "additional syslog servers: use syslogd2..4 settings");
    }
    for (const h of [...ir.contexts.flatMap((c) => c.ha), ...(sharedCtx ? sharedCtx.ha : [])]) { record(report, "ha", h.key, C.MANUAL, "HA is never enabled by the tool: configure FGCP HA manually"); }
    out.global.unshift(...G);
  }

  function emitContext(ctx, ci) {
    const V = out.vdom[ci]; const vd = vdomOf(ci);
    const namer = makeNamer({ maxLen: 79, clean: fName, reserved: ["all", "none", "ALL", "always"] });
    const nm = (ns, n, len) => namer(`${ns}`, n, len);
    const rename = (kind, n, len) => { const t = nm(kind, n, len); return t; };

    // ---------- interfaces ----------
    const I = []; const ifNotes = new Map();
    const vrfOf = new Map(); ctx.virtualRouters.forEach((vr, k) => vr.interfaces.forEach((i) => vrfOf.set(i, k)));
    if (ctx.virtualRouters.length > 1) report.notes.push({ severity: "warning", section: "routes", context: ctx.name, ref: "virtual-routers", message: `${ctx.virtualRouters.length} virtual routers -> FortiOS VRF IDs 0..${ctx.virtualRouters.length - 1}` });
    for (const vr of ctx.virtualRouters) record(report, "virtualRouters", vr.name, ctx.virtualRouters.length > 1 ? C.APPROX : C.EXACT, ctx.virtualRouters.length > 1 ? `-> vrf ${ctx.virtualRouters.indexOf(vr)}` : "-> FortiOS routing table");
    const aggMember = (n) => ctx.interfaces.find((a) => a.kind === "aggregate" && (a.members || []).includes(n));
    for (const i of ctx.interfaces) {
      const t = T(i.name); const notes = []; let conf = C.EXACT;
      if (!isData(t)) { record(report, "interfaces", i.name, i.unsupportedMode ? C.UNSUPPORTED : C.MANUAL, (plan.byName[i.name] || {}).note || "not mapped to a target port"); continue; }
      if (aggMember(i.name)) { I.push(`    edit ${fq(t)}`, `        set vdom ${fq(vd)}`, "    next"); record(report, "interfaces", i.name, C.EXACT, `-> ${t} (member of ${T(aggMember(i.name).name)})`); continue; }
      if (i.kind === "tunnel") { tunnelIfs[ci].push(i); continue; } // emitted after the phase1 that creates it
      const e = [`    edit ${fq(t)}`, `        set vdom ${fq(vd)}`];
      if (i.kind === "vlan") { e.push(`        set interface ${fq(T(i.parent))}`, `        set vlanid ${i.vlanId}`); if (!i.vlanId) { conf = C.MANUAL; notes.push("VLAN tag missing"); } }
      if (i.kind === "aggregate") { e.push("        set type aggregate", `        set member ${fqs(i.members.map(T).filter(isData))}`); if (i.vendorExt && i.vendorExt.panos && i.vendorExt.panos.lacp === false) { notes.push("source LACP disabled: FortiOS aggregate uses LACP active"); conf = C.APPROX; } }
      if (i.kind === "loopback") e.push("        set type loopback");
      if (i.mode === "dhcp") { e.push("        set mode dhcp"); }
      else if (i.mode === "pppoe") { e.push("        set mode pppoe"); conf = C.MANUAL; notes.push("PPPoE credentials are not in the export"); }
      else if (i.ip) { const [ip, mask] = cidrParts(i.ip); e.push(`        set ip ${ip} ${mask}`); }
      if (i.secondary.length) { e.push("        set secondary-IP enable", "        config secondaryip", ...i.secondary.flatMap((s, k) => ["            edit 0", `                set ip ${cidrParts(s.ip).join(" ")}`, "            next"]), "        end"); }
      const acc = [...new Set(i.allowaccess.map((a) => MGMT[a]).filter(Boolean))];
      if (acc.length) e.push(`        set allowaccess ${acc.join(" ")}`);
      const extra = i.allowaccess.filter((a) => !MGMT[a]); if (extra.length) { notes.push(`management services ${extra.join(",")} have no FortiOS allowaccess equivalent`); if (conf === C.EXACT) conf = C.APPROX; }
      const desc = [i.alias, i.description].filter(Boolean).join(" - "); if (desc) e.push(`        set description ${fq(desc.slice(0, 255))}`);
      if (i.alias) e.push(`        set alias ${fq(i.alias.slice(0, 25))}`);
      if (i.mtu) e.push("        set mtu-override enable", `        set mtu ${i.mtu}`);
      if (i.status === "down") e.push("        set status down");
      if (vrfOf.has(i.name) && vrfOf.get(i.name) > 0) e.push(`        set vrf ${vrfOf.get(i.name)}`);
      e.push("    next"); I.push(...e);
      ifNotes.set(i.name, notes);
      record(report, "interfaces", i.name, conf, [`-> ${t}`, ...notes].join("; "));
    }
    if (I.length) (multi ? out.global : V).push("config system interface", ...I, "end");

    // ---------- zones ----------
    const zoneName = new Map(); const zoneLoops = new Map();
    const ifNames = new Set([...plan.rows.filter((r) => r.ctx === ctx.name).map((r) => r.target), ...ctx.vpn.filter((v) => v.kind === "ike-gateway").map((g) => tunnelName(g.name))].filter(Boolean));
    const Z = [];
    for (const z of ctx.zones) {
      // FortiOS refuses loopbacks as zone members ("entry not found in datasource", lab-tested 7.4.9): keep them beside the zone
      const loops = z.interfaces.filter((x) => (ctx.interfaces.find((i) => i.name === x) || {}).kind === "loopback").map(T).filter(isData);
      const members = z.interfaces.map(T).filter(isData).filter((m) => !loops.includes(m));
      zoneLoops.set(z.name, loops);
      // zones share the interface namespace: a zone named like an interface or phase1 tunnel is refused (lab, 7.4.9)
      const clash = ifNames.has(z.name);
      const n = rename("zone", clash ? `${z.name}-zone` : z.name, 35); zoneName.set(z.name, n);
      if (z.mode && z.mode !== "layer3") { record(report, "zones", z.name, C.UNSUPPORTED, `${z.mode} zone`); continue; }
      const tun = z.interfaces.filter((x) => ctx.interfaces.find((i) => i.name === x && i.kind === "tunnel"));
      // tunnel members are added after the phase1 exists (see VPN)
      const now = members.filter((m) => !tun.some((x) => T(x) === m));
      Z.push({ n, now, later: tun.map(T).filter(isData), intrazone: z.intrazone || "deny", z });
      record(report, "zones", z.name, members.length + loops.length === z.interfaces.length ? (n === z.name && !loops.length ? C.EXACT : C.APPROX) : C.MANUAL, [loops.length ? `loopback ${loops.join(", ")} cannot be a FortiOS zone member: kept outside, policies on this zone also list it` : "", n !== z.name ? `renamed ${n}${clash ? " (zones and interfaces share one name space on FortiOS; lab-tested)" : ""}` : "", members.length + loops.length !== z.interfaces.length ? "some members not mapped" : "", z.intrazone === "allow" ? "intrazone allow" : ""].filter(Boolean).join("; "));
    }
    const zoneBlock = (list, key) => list.length ? ["config system zone", ...list.flatMap((z) => [`    edit ${fq(z.n)}`, `        set intrazone ${z.intrazone === "allow" ? "allow" : "deny"}`, ...(z[key].length ? [`        set interface ${fqs(z[key])}`] : []), "    next"]), "end"] : [];
    V.push(...zoneBlock(Z, "now"));
    // policy interface reference: zone name, or the mapped interface name
    const ifRef = (n, bad) => {
      if (n === "any") return "any";
      if (zoneName.has(n)) return (zoneLoops.get(n) || []).length ? [zoneName.get(n), ...zoneLoops.get(n)] : zoneName.get(n);
      const t = T(n); if (isData(t)) return t;
      bad.push(`interface/zone ${n} is not mapped`); return null;
    };

    // ---------- addresses ----------
    const addr = new Map(); const ADDR = [];
    for (const a of ctx.addresses) {
      if (a.builtin && (a.name === "all" || a.name === "none")) { addr.set(a.name, { f: a.name }); continue; }
      const n = rename("addr", a.name, 79); const notes = n !== a.name ? [`renamed ${n}`] : []; const e = [`    edit ${fq(n)}`];
      if (a.type === "ip-netmask") e.push(`        set subnet ${cidrParts(a.value).join(" ")}`);
      else if (a.type === "ip-range") { const [s, t] = a.value.split("-"); e.push("        set type iprange", `        set start-ip ${s}`, `        set end-ip ${t}`); }
      else if (a.type === "fqdn") e.push("        set type fqdn", `        set fqdn ${fq(a.value)}`);
      else if (a.type === "wildcard") { const [ip, wc] = a.value.split("/"); const inv = wc && wc.includes(".") ? A.n2ip((~A.ip2n(wc)) >>> 0) : A.prefixToMask(Number(wc)); e.push("        set type wildcard", `        set wildcard ${ip} ${inv}`); notes.push("wildcard mask inverted to FortiOS bit-match form"); }
      else if (a.type === "geo") e.push("        set type geography", `        set country ${fq(a.value)}`);
      else { addr.set(a.name, { bad: `address ${a.name} could not be converted` }); record(report, "addresses", a.name, C.UNSUPPORTED, "type not convertible"); continue; }
      if (a.description) e.push(`        set comment ${fq(a.description.slice(0, 255))}`);
      e.push("    next"); ADDR.push(...e); addr.set(a.name, { f: n });
      if (a.tags && a.tags.length) notes.push("tags dropped");
      record(report, "addresses", a.name, a.type === "wildcard" || n !== a.name ? C.APPROX : C.EXACT, notes.join("; "));
    }
    const GRP = []; const grpOrder = topo(ctx.addressGroups);
    for (const g of grpOrder) {
      if (g.dynamicFilter) { addr.set(g.name, { bad: `dynamic group ${g.name} (tag filter) has no FortiOS equivalent` }); record(report, "addressGroups", g.name, C.UNSUPPORTED, "dynamic (tag-based) group: use FortiOS dynamic addresses / Fabric connectors manually"); continue; }
      const mem = g.members.map((m) => addr.get(m)).filter((x) => x && x.f);
      if (!mem.length) { addr.set(g.name, { bad: `group ${g.name} is empty after conversion` }); record(report, "addressGroups", g.name, C.MANUAL, "empty group (FortiOS rejects empty groups)"); continue; }
      const n = rename("addr", g.name, 79);
      GRP.push(`    edit ${fq(n)}`, `        set member ${fqs(mem.map((x) => x.f))}`, ...(g.exclude && g.exclude.length ? ["        set exclude enable", `        set exclude-member ${fqs(g.exclude.map((m) => (addr.get(m) || {}).f).filter(Boolean))}`] : []), ...(g.description ? [`        set comment ${fq(g.description.slice(0, 255))}`] : []), "    next");
      addr.set(g.name, { f: n });
      record(report, "addressGroups", g.name, mem.length === g.members.length ? (n === g.name ? C.EXACT : C.APPROX) : C.MANUAL, mem.length === g.members.length ? "" : `${g.members.length - mem.length} member(s) not converted`);
    }

    // ---------- services ----------
    const svc = new Map(); const SVC = [];
    const PREDEF = { "service-http": { tcp: [{ dst: "80" }, { dst: "8080" }] }, "service-https": { tcp: [{ dst: "443" }] } };
    const svcDefs = [...ctx.services];
    const wantSvc = new Set([...ctx.securityPolicies.flatMap((p) => p.services), ...ctx.serviceGroups.flatMap((g) => g.members), ...ctx.natPolicies.map((n) => n.service).filter(Boolean)]);
    for (const [k, v] of Object.entries(PREDEF)) if (wantSvc.has(k) && !svcDefs.find((s) => s.name === k)) svcDefs.push({ name: k, protocol: "ports", tcp: v.tcp, udp: [], sctp: [], predefined: true, description: "PAN-OS predefined service" });
    for (const s of svcDefs) {
      if (s.builtin && s.name === "ALL") { svc.set(s.name, { f: "ALL" }); continue; }
      const n = rename("svc", s.name, 79); const e = [`    edit ${fq(n)}`]; let conf = n === s.name ? C.EXACT : C.APPROX;
      const pr = (l) => l.map((p) => (p.src ? `${p.dst}:${p.src}` : p.dst)).join(" ");
      if (s.protocol === "ports") { e.push("        set protocol TCP/UDP/SCTP"); if (s.tcp.length) e.push(`        set tcp-portrange ${pr(s.tcp)}`); if (s.udp.length) e.push(`        set udp-portrange ${pr(s.udp)}`); if (s.sctp && s.sctp.length) e.push(`        set sctp-portrange ${pr(s.sctp)}`); }
      else if (s.protocol === "icmp") { e.push("        set protocol ICMP"); if (s.icmpType !== null && s.icmpType !== undefined) e.push(`        set icmptype ${s.icmpType}`); if (s.icmpCode !== null && s.icmpCode !== undefined) e.push(`        set icmpcode ${s.icmpCode}`); }
      else if (s.protocol === "ip") e.push("        set protocol IP", `        set protocol-number ${s.ipProtocol}`);
      else { svc.set(s.name, { bad: `service ${s.name} protocol ${s.raw || s.protocol} not convertible` }); record(report, "services", s.name, C.UNSUPPORTED, "protocol not convertible"); continue; }
      if (s.description) e.push(`        set comment ${fq(s.description.slice(0, 255))}`);
      e.push("    next"); SVC.push(...e); svc.set(s.name, { f: n });
      const notes = []; if (n !== s.name) notes.push(`renamed ${n}`); if (s.timeoutOverride) { notes.push("session timeout override not converted"); conf = C.APPROX; } if (s.predefined) notes.push("PAN-OS predefined service created as a custom service");
      if (!s.predefined || ctx.services.includes(s)) record(report, "services", s.name, conf, notes.join("; "));
    }
    const SG = [];
    for (const g of topo(ctx.serviceGroups)) {
      const mem = g.members.map((m) => svc.get(m)).filter((x) => x && x.f);
      if (!mem.length) { svc.set(g.name, { bad: `service group ${g.name} is empty after conversion` }); record(report, "serviceGroups", g.name, C.MANUAL, "empty after conversion"); continue; }
      const n = rename("svc", g.name, 79); SG.push(`    edit ${fq(n)}`, `        set member ${fqs(mem.map((x) => x.f))}`, "    next"); svc.set(g.name, { f: n });
      record(report, "serviceGroups", g.name, mem.length === g.members.length ? C.EXACT : C.MANUAL, mem.length === g.members.length ? "" : "some members not converted");
    }

    // ---------- schedules ----------
    const sched = new Map(); const SR = [], SO = [], SGR = [];
    for (const s of ctx.schedules) {
      if (s.builtin && s.name === "always") { sched.set(s.name, { f: "always" }); continue; }
      const n = rename("sched", s.name, 31);
      if (s.type === "recurring") {
        const days = s.days.length === 7 || !s.days.length ? ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"] : s.days;
        SR.push(`    edit ${fq(n)}`, `        set day ${days.join(" ")}`, `        set start ${fq(s.start)}`, `        set end ${fq(s.end)}`, "    next");
        sched.set(s.name, { f: n }); record(report, "schedules", s.name, n === s.name && !s.derived ? C.EXACT : C.APPROX, s.derived ? `one window of ${s.derived} (weekly schedule with several time windows)` : n !== s.name ? `renamed ${n}` : "");
      } else if (s.type === "onetime") {
        // CLI takes "hh:mm yyyy/mm/dd" as two bare tokens; quoted it fails with "incomplete command" (lab-tested 7.4.9)
        SO.push(`    edit ${fq(n)}`, `        set start ${s.start}`, `        set end ${s.end}`, "    next");
        sched.set(s.name, { f: n }); record(report, "schedules", s.name, n === s.name ? C.EXACT : C.APPROX, "");
      } else if (s.type === "group") {
        const mem = s.members.map((m) => sched.get(m)).filter((x) => x && x.f);
        if (mem.length) { SGR.push(`    edit ${fq(n)}`, `        set member ${fqs(mem.map((x) => x.f))}`, "    next"); sched.set(s.name, { f: n }); record(report, "schedules", s.name, s.vendorExt && s.vendorExt.panos && s.vendorExt.panos.splitWindows ? C.APPROX : C.EXACT, s.vendorExt && s.vendorExt.panos && s.vendorExt.panos.splitWindows ? "PAN-OS weekly windows -> one recurring schedule per window + schedule group" : ""); }
        else { sched.set(s.name, { bad: "schedule group is empty" }); record(report, "schedules", s.name, C.MANUAL, "empty"); }
      }
    }

    // ---------- NAT: canonical rules -> IP pools, VIPs, per-policy NAT ----------
    const natRules = ctx.natPolicies.filter((n) => n.kind === "rule");
    const POOL = [], VIP = [], VGRP = [];
    const pools = new Map(); const vipsFor = new Map(); // original destination address name -> [{vip, toZones, rule}]
    // FortiGate source: VIPs, VIP groups and IP pools are carried over natively (same object model); the policies keep
    // their own nat / ippool / poolname settings (see nativeNat below).
    const FGT = ir.source.vendor === "fortigate"; const nativePool = new Map();
    for (const n of ctx.natPolicies.filter((x) => x.kind !== "rule")) {
      if (!FGT) { record(report, "natPolicies", n.name, C.MANUAL, `FortiGate-native NAT object (${n.kind}) from a ${SRCL} source: rebuild by hand`); continue; }
      if (n.kind === "vip") {
        if (n.type !== "static-nat" || !n.extip || !n.mappedip.length) { record(report, "natPolicies", n.name, C.MANUAL, `VIP type ${n.type} is not carried over (static-nat only)`); continue; }
        const vn = rename("vip", n.name, 79); const notes = [];
        const xi = n.extintf && n.extintf !== "any" ? T(n.extintf) : null; if (n.extintf && n.extintf !== "any" && !isData(xi)) notes.push(`extintf ${n.extintf} is not mapped: any`);
        const e = [`    edit ${fq(vn)}`, ...(n.description ? [`        set comment ${fq(n.description.slice(0, 255))}`] : []), `        set extip ${n.extip}`, `        set mappedip ${fqs(n.mappedip)}`, `        set extintf ${isData(xi) ? fq(xi) : '"any"'}`];
        if (n.portforward) e.push("        set portforward enable", `        set protocol ${n.protocol || "tcp"}`, `        set extport ${n.extport}`, `        set mappedport ${n.mappedport || n.extport}`);
        if (n.natSourceVip) e.push("        set nat-source-vip enable");
        if (n.arpReply === false) e.push("        set arp-reply disable");
        if (n.srcFilter && n.srcFilter.length) e.push(`        set src-filter ${fqs(n.srcFilter)}`);
        e.push("    next"); VIP.push(...e);
        vipsFor.set(n.name, [{ vip: vn, postZone: null, rule: { name: n.name } }]);
        record(report, "natPolicies", n.name, vn === n.name && !notes.length ? C.EXACT : C.APPROX, notes.join("; "));
      } else if (n.kind === "vipgrp") {
        const mem = n.members.map((m) => (vipsFor.get(m) || [])[0]).filter(Boolean).map((x) => x.vip);
        if (!mem.length) { record(report, "natPolicies", n.name, C.MANUAL, "VIP group without convertible members"); continue; }
        const gn = rename("vipgrp", n.name, 79); const xi = n.interface && n.interface !== "any" ? T(n.interface) : null;
        VGRP.push(`    edit ${fq(gn)}`, `        set interface ${isData(xi) ? fq(xi) : '"any"'}`, `        set member ${fqs(mem)}`, "    next");
        vipsFor.set(n.name, [{ vip: gn, postZone: null, rule: { name: n.name } }]);
        record(report, "natPolicies", n.name, mem.length === n.members.length ? C.EXACT : C.APPROX, mem.length === n.members.length ? "" : "some members not converted");
      } else if (n.kind === "ippool") {
        const pn = rename("pool", n.name, 79);
        POOL.push(`    edit ${fq(pn)}`, `        set type ${n.type}`, `        set startip ${n.startip}`, `        set endip ${n.endip}`, ...(n.sourceStart ? [`        set source-startip ${n.sourceStart}`, `        set source-endip ${n.sourceEnd}`] : []), ...(n.arpReply === false ? ["        set arp-reply disable"] : []), ...(n.description ? [`        set comment ${fq(n.description.slice(0, 255))}`] : []), "    next");
        nativePool.set(n.name, pn); record(report, "natPolicies", n.name, C.EXACT, "");
      } else record(report, "natPolicies", n.name || n.kind, C.MANUAL, `FortiGate-native NAT (${n.kind}) is not carried over (central SNAT: rebuild by hand)`);
    }
    const nativeNat = (p) => {
      if (!FGT || !p.nat) return [];
      const pn = (p.poolnames || []).map((x) => nativePool.get(x)).filter(Boolean);
      return ["        set nat enable", ...(p.ippool && pn.length ? ["        set ippool enable", `        set poolname ${fqs(pn)}`] : [])];
    };
    const addrRange = (names) => A.expand(ctx, names, [ir.shared]);
    const zoneOfIp = (ipnum) => { const i = ctx.interfaces.find((x) => x.ip && (() => { const r = A.cidrRange(x.ip); return r && ipnum >= r[0] && ipnum <= r[1]; })()); if (!i) return null; const z = ctx.zones.find((zz) => zz.interfaces.includes(i.name)); return z ? z.name : i.name; };
    const svcPort = (name) => { const s = [...ctx.services, ...(PREDEF[name] ? [{ name, ...PREDEF[name], udp: [] }] : [])].find((x) => x.name === name); if (!s || s.protocol && s.protocol !== "ports") return null; const tcp = s.tcp || [], udp = s.udp || []; if (tcp.length + udp.length !== 1) return null; const p = (tcp[0] || udp[0]); return p.src ? null : { proto: tcp.length ? "tcp" : "udp", port: p.dst }; };
    natRules.forEach((r, k) => {
      const notes = []; let conf = C.EXACT; const bad = [];
      if (!r.enabled) notes.push("disabled in source");
      if (r.dnat || (r.snat && r.snat.type === "static" && r.snat.bidirectional)) {
        // destination NAT (or the inbound half of a bidirectional static NAT) -> VIP
        const inbound = !r.dnat;
        const extNames = inbound ? [r.snat.address] : r.destinations; const mapNames = inbound ? r.sources : [r.dnat.address];
        const ext = A.asSpan(addrRange(extNames)); const mapped = A.asSpan(addrRange(mapNames));
        if (!ext || !mapped) bad.push(`${inbound ? "static NAT" : "destination NAT"} needs a single host or range on both sides (got ${extNames.join(",")} -> ${mapNames.join(",")})`);
        if (r.dnat && r.dnat.dynamic) { bad.push(`dynamic destination NAT (${r.dnat.dynamic}) has no VIP equivalent`); }
        const vn = rename("vip", `${r.name}-vip`.slice(0, 79), 79);
        const e = [`    edit ${fq(vn)}`, `        set comment ${fq(`${SRCL} NAT rule ${r.name}`.slice(0, 255))}`];
        if (ext) e.push(`        set extip ${ext}`); if (mapped) e.push(`        set mappedip ${fq(mapped)}`);
        const fromIfs = ((inbound ? r.to : r.from) || []).filter((z) => z !== "any").flatMap((z) => (ctx.zones.find((zz) => zz.name === z) || { interfaces: [z] }).interfaces).map(T).filter(isData);
        e.push(`        set extintf ${fromIfs.length === 1 ? fq(fromIfs[0]) : '"any"'}`); if (fromIfs.length > 1) notes.push("several ingress interfaces: VIP extintf any");
        const sp = r.service && r.service !== "any" ? svcPort(r.service) : null;
        if (!inbound && r.dnat.port) { if (!sp) bad.push(`port translation needs a single-port service (got ${r.service})`); else { e.push("        set portforward enable", `        set protocol ${sp.proto}`, `        set extport ${sp.port}`, `        set mappedport ${r.dnat.port}`); notes.push(`port ${sp.port} -> ${r.dnat.port}: the policy service must allow the mapped port ${r.dnat.port}`); if (conf === C.EXACT) conf = C.APPROX; } }
        else if (!inbound && r.service && r.service !== "any") { if (sp) { e.push("        set portforward enable", `        set protocol ${sp.proto}`, `        set extport ${sp.port}`, `        set mappedport ${sp.port}`); } else { notes.push(`NAT service ${r.service} not applied to the VIP (the policy still filters)`); if (conf === C.EXACT) conf = C.APPROX; } }
        if (inbound) { e.push("        set nat-source-vip enable"); notes.push("bidirectional static NAT -> VIP with nat-source-vip"); }
        const srcR = r.sources && !inbound ? r.sources.filter((s) => s !== "any") : [];
        if (srcR.length) { const spans = srcR.map((s) => A.asSpan(addrRange([s]))); if (spans.every(Boolean)) e.push(`        set src-filter ${spans.map(fq).join(" ")}`); else { notes.push("NAT source restriction not applied (not a host/range)"); conf = C.APPROX; } }
        e.push("    next");
        if (!bad.length) {
          VIP.push(...e);
          const mappedR = addrRange(mapNames); const z = mappedR ? zoneOfIp(mappedR[0][0]) : null;
          for (const en of extNames) { if (!vipsFor.has(en)) vipsFor.set(en, []); vipsFor.get(en).push({ vip: vn, postZone: z, rule: r }); }
          record(report, "natPolicies", r.name, conf, [`-> VIP ${vn}`, ...notes].join("; "));
        } else record(report, "natPolicies", r.name, C.MANUAL, bad.join("; "));
        if (r.snat && !inbound) r.__alsoSnat = true;
        return;
      }
      if (r.snat && r.snat.type === "pool") {
        const span = A.asSpan(addrRange(r.snat.addresses));
        if (!span) { record(report, "natPolicies", r.name, C.MANUAL, `IP pool ${r.snat.addresses.join(",")} is not a single host/range`); r.__bad = true; return; }
        const [s, e] = span.split("-"); const pn = rename("pool", `${r.snat.addresses.join("_")}`.slice(0, 79), 79);
        if (!pools.has(pn)) { POOL.push(`    edit ${fq(pn)}`, `        set type ${r.snat.pat === false ? "one-to-one" : "overload"}`, `        set startip ${s}`, `        set endip ${e || s}`, `        set comment ${fq(`${SRCL} NAT rule ${r.name}`)}`, "    next"); pools.set(pn, true); }
        r.__pool = pn; r.__note = `IP pool ${pn}${r.snat.pat === false ? " (one-to-one: dynamic NAT without PAT approximated)" : ""}`; if (r.snat.pat === false) r.__approx = true;
      } else if (r.snat && r.snat.type === "static") {
        const span = A.asSpan(addrRange([r.snat.address]));
        if (!span) { record(report, "natPolicies", r.name, C.MANUAL, "static source NAT needs a single host"); r.__bad = true; return; }
        // FortiOS rejects a second pool with the same addresses: rules translating to the same host share one pool
        let pn = pools.get(`static:${span}`);
        if (!pn) { pn = rename("pool", `${r.name}-static`, 79); const [s, e] = span.split("-"); POOL.push(`    edit ${fq(pn)}`, "        set type one-to-one", `        set startip ${s}`, `        set endip ${e || s}`, "    next"); pools.set(`static:${span}`, pn); }
        r.__pool = pn; r.__note = `static source NAT -> one-to-one IP pool ${pn}`;
      } else if (r.snat && r.snat.type === "interface") r.__note = "interface source NAT -> policy NAT (egress interface address)";
      else if (!r.snat) r.__note = "no-NAT rule: exempts matching policies from later NAT rules";
    });

    // which NAT rule (first match, PAN-OS order) applies to a policy: returns {rule, full}
    const zoneSet = (list) => (!list || !list.length || list.includes("any") ? null : new Set(list));
    const zInter = (a, b) => { const A1 = zoneSet(a), B1 = zoneSet(b); if (!A1 || !B1) return true; return [...A1].some((x) => B1.has(x)); };
    const zCover = (a, b) => { const A1 = zoneSet(a), B1 = zoneSet(b); if (!A1) return true; if (!B1) return false; return [...B1].every((x) => A1.has(x)); };
    // PAN-OS evaluates NAT rules top-down per session; FortiOS NAT is one setting per policy. A NAT rule that matches a
    // strict subset of a policy becomes its own policy (placed first, FortiOS is first-match too), so behavior is kept.
    const natSegments = (p) => {
      const ps = addrRange(p.sources), pd = addrRange(p.destinations); const segs = [];
      for (const r of natRules) {
        if (!r.enabled || r.dnat || (r.snat && r.snat.type === "static" && r.snat.bidirectional)) continue;
        if (!zInter(r.from, p.fromInterfaces) || !zInter(r.to, p.toInterfaces)) continue;
        const rs = addrRange(r.sources), rd = addrRange(r.destinations);
        if (!rs || !rd || !ps || !pd) { if (r.sources.some((x) => p.sources.includes(x)) || A.isAny(rs)) { segs.push({ rule: r, final: true, partial: true }); return segs; } continue; }
        if (!A.overlaps(rs, ps) || !A.overlaps(rd, pd)) continue;
        const svcAny = r.service === "any" || !r.service;
        if (A.covers(rs, ps) && A.covers(rd, pd) && zCover(r.from, p.fromInterfaces) && zCover(r.to, p.toInterfaces) && svcAny) { segs.push({ rule: r, final: true }); return segs; }
        // per dimension take the narrower side; if neither side contains the other in some dimension, the overlap is not one rule
        const nar = (rc, pc, rv, pv) => (rc ? pv : pc ? rv : undefined);
        const seg = { sources: nar(A.covers(rs, ps), A.covers(ps, rs), r.sources, p.sources), destinations: nar(A.covers(rd, pd), A.covers(pd, rd), r.destinations, p.destinations),
          from: nar(zCover(r.from, p.fromInterfaces), zCover(p.fromInterfaces, r.from), r.from, p.fromInterfaces), to: nar(zCover(r.to, p.toInterfaces), zCover(p.toInterfaces, r.to), r.to, p.toInterfaces) };
        if (svcAny && Object.values(seg).every((v) => v !== undefined)) { segs.push({ rule: r, final: false, ...seg }); continue; }
        segs.push({ rule: r, final: true, partial: true }); return segs;
      }
      segs.push({ rule: null, final: true }); return segs;
    };

    // ---------- policies ----------
    const POL = []; const natUsed = new Set();
    const resolveA = (list, bad, p) => {
      if (!list.length || list.includes("any") || list.includes("all")) return ["all"];
      const outL = [];
      for (const n of list) {
        const hits = p ? vipHits(n, p) : [];
        {
          if (hits.length) { outL.push(...hits.map((x) => x.vip)); hits.forEach((x) => natUsed.add(x.rule.name)); p.__vip = true; continue; }
        }
        const r = addr.get(n); if (!r) { bad.push(`address ${n} is not defined`); continue; } if (r.bad) { bad.push(r.bad); continue; } outL.push(r.f);
      }
      return outL.length ? [...new Set(outL)] : ["all"];
    };
    // FortiOS rejects a dstaddr that mixes VIPs and plain addresses (lab, 7.4.9): such a policy is split in two
    const vipHits = (n, p) => (vipsFor.get(n) || []).filter((x) => !x.postZone || !p.toInterfaces.length || p.toInterfaces.includes("any") || p.toInterfaces.includes(x.postZone) || p.toInterfaces.some((z) => (ctx.zones.find((zz) => zz.name === z) || { interfaces: [] }).interfaces.includes(x.postZone)));
    const policies = ctx.securityPolicies.flatMap((p) => {
      if (p.destinations.includes("any") || p.destinations.includes("all")) return [p];
      const vd = p.destinations.filter((n) => vipHits(n, p).length), pd = p.destinations.filter((n) => !vipHits(n, p).length);
      if (!vd.length || !pd.length) return [p];
      return [{ ...p, destinations: pd, __split: "plain addresses (VIPs and addresses cannot share dstaddr)" }, { ...p, name: `${p.name || `policy-${p.id}`}-vip`, destinations: vd, __split: "VIP part (VIPs and addresses cannot share dstaddr)" }];
    });
    for (const p of policies) {
      const bad = [], notes = []; let conf = C.EXACT;
      if (p.__split) { notes.push(`split: ${p.__split}`); conf = C.APPROX; }
      const srcI = p.fromInterfaces.length ? [...new Set(p.fromInterfaces.flatMap((x) => ifRef(x, bad)).filter(Boolean))] : ["any"];
      const dstI = p.toInterfaces.length ? [...new Set(p.toInterfaces.flatMap((x) => ifRef(x, bad)).filter(Boolean))] : ["any"];
      const srcA = resolveA(p.sources, bad, null), dstA = resolveA(p.destinations, bad, p);
      // services / applications
      let services = [];
      const appDefault = p.services.includes("application-default");
      if (p.applications.length) {
        const unmapped = p.applications.filter((a) => !APP_SERVICES[a]);
        if (appDefault) { if (unmapped.length) bad.push(`applications without a port mapping: ${unmapped.join(",")}`); services.push(...p.applications.flatMap((a) => APP_SERVICES[a] || [])); notes.push(`App-ID ${p.applications.join(",")} -> port-based services ${[...new Set(services)].join(",") || "-"}`); conf = C.APPROX; }
        else { notes.push(`App-ID ${p.applications.join(",")} not enforced (rule matches its services by port); add an application control profile`); conf = C.APPROX; if (unmapped.length) bad.push(`applications ${unmapped.join(",")} need FortiGuard application control`); }
      } else if (appDefault) { services.push("ALL"); notes.push("application-default without applications -> ALL"); conf = C.APPROX; }
      for (const s of p.services.filter((x) => x !== "application-default")) { if (s === "any" || s === "ALL") { services.push("ALL"); continue; } const r = svc.get(s); if (!r) bad.push(`service ${s} is not defined`); else if (r.bad) bad.push(r.bad); else services.push(r.f); }
      services = [...new Set(services)]; if (!services.length) services = ["ALL"]; if (services.includes("ALL")) services = ["ALL"];
      if (p.users && p.users.length) bad.push(`user/group match (${p.users.join(",")}) needs FortiOS user groups / FSSO`);
      if (p.urlCategories && p.urlCategories.length) bad.push(`URL categories (${p.urlCategories.join(",")}) need a web filter profile`);
      if (p.hip) bad.push("HIP profile match has no FortiOS equivalent");
      if (p.serviceNegate) bad.push("service negate has no FortiOS equivalent");
      if (p.ruleTypeNote && p.ruleTypeNote !== "universal") { notes.push(`${p.ruleTypeNote} rule: FortiOS has no intrazone/interzone rule types (zones set explicitly)`); if (conf === C.EXACT) conf = C.APPROX; }
      let schedule = "always"; if (p.schedule && p.schedule !== "always") { const s = sched.get(p.schedule); if (!s) bad.push(`schedule ${p.schedule} not defined`); else if (s.bad) bad.push(s.bad); else schedule = s.f; }
      const action = p.action === "accept" ? "accept" : "deny";
      const baseName = fName(p.name || `policy-${p.id}`);
      const name = rename("pol", baseName, 35); if (name !== baseName) { notes.push(`name shortened/renamed to ${name}`); if (conf === C.EXACT) conf = C.APPROX; }
      const segs = action === "accept" ? natSegments(p) : [{ rule: null, final: true }];
      const profs = Object.entries(p.profiles || {}); if (profs.length && action === "accept") { notes.push(`security profiles not converted (${profs.map(([k, v]) => `${k}=${v}`).join(", ")}); attach FortiOS profiles`); if (conf === C.EXACT) conf = C.APPROX; }
      if (p.__vip) notes.push("destination is a VIP (pre-NAT address)");
      const natLines = (seg) => {
        const r = seg.rule; if (!r) return [];
        natUsed.add(r.name);
        if (!r.snat) return [];
        if (r.__bad) { bad.push(`NAT rule ${r.name} could not be converted`); return []; }
        return ["        set nat enable", ...(r.__pool ? ["        set ippool enable", `        set poolname ${fq(r.__pool)}`] : [])];
      };
      const subs = segs.filter((x) => !x.final); const fin = segs.find((x) => x.final);
      const bodies = [];
      subs.forEach((seg, k) => {
        const sb = []; const sI = [...new Set(seg.from.length ? seg.from.flatMap((x) => ifRef(x, sb)).filter(Boolean) : ["any"])], dI = [...new Set(seg.to.length ? seg.to.flatMap((x) => ifRef(x, sb)).filter(Boolean) : ["any"])];
        bodies.push({ name: rename("pol", `${baseName.slice(0, 28)}-nat${k + 1}`, 35), sI, dI, sA: resolveA(seg.sources, sb, null), dA: resolveA(seg.destinations, sb, p), nat: natLines(seg) });
        bad.push(...sb);
      });
      if (subs.length) notes.push(`split into ${subs.length + 1} FortiOS policies so each source NAT rule keeps its scope (${subs.map((x) => x.rule.name).join(", ")} first)`);
      if (fin.rule) { notes.push(fin.rule.snat ? `source NAT from rule ${fin.rule.name}` : `no-NAT rule ${fin.rule.name}`); if (fin.partial) { notes.push(`NAT rule ${fin.rule.name} overlaps only part of this policy: FortiOS applies it to all of it (split the policy if that matters)`); if (conf === C.EXACT) conf = C.APPROX; } }
      const finNat = natLines(fin); if (!finNat.length && action === "accept" && nativeNat(p).length) notes.push("policy NAT carried over");
      bodies.push({ name, sI: srcI, dI: dstI, sA: srcA, dA: dstA, nat: finNat.length ? finNat : action === "accept" ? nativeNat(p) : [] });
      const disabled = !p.enabled || bad.length > 0;
      const cmt = [bad.length ? `FCT-REVIEW: ${bad.join("; ")}` : "", `${SRCL} rule ${p.name || p.id}`, p.comment].filter(Boolean).join(" | ");
      for (const bd of bodies) {
        const e = ["    edit 0", `        set name ${fq(bd.name)}`, `        set srcintf ${fqs(bd.sI)}`, `        set dstintf ${fqs(bd.dI)}`, `        set srcaddr ${fqs(bd.sA)}`, `        set dstaddr ${fqs(bd.dA)}`];
        if (p.sourceNegate) e.push("        set srcaddr-negate enable"); if (p.destinationNegate) e.push("        set dstaddr-negate enable");
        e.push(`        set action ${action}`, `        set schedule ${fq(schedule)}`, `        set service ${fqs(services)}`);
        if (p.sourceAction && /^reset/.test(p.sourceAction)) e.push("        set send-deny-packet enable");
        e.push(`        set logtraffic ${p.log === "disable" ? "disable" : "all"}`); if (p.logStart && action === "accept") e.push("        set logtraffic-start enable");
        e.push(...bd.nat);
        if (disabled) e.push("        set status disable");
        e.push(`        set comments ${fq(cmt.slice(0, 1023))}`, "    next"); POL.push(...e);
      }
      if (p.sourceAction && /^reset/.test(p.sourceAction)) { notes.push(`${p.sourceAction} -> deny with send-deny-packet`); if (conf === C.EXACT) conf = C.APPROX; }
      if (bad.length) conf = C.MANUAL; if (!p.enabled) notes.push("disabled in source");
      record(report, "securityPolicies", p.id, conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }
    for (const r of natRules) {
      if (r.dnat || (r.snat && r.snat.type === "static" && r.snat.bidirectional)) { if (r.__alsoSnat) report.notes.push({ severity: "warning", section: "natPolicies", context: ctx.name, ref: r.name, message: "rule translates source and destination: the source part needs manual review" }); continue; }
      if (r.__bad) continue;
      record(report, "natPolicies", r.name, natUsed.has(r.name) ? (r.__approx ? C.APPROX : C.EXACT) : C.MANUAL, [r.__note, natUsed.has(r.name) ? "" : "no security policy matches it: not applied"].filter(Boolean).join("; "));
    }

    // ---------- objects block order ----------
    if (ADDR.length) V.push("config firewall address", ...ADDR, "end");
    if (GRP.length) V.push("config firewall addrgrp", ...GRP, "end");
    if (SVC.length) V.push("config firewall service custom", ...SVC, "end");
    if (SG.length) V.push("config firewall service group", ...SG, "end");
    if (SR.length) V.push("config firewall schedule recurring", ...SR, "end");
    if (SO.length) V.push("config firewall schedule onetime", ...SO, "end");
    if (SGR.length) V.push("config firewall schedule group", ...SGR, "end");
    if (POOL.length) V.push("config firewall ippool", ...POOL, "end");
    if (VIP.length) V.push("config firewall vip", ...VIP, "end");
    if (VGRP.length) V.push("config firewall vipgrp", ...VGRP, "end");

    // ---------- VPN (before routes/policies that reference tunnel interfaces) ----------
    emitVpn(ctx, ci, V, Z, zoneBlock);
    // ---------- routing ----------
    emitRouting(ctx, ci, V);
    if (POL.length) V.push("config firewall policy", ...POL, "end");
    for (const u of ctx.users) record(report, "users", u.name, C.MANUAL, "users and groups: recreate in User & Authentication (passwords are never migrated)");
    for (const a of ctx.applications) record(report, "applications", a.name, C.MANUAL, `PAN-OS application ${a.kind}: build an application control profile / custom signature`);
    for (const pr of ctx.profiles) record(report, "profiles", pr.name, C.MANUAL, `PAN-OS ${pr.kind} profile: rebuild as a FortiOS security profile`);
    for (const d of ctx.dynamicRouting.filter((x) => x.kind !== "bgp")) record(report, "dynamicRouting", d.name, C.MANUAL, `${d.kind}: not converted`);
  }

  function emitVpn(ctx, ci, V, Z, zoneBlock) {
    const P1 = [], P2 = [], TI = [];
    const p2Used = new Set(); // phase2-interface names allow 35 chars and must be unique (ASA crypto map entries share a stem)
    const p2Name = (raw) => { const b = ifClean(raw).slice(0, 35); let n = b, k = 1; while (p2Used.has(n)) n = `${b.slice(0, 35 - String(++k).length - 1)}-${k}`; p2Used.add(n); return n; };
    for (const g of ctx.vpn.filter((v) => v.kind === "ike-gateway")) {
      const n = tunnelName(g.name); const notes = []; let conf = C.EXACT; const bad = [];
      if (n !== g.name) { notes.push(`name ${g.name} -> ${n} (15-character limit)`); conf = C.APPROX; }
      const eg = g.interface ? T(g.interface) : null; if (!isData(eg)) bad.push(`local interface ${g.interface || "-"} is not mapped`);
      const props = g.proposals.filter((x) => !/^unsupported:/.test(x)).map((x) => { const [e, h] = x.split("-"); return /gcm/.test(e) ? `${PROTO[e]}-prf${h || "sha256"}` : `${PROTO[e] || e}-${h}`; });
      if (g.proposals.some((x) => /^unsupported:/.test(x))) { notes.push(`cipher ${g.proposals.filter((x) => /^unsupported:/.test(x)).join(",")} not supported`); conf = C.APPROX; }
      if (!props.length) bad.push("no usable IKE proposals");
      // strong-crypto (enabled on the lab 61E, FortiOS 7.4.9) limits phase1 to aes256-sha256/384/512 and phase2 to those plus aes256gcm
      const STRONG = /^(aes256-sha(256|384|512)|aes256gcm(-prfsha(256|384|512))?|chacha20poly1305(-prfsha(256|384|512))?)$/;
      const weak = [...props, ...ctx.vpn.filter((v) => v.kind === "ipsec-tunnel" && v.phase1 === g.name).flatMap((t) => t.proposals.filter((x) => !/^unsupported:/.test(x)).map((x) => { const [en, h] = x.split("-"); return /gcm/.test(en) ? PROTO[en] : `${PROTO[en] || en}-${h}`; }))].filter((x) => !STRONG.test(x));
      if (weak.length) { notes.push(`proposal ${[...new Set(weak)].join(",")} is rejected while strong-crypto is enabled (lab, 7.4.9: phase1 aes256-sha256/384/512 only); agree a stronger proposal with the peer or disable strong-crypto`); conf = C.APPROX; }
      const e = [`    edit ${fq(n)}`, `        set interface ${fq(eg || "unmapped")}`, `        set ike-version ${g.ikeVersion === "1" ? 1 : 2}`];
      if (g.ikeVersionRaw === "ikev2-preferred") { notes.push("ikev2-preferred -> IKEv2 only"); conf = C.APPROX; }
      if (g.type === "dynamic") e.push("        set type dynamic"); else e.push(`        set remote-gw ${g.remoteGw}`);
      e.push("        set peertype any", "        set net-device disable", `        set proposal ${props.join(" ")}`, `        set dhgrp ${g.dhGroups.join(" ")}`, `        set keylife ${g.lifetime}`);
      if (g.ikeVersion === "1" && g.mode === "aggressive") e.push("        set mode aggressive");
      if (g.localIp) e.push(`        set local-gw ${g.localIp.split("/")[0]}`);
      if (g.localId) e.push(`        set localid ${fq(g.localId)}`); if (g.peerId) { e.push(`        set peerid ${fq(g.peerId)}`); }
      e.push(`        set nattraversal ${g.natTraversal === "disable" ? "disable" : "enable"}`, `        set dpd ${g.dpd === "on-idle" ? "on-idle" : "on-demand"}`);
      if (g.authmethod === "signature") { bad.push("certificate authentication: import the certificate and set authmethod signature"); }
      else e.push(`        set psksecret ${fq(`<<SET-PSK:${n}>>`)}`);
      if (g.passive) notes.push("PAN-OS passive mode: FortiOS has no exact equivalent (responder-only needs auto-negotiate disable on phase2)");
      e.push("    next"); P1.push(...e);
      guide.push(`IPsec ${n}: replace <<SET-PSK:${n}>> with the pre-shared key (it is never copied from the source).`);
      const p2s = ctx.vpn.filter((v) => v.kind === "ipsec-tunnel" && v.phase1 === g.name);
      for (const t of p2s) {
        const tn = p2Name(t.name); const tp = t.proposals.filter((x) => !/^unsupported:/.test(x)).map((x) => { const [en, h] = x.split("-"); return /gcm/.test(en) ? PROTO[en] : `${PROTO[en] || en}-${h}`; });
        const sel = (v) => (typeof v === "string" ? (v.includes("-") ? null : cidrParts(v.includes("/") ? v : `${v}/32`).join(" ")) : null);
        const p2 = [`    edit ${fq(tn)}`, `        set phase1name ${fq(n)}`, `        set proposal ${tp.join(" ") || "aes256-sha256"}`, `        set pfs ${t.pfs ? "enable" : "disable"}`];
        if (t.pfs && t.dhGroups.length) p2.push(`        set dhgrp ${t.dhGroups.join(" ")}`);
        p2.push(`        set keylifeseconds ${t.lifetime}`, "        set auto-negotiate enable");
        const ls = sel(t.local), rs = sel(t.remote);
        if (ls && ls !== "0.0.0.0 0.0.0.0") p2.push(`        set src-subnet ${ls}`); if (rs && rs !== "0.0.0.0 0.0.0.0") p2.push(`        set dst-subnet ${rs}`);
        p2.push("    next"); P2.push(...p2);
        record(report, "vpn", t.name, ls === null || rs === null ? C.MANUAL : tn !== t.name ? C.APPROX : C.EXACT, [`-> phase2 ${tn}`, ls === null || rs === null ? "selector is a range or object: set it manually" : "", t.protocol ? "protocol-restricted proxy ID: set protocol on phase2" : ""].filter(Boolean).join("; "));
      }
      const ti = ctx.interfaces.find((i) => i.name === g.tunnelInterface);
      if (ti && ti.ip) {
        const [ip, p] = ti.ip.split("/"); const pl = Number(p || 32); const r = A.cidrRange(ti.ip); const me = A.ip2n(ip);
        const peer = pl === 30 ? (me === r[0] + 1 ? r[0] + 2 : r[0] + 1) : pl === 31 ? (me === r[0] ? r[1] : r[0]) : null;
        TI.push(`    edit ${fq(n)}`, `        set vdom ${fq(vdomOf(ci))}`, `        set ip ${ip} 255.255.255.255`, ...(peer !== null ? [`        set remote-ip ${A.n2ip(peer)} ${A.prefixToMask(pl)}`] : []), ...(ti.allowaccess.length ? [`        set allowaccess ${[...new Set(ti.allowaccess.map((a) => MGMT[a]).filter(Boolean))].join(" ")}`] : []), "    next");
        record(report, "interfaces", ti.name, peer !== null ? C.EXACT : C.APPROX, `-> ${n} (phase1 interface)${peer === null ? "; remote-ip not derived (not a /30 or /31): set it if routing needs it" : ""}`);
      }
      if (bad.length) { conf = C.MANUAL; notes.unshift(`needs: ${bad.join("; ")}`); }
      record(report, "vpn", g.name, conf, notes.join("; "));
    }
    for (const ti of tunnelIfs[ci].filter((i) => !ctx.vpn.some((g) => g.kind === "ike-gateway" && g.tunnelInterface === i.name))) record(report, "interfaces", ti.name, C.MANUAL, "tunnel interface without an IKE gateway");
    for (const ti of tunnelIfs[ci].filter((i) => ctx.vpn.some((g) => g.kind === "ike-gateway" && g.tunnelInterface === i.name) && !i.ip)) record(report, "interfaces", ti.name, C.EXACT, "phase1 interface (no tunnel IP)");
    for (const x of ctx.vpn.filter((v) => v.kind === "unsupported")) record(report, "vpn", x.name, C.MANUAL, x.reason);
    for (const x of ctx.vpn.filter((v) => v.kind === "ipsec-tunnel" && !ctx.vpn.find((g) => g.kind === "ike-gateway" && g.name === v.phase1))) record(report, "vpn", x.name, C.MANUAL, `phase1 ${x.phase1} not found`);
    if (P1.length) V.push("config vpn ipsec phase1-interface", ...P1, "end");
    if (P2.length) V.push("config vpn ipsec phase2-interface", ...P2, "end");
    if (TI.length) (multi ? out.global : V).push("config system interface", ...TI, "end");
    const later = Z.filter((z) => z.later.length).map((z) => ({ ...z, now: [...z.now, ...z.later] }));
    if (later.length) V.push(...zoneBlock(later, "now"));
  }

  function emitRouting(ctx, ci, V) {
    const R = []; 
    const vrIdx = new Map(ctx.virtualRouters.map((v, k) => [v.name, k]));
    for (const r of ctx.routes) {
      const notes = []; let conf = C.EXACT;
      if (r.unsupported) { record(report, "routes", r.name, C.MANUAL, r.unsupported); continue; }
      if (r.nextVr) { record(report, "routes", r.name, C.MANUAL, `next-hop virtual router ${r.nextVr}: build inter-VRF leaking manually`); continue; }
      if (!r.enabled) notes.push("disabled in source");
      let dev = r.interface ? T(r.interface) : null;
      if (!dev && r.gateway) { const hit = ctx.interfaces.find((i) => i.ip && (() => { const c = A.cidrRange(i.ip); const g = A.ip2n(r.gateway); return c && g !== null && g >= c[0] && g <= c[1]; })()); if (hit) { dev = T(hit.name); notes.push(`device ${dev} derived from the next-hop subnet`); } }
      if (!r.blackhole && !isData(dev)) { record(report, "routes", r.name, C.MANUAL, `egress interface ${r.interface || "(none)"} is not mapped / could not be derived`); continue; }
      let dsts = [r.destination];
      if (r.dstaddr) { const rr = A.expand(ctx, [r.dstaddr], [ir.shared]); if (!rr) { record(report, "routes", r.name, C.MANUAL, `named destination ${r.dstaddr} could not be resolved`); continue; } dsts = rr.flatMap(([s, e]) => rangeCidrs(s, e)); notes.push(`named destination ${r.dstaddr} -> ${dsts.length} prefix(es)`); conf = C.APPROX; }
      for (const d of dsts) {
        const e = ["    edit 0", `        set dst ${cidrParts(d).join(" ")}`];
        if (r.blackhole) e.push("        set blackhole enable"); else { if (r.gateway && r.gateway !== "0.0.0.0") e.push(`        set gateway ${r.gateway}`); e.push(`        set device ${fq(dev)}`); }
        e.push(`        set distance ${Math.min(255, Math.max(1, r.distance || 10))}`);
        if (r.priority) e.push(`        set priority ${r.priority}`);
        if (!r.enabled) e.push("        set status disable");
        if (r.vr && vrIdx.get(r.vr) > 0) { e.push(`        set vrf ${vrIdx.get(r.vr)}`); notes.push(`virtual router ${r.vr} -> vrf ${vrIdx.get(r.vr)}`); conf = C.APPROX; }
        e.push(`        set comment ${fq(`${ir.source.vendor} route ${r.name}`.slice(0, 255))}`, "    next"); R.push(...e);
      }
      record(report, "routes", r.name, conf, notes.join("; "));
    }
    if (R.length) V.push("config router static", ...R, "end");
    for (const b of ctx.dynamicRouting.filter((x) => x.kind === "bgp")) {
      const notes = []; let conf = C.EXACT;
      const e = ["config router bgp", `    set as ${b.as}`]; if (b.routerId) e.push(`    set router-id ${b.routerId}`);
      e.push("    config neighbor");
      for (const n of b.neighbors) {
        e.push(`        edit ${fq(n.ip)}`, `            set remote-as ${n.remoteAs}`);
        if (n.updateSource) { const t = T(n.updateSource); if (isData(t)) e.push(`            set update-source ${fq(t)}`); else notes.push(`update-source ${n.updateSource} not mapped`); }
        if (n.multihop) e.push("            set ebgp-enforce-multihop enable", ...(n.ttl ? [`            set ebgp-multihop-ttl ${n.ttl}`] : []));
        if (n.password) { notes.push(`neighbor ${n.ip}: authentication key is not migrated`); conf = C.APPROX; }
        if (n.shutdown) e.push("            set shutdown enable");
        if (n.description) e.push(`            set description ${fq(n.description.slice(0, 63))}`);
        e.push("        next");
      }
      e.push("    end");
      if (b.networks.length) e.push("    config network", ...b.networks.flatMap((x, k) => ["        edit 0", `            set prefix ${cidrParts(x).join(" ")}`, "        next"]), "    end");
      for (const rd of b.redistribute) { if (["connected", "static", "ospf", "rip"].includes(rd.source)) e.push(`    config redistribute ${fq(rd.source)}`, "        set status enable", "    end"); else { notes.push(`redistribution ${rd.source} not converted`); conf = C.APPROX; } }
      e.push("end"); V.push(...e);
      if (b.vr && vrIdx.get(b.vr) > 0) { notes.push("BGP in a non-default virtual router: FortiOS BGP runs in VRF 0 only for this output"); conf = C.MANUAL; }
      record(report, "dynamicRouting", b.name, conf, notes.join("; "));
    }
  }
}

// start..end -> minimal CIDR list
function rangeCidrs(s, e) {
  const out = []; let cur = s;
  while (cur <= e && out.length < 256) { let size = 32; while (size > 0) { const blk = 2 ** (32 - (size - 1)); if (cur % blk !== 0 || cur + blk - 1 > e) break; size--; } out.push(`${A.n2ip(cur)}/${size}`); cur += 2 ** (32 - size); }
  return out;
}
// groups referencing groups: emit members first
function topo(groups) {
  const byName = new Map(groups.map((g) => [g.name, g])); const done = new Set(); const outL = [];
  const visit = (g, depth = 0) => { if (done.has(g.name) || depth > 20) return; done.add(g.name); for (const m of g.members || []) if (byName.has(m)) visit(byName.get(m), depth + 1); outL.push(g); };
  for (const g of groups) visit(g);
  return outL;
}
