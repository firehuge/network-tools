// IR -> PAN-OS set commands, for a standalone firewall and/or Panorama (template + device group).
// Rules: every IR item is record()ed exactly once; anything that would widen or silently change
// security behavior is emitted DISABLED with an "FCT-REVIEW:" description and flagged manual.
// See docs/FORTIGATE-PANOS.md for the mapping table.
import { record, newReport } from "../core/report.js";
import { CONFIDENCE } from "../core/ir.js";
import { makeNamer } from "../core/names.js";
import { TARGET_LIMITS, VENDOR_LABEL } from "../core/limits.js";

export const id = "panos";
export const label = "Palo Alto Networks PAN-OS / Panorama (set commands)";

const C = CONFIDENCE;
export const q = (s) => { s = String(s); return s === "" || /[\s"';|<>&{}\[\]]/.test(s) ? `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : s; };
const val = (v) => (Array.isArray(v) ? (v.length ? `[ ${v.map(q).join(" ")} ]` : "[ ]") : q(v));
export function panName(n) {
  let s = String(n).replace(/[^A-Za-z0-9._ -]/g, "_").replace(/\s+/g, " ").trim();
  if (!/^[A-Za-z0-9]/.test(s)) s = "o" + s;
  return s;
}
const ipOnly = (c) => String(c).split("/")[0];
const prefixOf = (mask) => { if (/^\d+$/.test(mask)) return Number(mask); const b = mask.split(".").map((o) => Number(o).toString(2).padStart(8, "0")).join(""); return /^1*0*$/.test(b) ? (b.indexOf("0") < 0 ? 32 : b.indexOf("0")) : null; };
const ip2n = (ip) => ip.split(".").reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
const inCidr = (ip, cidr) => { const [n, p] = cidr.split("/"); const m = Number(p) === 0 ? 0 : (~0 << (32 - Number(p))) >>> 0; return ((ip2n(ip) & m) >>> 0) === ((ip2n(n) & m) >>> 0); };
// FortiGate tunnel interfaces carry ip x/32 plus remote-ip "y mask"; PAN-OS wants the tunnel subnet on the interface.
const tunnelCidr = (i) => { if (i.kind === "tunnel" && i.ip && i.ip.endsWith("/32") && i.remoteIp) { const rm = String(i.remoteIp).split(" ")[1]; const p = rm ? prefixOf(rm) : null; if (p && p < 32) return `${ipOnly(i.ip)}/${p}`; } return i.ip; };

// ---------- crypto maps (from IPsec Tunnel Maker, lab-proven PAN<->FortiGate) ----------
const ENC = { des: "des", "3des": "3des", aes128: "aes-128-cbc", aes192: "aes-192-cbc", aes256: "aes-256-cbc", aes128gcm: "aes-128-gcm", aes256gcm: "aes-256-gcm" };
const HASH = { md5: "md5", sha1: "sha1", sha256: "sha256", sha384: "sha384", sha512: "sha512" };
// IPv4 range "a-b" -> exact list of CIDRs (null when not IPv4)
const ip2nStrict = (ip) => { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip || ""); return m ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4] : null; };
const n2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
export function rangeToCidrs(range) {
  const [a, b] = String(range).split("-").map(ip2nStrict); if (a === null || b === null || b < a) return null;
  const out = []; let cur = a;
  while (cur <= b) { let size = 32; while (size > 0) { const blk = 2 ** (32 - (size - 1)); if (cur % blk !== 0 || cur + blk - 1 > b) break; size--; } out.push(`${n2ip(cur)}/${size}`); cur += 2 ** (32 - size); if (out.length > 64) return null; }
  return out;
}
// Resolve a FortiOS address or address-group name to exact IPv4 subnets (null if anything is not a plain subnet/range).
export function resolveSubnets(ctx, name, depth = 0) {
  if (depth > 8) return null;
  const a = ctx.addresses.find((x) => x.name === name);
  if (a) return a.type === "ip-netmask" ? [a.value] : a.type === "ip-range" ? rangeToCidrs(a.value) : null;
  const g = ctx.addressGroups.find((x) => x.name === name);
  if (!g || (g.exclude && g.exclude.length)) return null;
  const out = []; for (const m of g.members) { const r = resolveSubnets(ctx, m, depth + 1); if (!r) return null; out.push(...r); }
  return [...new Set(out)];
}

function splitProposal(p) { // "aes256-sha256" | "aes256gcm-prfsha384" | "aes128gcm"
  const [e, h] = p.split("-"); return { enc: ENC[e] || null, hash: h ? HASH[h.replace(/^prf/, "")] || null : null, gcm: /gcm/.test(e), raw: p };
}
const life = (sec) => (sec % 3600 === 0 ? ["hours", sec / 3600] : sec % 60 === 0 ? ["minutes", sec / 60] : ["seconds", sec]);
const IP_PROTO_APPS = { 1: "icmp", 2: "igmp", 4: "ip-in-ip", 47: "gre", 50: "ipsec-esp", 51: "ipsec-ah", 89: "ospf", 103: "pim", 112: "vrrp" };

// ---------- interface plan ----------
// rows: { ctx, name, kind, ip, zone, used, target, note }. opts.interfaceMap { src: target | "skip" | "MGT" }, opts.targetPorts [..]
export function planInterfaces(ir, opts = {}) {
  const map = opts.interfaceMap || {};
  const ports = (opts.targetPorts && opts.targetPorts.length ? opts.targetPorts : Array.from({ length: 24 }, (_, i) => `ethernet1/${i + 1}`)).slice();
  const usedTargets = new Set(Object.values(map));
  const free = () => { const i = ports.findIndex((p) => !usedTargets.has(p)); if (i < 0) return null; usedTargets.add(ports[i]); return ports[i]; };
  const rows = []; const byName = {};
  let ae = 0, lo = 0, tu = 0;
  for (const ctx of ir.contexts) {
    const refs = new Set();
    for (const z of ctx.zones) z.interfaces.forEach((i) => refs.add(i));
    for (const p of ctx.securityPolicies) [...p.fromInterfaces, ...p.toInterfaces].forEach((i) => refs.add(i));
    for (const r of ctx.routes) if (r.interface) refs.add(r.interface);
    for (const v of ctx.vpn) if (v.interface) refs.add(v.interface);
    for (const n of ctx.natPolicies) if (n.extintf) refs.add(n.extintf);
    for (const d of ctx.system) if (d.interface) refs.add(d.interface);
    for (const i of ctx.interfaces) { if (i.parent) refs.add(i.parent); i.members.forEach((m) => refs.add(m)); }
    const zoneOf = (n) => (ctx.zones.find((z) => z.interfaces.includes(n)) || {}).name || null;
    const add = (row) => { rows.push(row); byName[row.name] = row; };
    const ifs = [...ctx.interfaces];
    // FortiOS names the tunnel interface after phase1; other sources name it (tunnelInterface)
    for (const v of ctx.vpn.filter((x) => x.kind === "ike-gateway")) if (!ifs.find((i) => i.name === v.name || (v.tunnelInterface && i.name === v.tunnelInterface))) ifs.push({ name: v.name, kind: "tunnel", ip: null, secondary: [], allowaccess: [], members: [], synthetic: true });
    const order = (k) => ({ physical: 0, switch: 0, redundant: 1, aggregate: 1, vlan: 2, loopback: 3, tunnel: 4 }[k] ?? 5);
    for (const i of ifs.sort((a, b) => order(a.kind) - order(b.kind))) {
      const used = !!(i.ip || refs.has(i.name) || i.mode === "dhcp" || i.mode === "pppoe");
      const row = { ctx: ctx.name, name: i.name, kind: i.kind, ip: i.ip, zone: zoneOf(i.name), used, target: null, note: "", src: i };
      if (map[i.name]) row.target = map[i.name];
      else if (/^(mgmt\d?|management)$/i.test(i.name)) { row.target = "MGT"; row.note = "dedicated management port -> PAN-OS MGT"; }
      else if (i.kind === "physical" || i.kind === "switch") {
        const memberOf = ctx.interfaces.find((a) => (a.kind === "aggregate" || a.kind === "redundant") && a.members.includes(i.name));
        if (!used && !memberOf) { row.target = "skip"; row.note = "not used in source config"; }
        else { row.target = free() || "skip"; if (row.target === "skip") row.note = "no free target port: map it manually"; }
        if (i.kind === "switch") row.note = "FortiGate hardware switch -> one routed PAN-OS port (other switch members are not migrated)";
      } else if ((i.kind === "aggregate" || i.kind === "redundant") && !(i.members || []).length) { row.target = "skip"; row.note = "aggregate with no member ports (e.g. FortiLink): not converted"; }
      else if (i.kind === "aggregate" || i.kind === "redundant") { row.target = `ae${++ae}`; if (i.kind === "redundant") row.note = "redundant interface -> LACP aggregate (behavior differs; confirm with switch side)"; }
      else if (i.kind === "vlan") row.target = null;
      else if (i.kind === "loopback") row.target = `loopback.${++lo}`;
      else if (i.kind === "tunnel") row.target = `tunnel.${++tu}`;
      else { row.target = "skip"; row.note = `interface type ${i.kind} has no PAN-OS equivalent`; }
      add(row);
    }
    for (const row of rows.filter((r) => r.ctx === ctx.name && r.kind === "vlan" && !r.target)) {
      const p = byName[row.src.parent];
      const tag = row.src.vlanId; // a subinterface without a VLAN tag cannot become a layer3 unit (unit 0 is invalid on PAN-OS, Panorama lab)
      row.target = p && p.target && !["skip", "MGT"].includes(p.target) && tag ? `${p.target}.${tag}` : "skip";
      if (row.target === "skip") row.note = tag ? `parent ${row.src.parent} is not mapped` : "subinterface has no VLAN tag: map it by hand";
    }
  }
  return { rows, byName };
}

// ---------- main ----------
export function emit(ir, opts = {}) {
  const report = newReport(`${ir.source.vendor}->panos`, TARGET_LIMITS.panos); const guide = [];
  const SRC = ir.source.vendor; const SRCL = VENDOR_LABEL[SRC] || SRC;
  const NATIVE = SRC === "panos"; // App-IDs, User-ID names and URL categories are already PAN-OS vocabulary
  const mode = opts.mode || "firewall"; // firewall | panorama | both
  const tpl = opts.template || "FCT-TPL"; const dgBase = opts.deviceGroup || "FCT-DG";
  const multi = ir.contexts.length > 1;
  const vsysId = (i) => (opts.vsysMap && opts.vsysMap[ir.contexts[i].name]) || `vsys${i + 1}`;
  // device-group names are at most 31 characters (Panorama lab): the base is shortened so the context suffix stays readable
  const dgName = (i) => { const c = ir.contexts[i].name; return (multi ? `${dgBase.slice(0, Math.max(1, 30 - c.length))}-${c}` : dgBase).slice(0, 31); };
  const ops = [];
  const put = (scope, ci, path, value) => ops.push({ scope, ci, path, value });
  const namer = makeNamer({ clean: panName, reserved: ["any", "application-default", "service-http", "service-https", "default"] });
  // IKE gateways, crypto profiles, IPsec tunnels and proxy IDs reject spaces (lab-verified on PAN-OS 11.x)
  const netNamer = makeNamer({ clean: (n) => panName(n).replace(/[^A-Za-z0-9._-]/g, "_").replace(/^[^A-Za-z0-9]+/, "") || "fct" });
  const plan = planInterfaces(ir, opts);
  const T = (n) => (plan.byName[n] ? plan.byName[n].target : null);
  const isData = (t) => t && t !== "skip" && t !== "MGT";
  const mgmtProfiles = new Map();
  const MGMT_MAP = { ping: "ping", https: "https", http: "http", ssh: "ssh", telnet: "telnet", snmp: "snmp" };
  function mgmtProfile(list) {
    const keys = [...new Set(list.map((a) => MGMT_MAP[a]).filter(Boolean))].sort();
    if (!keys.length) return null;
    const n = `FCT-MGMT-${keys.join("-")}`.slice(0, 31);
    if (!mgmtProfiles.has(n)) { mgmtProfiles.set(n, keys); for (const k of keys) put("net", 0, ["profiles", "interface-management-profile", n, k], "yes"); }
    return n;
  }
  const ctxState = ir.contexts.map(() => ({}));
  ir.contexts.forEach((ctx, ci) => emitNetwork(ctx, ci));
  ir.contexts.forEach((ctx, ci) => emitObjectsAndPolicy(ctx, ci));
  ir.contexts.forEach((ctx, ci) => { emitRouting(ctx, ci); emitVpn(ctx, ci); for (const u of ctx.users) record(report, "users", u.name, C.MANUAL, u.kind === "local-user" ? "local user: passwords are not migrated; recreate in Device > Local User Database or use your IdP" : "user group: map to a PAN-OS User-ID group (rules using it are disabled for review)"); emitSystem(ctx, ci); });
  emitSystem(ir.shared, 0);

  function zoneFor(ci, ifname) {
    const ctx = ir.contexts[ci]; const z = ctx.zones.find((x) => x.interfaces.includes(ifname));
    return namer(`zone:${ci}`, z ? z.name : ifname, 31);
  }

  function emitNetwork(ctx, ci) {
    const st = ctxState[ci];
    st.vrName = multi ? `vr-${ctx.name}`.slice(0, 31) : (opts.virtualRouter || "default");
    if (multi) put("vsys", ci, ["display-name"], ctx.name);
    const vrIfaces = []; const zoneMembers = new Map();
    const addZoneMember = (ifname, t) => { const z = zoneFor(ci, ifname); if (!zoneMembers.has(z)) zoneMembers.set(z, []); zoneMembers.get(z).push(t); };
    for (const i of ctx.interfaces) {
      const row = plan.byName[i.name]; const t = row && row.target; const ref = i.name;
      if (!isData(t)) {
        if (t === "MGT") { record(report, "interfaces", ref, C.MANUAL, "management interface: set the MGT IP manually"); guide.push(`Management: source interface ${i.name}${i.ip ? ` (${i.ip})` : ""} maps to the PAN-OS MGT port. Set it under Device > Setup > Management from the console so you don't lock yourself out.`); }
        else if (row && !row.used) record(report, "interfaces", ref, C.APPROX, "unused in source: not emitted");
        else record(report, "interfaces", ref, C.MANUAL, row ? row.note || "not mapped to a target port" : "not mapped");
        continue;
      }
      let base; let conf = C.EXACT; const notes = [];
      const aggOf = ctx.interfaces.find((a) => (a.kind === "aggregate" || a.kind === "redundant") && a.members.includes(i.name));
      if (aggOf) { record(report, "interfaces", ref, C.EXACT, `-> ${t} (member of ${T(aggOf.name)})`); continue; }
      const vlanParentOnly = (i.kind === "physical" || i.kind === "aggregate") && !i.ip && i.mode !== "dhcp" && ctx.interfaces.some((v) => v.kind === "vlan" && v.parent === i.name)
        && !ctx.zones.some((z) => z.interfaces.includes(i.name)) && !ctx.securityPolicies.some((p) => p.fromInterfaces.includes(i.name) || p.toInterfaces.includes(i.name));
      if (vlanParentOnly && i.kind === "physical") { put("net", ci, ["interface", "ethernet", t, "layer3"], undefined); record(report, "interfaces", ref, C.EXACT, `-> ${t} (VLAN parent, no IP)`); continue; }
      if (i.kind === "vlan") {
        const parent = T(i.parent); const kind = /^ae/.test(parent) ? "aggregate-ethernet" : "ethernet";
        base = ["interface", kind, parent, "layer3", "units", t]; put("net", ci, [...base, "tag"], String(i.vlanId));
      } else if (i.kind === "aggregate" || i.kind === "redundant") {
        base = ["interface", "aggregate-ethernet", t, "layer3"];
        if (i.kind === "aggregate") { put("net", ci, [...base, "lacp", "enable"], "yes"); put("net", ci, [...base, "lacp", "mode"], "active"); }
        for (const m of i.members) { const mt = T(m); if (isData(mt)) put("net", ci, ["interface", "ethernet", mt, "aggregate-group"], t); else notes.push(`member ${m} not mapped`); }
        if (i.kind === "redundant") { conf = C.APPROX; notes.push(row.note); }
      } else if (i.kind === "loopback") base = ["interface", "loopback", "units", t];
      else if (i.kind === "tunnel") base = ["interface", "tunnel", "units", t];
      else { base = ["interface", "ethernet", t, "layer3"]; if (i.kind === "switch") { conf = C.APPROX; notes.push(row.note); } }
      const opsBefore = ops.length;
      if (i.mode === "dhcp") put("net", ci, [...base, "dhcp-client", "enable"], "yes");
      else if (i.mode === "pppoe") { conf = C.MANUAL; notes.push("PPPoE: credentials are not in the export; configure layer3 pppoe manually"); }
      const ipStr = tunnelCidr(i); if (ipStr !== i.ip) notes.push("tunnel IP prefix taken from FortiGate remote-ip mask");
      if (i.mode === "dhcp" && (ipStr || i.secondary.length)) notes.push("DHCP client: the address in the export is the current lease and is not emitted");
      else { if (ipStr) put("net", ci, [...base, "ip", i.kind === "loopback" ? ipOnly(ipStr) : ipStr]); for (const s of i.secondary) put("net", ci, [...base, "ip", s.ip]); }
      if (i.mtu && i.kind !== "loopback") put("net", ci, [...base, "mtu"], String(i.mtu));
      const mp = mgmtProfile([...i.allowaccess, ...i.secondary.flatMap((s) => s.allowaccess)]);
      if (mp) put("net", ci, [...base, "interface-management-profile"], mp);
      const extra = i.allowaccess.filter((a) => !MGMT_MAP[a]); if (extra.length) { notes.push(`allowaccess ${extra.join(",")} has no PAN-OS equivalent`); if (conf === C.EXACT) conf = C.APPROX; }
      const cmt = [i.alias, i.description].filter(Boolean).join(" - "); if (cmt) put("net", ci, [...(base[base.length - 1] === "layer3" ? base.slice(0, -1) : base), "comment"], cmt.slice(0, 1023));
      const key = base.join("\u0000");
      if (!ops.slice(opsBefore).some((o) => o.scope === "net" && o.ci === ci && o.path.join("\u0000").startsWith(key))) put("net", ci, base, undefined); // entry with no settings is still referenced by the VR and zone
      if (i.status === "down" && i.kind === "physical") put("net", ci, ["interface", "ethernet", t, "link-state"], "down");
      if (!vlanParentOnly) { vrIfaces.push(t); addZoneMember(i.name, t); }
      record(report, "interfaces", ref, conf, [`-> ${t}`, ...notes].join("; "));
    }
    for (const row of plan.rows.filter((r) => r.ctx === ctx.name && r.src.synthetic && !ctx.interfaces.includes(r.src) && isData(r.target))) { vrIfaces.push(row.target); addZoneMember(row.name, row.target); put("net", ci, ["interface", "tunnel", "units", row.target, "comment"], `IPsec ${row.name}`); }
    if (vrIfaces.length) {
      put("net", ci, ["virtual-router", st.vrName, "interface"], vrIfaces);
      put("vsys", ci, ["import", "network", "interface"], vrIfaces);
      if (multi) put("vsys", ci, ["import", "network", "virtual-router"], [st.vrName]);
    }
    for (const z of ctx.zones) {
      const n = namer(`zone:${ci}`, z.name, 31);
      put("vsys", ci, ["zone", n, "network", "layer3"], zoneMembers.get(n) || []);
      record(report, "zones", z.name, n === z.name ? C.EXACT : C.APPROX, [n === z.name ? "" : `renamed to ${n}`, z.intrazone === "allow" ? "intrazone allow -> explicit allow rule" : ""].filter(Boolean).join("; "));
    }
    const fortiZones = new Set(ctx.zones.map((z) => namer(`zone:${ci}`, z.name, 31)));
    for (const [n, mem] of zoneMembers) if (!fortiZones.has(n)) put("vsys", ci, ["zone", n, "network", "layer3"], mem);
    st.zones = new Set([...fortiZones, ...zoneMembers.keys()]);
  }

  function emitObjectsAndPolicy(ctx, ci) {
    const zf = (n) => zoneFor(ci, n);
    // ---------- addresses ----------
    const addr = new Map([["any", { pan: "any" }]]);
    for (const a of ctx.addresses) {
      if (a.builtin) { addr.set(a.name, a.name === "all" ? { pan: "any" } : { bad: "built-in 'none' matches nothing" }); record(report, "addresses", a.name, C.EXACT, a.name === "all" ? "FortiOS built-in -> any" : "FortiOS built-in 'none' (not emitted)"); continue; }
      if (a.type === "unsupported") { addr.set(a.name, { bad: "address type not convertible" }); record(report, "addresses", a.name, C.UNSUPPORTED, "no PAN-OS equivalent; rules using it are disabled"); continue; }
      if (a.type === "geo") { addr.set(a.name, { pan: a.value, geo: true }); record(report, "addresses", a.name, C.APPROX, `geography object -> PAN-OS region code ${a.value} used directly in rules`); continue; }
      const n = namer(`addr:${ci}`, a.name);
      const kw = { "ip-netmask": "ip-netmask", "ip-range": "ip-range", fqdn: "fqdn", wildcard: "ip-wildcard" }[a.type];
      put("obj", ci, ["address", n, kw], a.value);
      if (a.description) put("obj", ci, ["address", n, "description"], a.description.slice(0, 1023));
      addr.set(a.name, { pan: n, wildcard: a.type === "wildcard" });
      const notes = []; if (n !== a.name) notes.push(`renamed to ${n}`); if (a.derived) notes.push("interface-subnet object -> static ip-netmask"); if (a.type === "wildcard") notes.push("ip-wildcard objects can only be used in security rules");
      record(report, "addresses", a.name, notes.length ? C.APPROX : C.EXACT, notes.join("; "));
    }
    const vips = ctx.natPolicies.filter((n) => n.kind === "vip");
    for (const v of vips) {
      const n = namer(`addr:${ci}`, v.name);
      put("obj", ci, ["address", n, "ip-netmask"], `${String(v.extip).split("-")[0]}/32`);
      put("obj", ci, ["address", n, "description"], `${SRCL} VIP ${v.name} external address`);
      addr.set(v.name, { pan: n, vip: v });
    }
    const groupsDone = new Set();
    const emitGroup = (g, stack = []) => {
      if (groupsDone.has(g.name)) return; groupsDone.add(g.name);
      const members = []; let bad = null;
      for (const m of g.members) {
        const sub = ctx.addressGroups.find((x) => x.name === m); if (sub && !stack.includes(m)) emitGroup(sub, [...stack, g.name]);
        const r = addr.get(m) || (m === "all" ? { pan: "any" } : null);
        if (!r || r.bad) { bad = `member ${m} ${r ? r.bad : "is not defined"}`; continue; }
        if (r.geo) { bad = `member ${m} is a geography object (PAN-OS groups cannot hold regions)`; continue; }
        if (r.wildcard) { bad = `member ${m} is a wildcard object (not allowed in PAN-OS groups)`; continue; }
        if (r.pan === "any") { bad = "group contains 'all'"; continue; }
        members.push(r.pan);
      }
      if (g.exclude.length) bad = `exclude-member ${g.exclude.join(",")} (PAN-OS groups have no exclusions; the group would be broader)`;
      const n = namer(`addr:${ci}`, g.name);
      if (members.length) { put("obj", ci, ["address-group", n, "static"], members); if (g.description) put("obj", ci, ["address-group", n, "description"], g.description.slice(0, 1023)); }
      if (bad || !members.length) { addr.set(g.name, { pan: members.length ? n : null, bad: bad || "empty group" }); record(report, "addressGroups", g.name, C.MANUAL, `${bad || "empty group"}; rules using it are disabled for review`); return; }
      addr.set(g.name, { pan: n }); record(report, "addressGroups", g.name, n !== g.name ? C.APPROX : C.EXACT, n !== g.name ? `renamed to ${n}` : "");
    };
    for (const g of ctx.addressGroups) emitGroup(g);
    for (const vg of ctx.natPolicies.filter((n) => n.kind === "vipgrp")) {
      const n = namer(`addr:${ci}`, vg.name); const mem = vg.members.map((m) => addr.get(m)).filter((r) => r && r.pan).map((r) => r.pan);
      if (mem.length) put("obj", ci, ["address-group", n, "static"], mem);
      addr.set(vg.name, mem.length ? { pan: n } : { bad: "empty VIP group" });
      record(report, "natPolicies", vg.name, mem.length === vg.members.length ? C.EXACT : C.MANUAL, "VIP group -> address group of VIP external addresses (NAT rules come from each member VIP)");
    }
    // ---------- services ----------
    const svc = new Map([["any", { ports: [], apps: [], any: true, bad: null }], ["application-default", { ports: [], apps: [], any: false, appDefault: true, bad: null }]]);
    if (NATIVE) for (const p of ["service-http", "service-https"]) svc.set(p, { ports: [p], apps: [], any: false, bad: null });
    for (const s of ctx.services) {
      const r = { ports: [], apps: [], any: false, bad: null }; let conf = C.EXACT; const notes = [];
      if (s.protocol === "ports") {
        if (s.destinationRestricted) r.bad = `service is restricted to destination ${s.destinationRestricted} (no PAN-OS equivalent)`;
        const parts = [];
        for (const proto of ["tcp", "udp"]) {
          const bySrc = new Map(); for (const pr of s[proto]) { const k = pr.src || ""; if (!bySrc.has(k)) bySrc.set(k, []); bySrc.get(k).push(pr.dst); }
          for (const [src, dsts] of bySrc) parts.push({ proto, src, dsts });
        }
        if (s.sctp.length) { notes.push("SCTP ports not converted (needs SCTP security on PAN-OS)"); if (!parts.length) r.bad = "SCTP-only service"; conf = C.MANUAL; }
        const fix = (p) => p.replace(/(^|,)0-/g, "$11-");
        parts.forEach((p, k) => {
          const n = parts.length === 1 ? namer(`svc:${ci}`, s.name) : namer(`svc:${ci}`, `${s.name}-${p.proto}${k > 1 ? k : ""}`);
          put("obj", ci, ["service", n, "protocol", p.proto, "port"], fix(p.dsts.join(",")));
          if (p.src) put("obj", ci, ["service", n, "protocol", p.proto, "source-port"], fix(p.src));
          if (s.description && parts.length === 1) put("obj", ci, ["service", n, "description"], s.description.slice(0, 1023));
          r.ports.push(n);
        });
        if (parts.length > 1) { const g = namer(`svc:${ci}`, s.name); put("obj", ci, ["service-group", g, "members"], r.ports); r.ports = [g]; notes.push(`split into ${parts.length} services under group ${g}`); if (conf === C.EXACT) conf = C.APPROX; }
        else if (parts.length === 1 && r.ports[0] !== s.name) { notes.push(`renamed to ${r.ports[0]}`); if (conf === C.EXACT) conf = C.APPROX; }
        if (!parts.length && !s.sctp.length) r.bad = "service has no ports";
        if (r.bad) conf = C.MANUAL;
      } else if (s.protocol === "icmp" || s.protocol === "icmp6") {
        const app = s.protocol === "icmp6" ? "ipv6-icmp" : s.icmpType === 8 ? "ping" : "icmp";
        r.apps.push(app); conf = C.APPROX; notes.push(`ICMP -> application ${app}${s.icmpType !== null && s.icmpType !== 8 ? ` (type ${s.icmpType} not matched exactly)` : ""}`);
      } else if (s.protocol === "ip") {
        if (s.ipProtocol === 0) { r.any = true; notes.push("all protocols -> service any"); }
        else if (s.ipProtocol === 6 || s.ipProtocol === 17) { const n = namer(`svc:${ci}`, s.name); put("obj", ci, ["service", n, "protocol", s.ipProtocol === 6 ? "tcp" : "udp", "port"], "1-65535"); r.ports.push(n); }
        else if (IP_PROTO_APPS[s.ipProtocol]) { r.apps.push(IP_PROTO_APPS[s.ipProtocol]); conf = C.APPROX; notes.push(`IP protocol ${s.ipProtocol} -> application ${IP_PROTO_APPS[s.ipProtocol]}`); }
        else { r.bad = `IP protocol ${s.ipProtocol} has no PAN-OS mapping`; conf = C.MANUAL; }
      } else { r.bad = `protocol ${s.raw} not supported${/^(HTTP|CONNECT|FTP|SOCKS|ALL|SSH)$/i.test(s.raw) ? " (explicit-proxy service; firewall policies do not use it)" : ""}`; conf = C.UNSUPPORTED; }
      svc.set(s.name, r); record(report, "services", s.name, conf, [r.bad, ...notes].filter(Boolean).join("; "));
    }
    const sgDone = new Set();
    const emitSvcGroup = (g, stack = []) => {
      if (sgDone.has(g.name)) return; sgDone.add(g.name);
      const r = { ports: [], apps: [], any: false, bad: null };
      for (const m of g.members) {
        const sub = ctx.serviceGroups.find((x) => x.name === m); if (sub && !stack.includes(m)) emitSvcGroup(sub, [...stack, g.name]);
        const mr = svc.get(m);
        if (!mr) { r.bad = `member ${m} is not defined`; continue; }
        r.ports.push(...mr.ports); r.apps.push(...mr.apps); r.any ||= mr.any; if (mr.bad) r.bad = mr.bad;
      }
      const n = namer(`svc:${ci}`, g.name); let conf = C.EXACT; const notes = [];
      if (r.ports.length) { put("obj", ci, ["service-group", n, "members"], [...new Set(r.ports)]); r.ports = [n]; }
      r.apps = [...new Set(r.apps)];
      if (r.apps.length) { conf = C.APPROX; notes.push(`ICMP/IP-protocol members (${r.apps.join(",")}) move to the rule's applications`); }
      if (r.any) notes.push("contains ALL -> any");
      if (r.bad) conf = C.MANUAL;
      if (n !== g.name && r.ports.length) { notes.push(`renamed to ${n}`); if (conf === C.EXACT) conf = C.APPROX; }
      svc.set(g.name, r); record(report, "serviceGroups", g.name, conf, [r.bad, ...notes].filter(Boolean).join("; "));
    };
    for (const g of ctx.serviceGroups) emitSvcGroup(g);
    // ---------- schedules ----------
    const sched = new Map();
    const ALLDAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
    for (const s of ctx.schedules) {
      const n = namer(`sched:${ci}`, s.name, 31); const ren = n !== s.name ? [`renamed to ${n}`] : [];
      if (s.builtin) { record(report, "schedules", s.name, C.EXACT, "FortiOS built-in 'always' -> no schedule"); continue; }
      if (s.derived) { record(report, "schedules", s.name, C.EXACT, `window of ${s.derived} (merged back into one schedule)`); continue; }
      if (s.type === "recurring") {
        const days = s.days.filter((d) => d !== "none"); const full = s.start === s.end; const night = !full && s.end < s.start;
        const ranges = full ? ["00:00-23:59"] : night ? [`${s.start}-23:59`, `00:00-${s.end}`] : [`${s.start}-${s.end}`];
        for (const d of days.length ? days : ALLDAYS) put("obj", ci, ["schedule", n, "schedule-type", "recurring", "weekly", d], ranges);
        const notes = [...ren]; if (night) notes.push("overnight window split into two ranges on the same day (the after-midnight part applies to the listed days, not the next day)");
        sched.set(s.name, { pan: n }); record(report, "schedules", s.name, notes.length ? C.APPROX : C.EXACT, notes.join("; "));
      } else if (s.type === "onetime") {
        const fmt = (v) => { const m = v.match(/(\d{1,2}:\d{2})\s+(\d{4}\/\d{2}\/\d{2})/); return m ? `${m[2]}@${m[1].padStart(5, "0")}` : null; };
        const a = fmt(s.start), b = fmt(s.end);
        if (a && b) { put("obj", ci, ["schedule", n, "schedule-type", "non-recurring"], [`${a}-${b}`]); sched.set(s.name, { pan: n }); record(report, "schedules", s.name, ren.length ? C.APPROX : C.EXACT, ren.join("")); }
        else { sched.set(s.name, { bad: "one-time schedule format not understood" }); record(report, "schedules", s.name, C.MANUAL, "could not parse start/end"); }
      } else {
        // a group of recurring schedules is one PAN-OS weekly schedule with several windows per day (union: exact)
        const mem = (s.members || []).map((m) => ctx.schedules.find((x) => x.name === m));
        if (mem.length && mem.every((m) => m && m.type === "recurring")) {
          const week = new Map();
          for (const m of mem) { const full = m.start === m.end; const night = !full && m.end < m.start; const rg = full ? ["00:00-23:59"] : night ? [`${m.start}-23:59`, `00:00-${m.end}`] : [`${m.start}-${m.end}`]; const days = m.days.filter((d) => d !== "none"); for (const d of days.length ? days : ALLDAYS) week.set(d, [...new Set([...(week.get(d) || []), ...rg])]); }
          for (const d of ALLDAYS.filter((x) => week.has(x))) put("obj", ci, ["schedule", n, "schedule-type", "recurring", "weekly", d], week.get(d).sort());
          sched.set(s.name, { pan: n }); record(report, "schedules", s.name, ren.length ? C.APPROX : C.EXACT, [`schedule group -> one weekly schedule with ${mem.length} windows`, ...ren].join("; "));
        } else { sched.set(s.name, { bad: "schedule groups mixing one-time schedules have no PAN-OS equivalent" }); record(report, "schedules", s.name, C.MANUAL, "schedule group with one-time members: rules using it are disabled"); }
      }
    }
    // ---------- log forwarding ----------
    const logCtx = [...ctx.logging, ...(multi ? ir.shared.logging : [])].find((l) => l.key === "syslog");
    const logFwd = logCtx ? "FCT-LOGFWD" : null;
    if (logFwd) {
      put("obj", ci, ["log-settings", "profiles", logFwd, "match-list", "traffic", "log-type"], "traffic");
      put("obj", ci, ["log-settings", "profiles", logFwd, "match-list", "traffic", "filter"], "All Logs");
      put("obj", ci, ["log-settings", "profiles", logFwd, "match-list", "traffic", "send-syslog"], ["FCT-SYSLOG"]);
    }
    emitPolicies(ctx, ci, { addr, svc, sched, vips, logFwd, zf });
  }

  function emitPolicies(ctx, ci, { addr, svc, sched, vips, logFwd, zf }) {
    const known = ctxState[ci].zones;
    // A policy interface that is not mapped has no zone members: create the empty zone so references resolve, and flag the rule.
    const zonesOf = (list, bad) => {
      if (!list.length || list.includes("any")) return ["any"];
      const out = [...new Set(list.map(zf))];
      for (const [k, z] of out.entries()) if (!known.has(z)) { known.add(z); put("vsys", ci, ["zone", z, "network", "layer3"], []); if (bad) bad.push(`interface ${list[k] || z} is not mapped to a target port (empty zone ${z} created)`); }
      else if (bad && !ctx.zones.find((x) => namer(`zone:${ci}`, x.name, 31) === z) && !plan.rows.find((r) => r.ctx === ctx.name && zf(r.name) === z && isData(r.target))) bad.push(`zone ${z} has no mapped interface`);
      return out;
    };
    const resolveAddrs = (list, bad) => {
      if (!list.length || list.includes("all") || list.includes("any")) return ["any"];
      const out = [];
      for (const n of list) {
        if (n === "none") { bad.push("address 'none' (matches nothing)"); continue; }
        const r = addr.get(n); if (!r) { bad.push(`address ${n} is not defined`); continue; }
        if (r.bad) bad.push(`${n}: ${r.bad}`);
        if (r.pan) out.push(r.pan);
      }
      return out.length ? [...new Set(out)] : ["any"];
    };
    const resolveSvcs = (list, bad) => {
      const r = { ports: [], apps: [], any: !list.length, appDefault: false };
      for (const n of list) { const s = svc.get(n); if (!s) { bad.push(`service ${n} is not defined`); continue; } if (s.bad) bad.push(`${n}: ${s.bad}`); r.ports.push(...s.ports); r.apps.push(...s.apps); r.any ||= s.any; r.appDefault ||= !!s.appDefault; }
      r.ports = [...new Set(r.ports)]; r.apps = [...new Set(r.apps)];
      return r;
    };
    const ruleName = (base) => namer(`rule:${ci}`, base);
    const natRules = [];
    // IP pools
    const pools = new Map();
    for (const p of ctx.natPolicies.filter((x) => x.kind === "ippool")) {
      const n = namer(`addr:${ci}`, p.name); const single = p.startip === p.endip;
      put("obj", ci, ["address", n, single ? "ip-netmask" : "ip-range"], single ? `${p.startip}/32` : `${p.startip}-${p.endip}`);
      put("obj", ci, ["address", n, "description"], `${SRCL} IP pool ${p.name} (${p.type})`);
      pools.set(p.name, { pan: n, type: p.type });
      const how = p.type === "overload" ? "dynamic-ip-and-port" : p.type === "one-to-one" ? "dynamic-ip (one-to-one approximated)" : `${p.type} -> dynamic-ip-and-port (approximated)`;
      record(report, "natPolicies", p.name, p.type === "overload" && n === p.name ? C.EXACT : C.APPROX, `${how}${n !== p.name ? `; renamed to ${n}` : ""}`);
    }
    // VIP -> destination NAT (FortiOS evaluates VIPs before policy SNAT, so they go first)
    const vipZone = (v, policyZones) => {
      if (v.extintf && v.extintf !== "any") return zonesOf([v.extintf]);
      const hit = ctx.interfaces.find((i) => i.ip && inCidr(String(v.extip).split("-")[0], i.ip));
      return hit ? zonesOf([hit.name]) : policyZones.length ? policyZones : ["any"];
    };
    for (const v of vips) {
      const notes = []; let conf = C.EXACT; const r = addr.get(v.name);
      if (v.type !== "static-nat") { record(report, "natPolicies", v.name, C.MANUAL, `VIP type ${v.type} not converted`); continue; }
      const usedBy = ctx.securityPolicies.filter((p) => p.destinations.includes(v.name));
      const fromZones = [...new Set(usedBy.flatMap((p) => zonesOf(p.fromInterfaces)))];
      const toZones = vipZone(v, fromZones);
      const mapped = v.mappedip[0] || ""; const mappedName = namer(`addr:${ci}`, `${v.name}-mapped`);
      const [m1, m2] = mapped.split("-");
      if (m2 && m1 !== m2) { put("obj", ci, ["address", mappedName, "ip-range"], mapped); conf = C.APPROX; notes.push("mapped range: review destination translation"); }
      else put("obj", ci, ["address", mappedName, "ip-netmask"], `${m1.split("/")[0]}/32`);
      let service = "any";
      if (v.portforward) {
        const proto = v.protocol === "udp" ? "udp" : "tcp";
        const sn = namer(`svc:${ci}`, `${v.name}-${proto}`);
        put("obj", ci, ["service", sn, "protocol", proto, "port"], v.extport);
        service = sn; if (v.protocol !== "tcp" && v.protocol !== "udp") { conf = C.MANUAL; notes.push(`port-forward protocol ${v.protocol} not supported`); }
      }
      if (v.srcFilter.length) { if (conf === C.EXACT) conf = C.APPROX; notes.push("src-filter subnets used as NAT source"); }
      natRules.push({ name: ruleName(`${v.name}-dnat`), from: fromZones.length ? fromZones : ["any"], to: toZones, source: v.srcFilter.length ? v.srcFilter : ["any"], destination: [r.pan], service,
        dnat: { address: mappedName, port: v.portforward && v.mappedport && v.mappedport !== v.extport ? v.mappedport : null }, description: `${SRCL} VIP ${v.name}` });
      if (!fromZones.length) notes.push("VIP not used by any policy: NAT source zone any");
      if (v.natSourceVip) {
        const mz = ctx.interfaces.find((i) => i.ip && inCidr(m1.split("/")[0], i.ip));
        natRules.push({ name: ruleName(`${v.name}-snat`), from: mz ? zonesOf([mz.name]) : ["any"], to: toZones, source: [mappedName], destination: ["any"], service: "any", snat: { staticIp: r.pan }, description: `${SRCL} VIP ${v.name} nat-source-vip` });
        notes.push("nat-source-vip -> static-ip source NAT rule");
      }
      record(report, "natPolicies", v.name, conf, notes.join("; "));
    }
    // canonical NAT rules (PAN-OS / ASA / other parsers): ordered, first match wins, destinations are pre-NAT
    const one = (name) => { const r = addr.get(name); if (r && r.pan) return r.pan; return /^[0-9.]+(\/\d+)?(-[0-9.]+)?$/.test(name || "") ? name : null; };
    for (const r of ctx.natPolicies.filter((x) => x.kind === "rule")) {
      const bad = []; const notes = [];
      const source = resolveAddrs(r.sources, bad); const destination = resolveAddrs(r.destinations, bad);
      let service = "any";
      if (r.service && r.service !== "any") { const sv = svc.get(r.service); if (!sv) bad.push(`service ${r.service} is not defined`); else if (sv.ports.length === 1 && !sv.apps.length) service = sv.ports[0]; else { notes.push(`service ${r.service} -> any (PAN-OS NAT takes one service object)`); } }
      let snat = null;
      if (r.snat) {
        if (r.snat.type === "interface") { const t = T(r.snat.interface); if (!isData(t)) bad.push(`interface ${r.snat.interface} is not mapped`); snat = { iface: t, ip: r.snat.ip || null }; }
        else if (r.snat.type === "pool") { const pl = r.snat.addresses.map(one); if (pl.some((x) => !x)) bad.push(`pool address ${r.snat.addresses.join(",")} is not defined`); snat = { pool: pl.filter(Boolean), dynamicIp: r.snat.pat === false }; if (r.snat.fallback) notes.push("dynamic-ip fallback not converted"); }
        else if (r.snat.type === "static") { const a = one(r.snat.address); if (!a) bad.push(`translated address ${r.snat.address} is not defined`); snat = { staticIp: a, bidirectional: !!r.snat.bidirectional }; }
      }
      let dnat = null;
      if (r.dnat) { const a = one(r.dnat.address); if (!a) bad.push(`translated address ${r.dnat.address} is not defined`); dnat = { address: a, port: r.dnat.port || null, dynamic: r.dnat.dynamic || null }; }
      const toI = r.toInterface && r.toInterface !== "any" ? T(r.toInterface) : null;
      if (r.toInterface && r.toInterface !== "any" && !isData(toI)) bad.push(`to-interface ${r.toInterface} is not mapped`);
      natRules.push({ name: ruleName(r.name), from: zonesOf(r.from, bad), to: zonesOf(r.to, bad), toInterface: toI, source, destination, service, snat, dnat, disabled: !r.enabled || bad.length > 0,
        description: [bad.length ? `FCT-REVIEW: ${bad.join("; ")}` : "", r.description || `${SRCL} NAT rule ${r.name}`].filter(Boolean).join(" | ") });
      record(report, "natPolicies", r.name, bad.length ? C.MANUAL : notes.length ? C.APPROX : C.EXACT, [...bad, ...notes].join("; "));
    }
    // FortiOS zone "intrazone allow" -> explicit allow rule at the top; the default intrazone rule becomes deny (FortiOS behavior)
    if (!NATIVE) for (const z of ctx.zones.filter((x) => x.intrazone === "allow")) {
      const zn = zf(z.interfaces[0] || z.name); const zname = namer(`zone:${ci}`, z.name, 31);
      const r = ["security", "rules", ruleName(`FCT-intrazone-${zname}`)];
      put("rule", ci, [...r, "from"], [zname]); put("rule", ci, [...r, "to"], [zname]); put("rule", ci, [...r, "source"], ["any"]); put("rule", ci, [...r, "destination"], ["any"]);
      put("rule", ci, [...r, "source-user"], ["any"]); put("rule", ci, [...r, "category"], ["any"]); put("rule", ci, [...r, "application"], ["any"]); put("rule", ci, [...r, "service"], ["any"]);
      put("rule", ci, [...r, "action"], "allow"); put("rule", ci, [...r, "description"], `FortiGate zone ${z.name} intrazone allow`); void zn;
    }
    if (!NATIVE) put("defrule", ci, ["default-security-rules", "rules", "intrazone-default", "action"], "deny");
    if (!NATIVE) put("defrule", ci, ["default-security-rules", "rules", "intrazone-default", "log-end"], "yes");
    if (!NATIVE) report.notes.push({ severity: "info", section: "securityPolicies", context: ctx.name, ref: "intrazone-default", message: "intrazone-default overridden to deny to match FortiOS (same-zone traffic needs a policy)" });
    const central = ctx.system.some((s) => s.key === "central-nat");
    for (const p of ctx.securityPolicies) {
      const bad = []; const notes = []; let conf = C.EXACT;
      const base = p.name || `policy-${p.id}`; const name = ruleName(base);
      if (name !== base) { notes.push(`renamed from "${base}"`); conf = C.APPROX; }
      const from = zonesOf(p.fromInterfaces, bad); const to = zonesOf(p.toInterfaces, bad);
      const source = resolveAddrs(p.sources, bad); const destination = resolveAddrs(p.destinations, bad);
      const sv = resolveSvcs(p.services, bad);
      if (p.serviceNegate) bad.push("service-negate has no PAN-OS equivalent");
      let nativeApps = null, nativeUsers = null, nativeUrl = null;
      if (NATIVE) {
        if (p.applications.length) nativeApps = p.applications;
        if (p.users.length) { nativeUsers = p.users; notes.push("source-user kept: the target needs the same User-ID mapping"); if (conf === C.EXACT) conf = C.APPROX; }
        if ((p.urlCategories || []).length) nativeUrl = p.urlCategories;
        if (p.hip) bad.push("HIP profile match needs GlobalProtect HIP objects on the target");
      } else {
        if (p.users.length || p.fsso.length) bad.push(`user/group match (${[...p.users, ...p.fsso].join(",")}) needs a PAN-OS User-ID source`);
        if (p.applications.length || p.appCategories.length || p.appGroups.length) bad.push(`FortiGuard application IDs/categories (${[...p.applications, ...p.appCategories, ...p.appGroups].join(",")}) have no App-ID mapping`);
        if ((p.urlCategories || []).length) bad.push(`URL categories (${p.urlCategories.join(",")}) need a PAN-OS mapping`);
      }
      if (p.internetService) bad.push(`internet-service (${p.internetServiceNames.join(",") || "ISDB"}) has no PAN-OS mapping`);
      if (p.action === "ipsec") bad.push("policy-based IPsec action: rebuild as route-based tunnel");
      if (p.ipv6) bad.push("IPv6 addresses not converted yet");
      let schedule = null; if (p.schedule && p.schedule !== "always") { const s = sched.get(p.schedule); if (!s) bad.push(`schedule ${p.schedule} is not defined`); else if (s.bad) bad.push(`${p.schedule}: ${s.bad}`); else schedule = s.pan; }
      const profs = Object.entries(p.profiles); if (profs.length) { notes.push(`security profiles not converted (${profs.map(([k, v]) => `${k}=${v}`).join(", ")}); attach a PAN-OS profile group`); if (conf === C.EXACT) conf = C.APPROX; }
      const pfVip = p.destinations.map((d) => vips.find((v) => v.name === d)).find((v) => v && v.portforward && v.mappedport && v.mappedport !== v.extport);
      if (pfVip) { notes.push(`VIP ${pfVip.name} translates port ${pfVip.extport}->${pfVip.mappedport}: FortiOS matches the policy service on the mapped port, PAN-OS on the original port; check the service`); if (conf === C.EXACT) conf = C.APPROX; }
      const action = p.action === "accept" ? "allow" : /^(drop|reset-client|reset-server|reset-both)$/.test(p.sourceAction || "") ? p.sourceAction : "deny";
      // policy NAT -> source NAT rules
      const natBad = [];
      if (p.nat && !central && action === "allow") {
        if (p.sourceNegate || p.destinationNegate) natBad.push("negated addresses cannot be used in PAN-OS NAT rules");
        const natSvc = !sv.any && sv.ports.length === 1 && !sv.apps.length ? sv.ports[0] : "any";
        if (natSvc === "any" && !sv.any) notes.push("NAT rule uses service any (the security rule still restricts)");
        const dsts = p.toInterfaces.includes("any") ? ["any"] : p.toInterfaces;
        for (const di of dsts) {
          let snat;
          if (p.ippool && p.poolnames.length) {
            const pl = p.poolnames.map((x) => pools.get(x)).filter(Boolean);
            if (pl.length !== p.poolnames.length) natBad.push(`IP pool ${p.poolnames.join(",")} not found`);
            snat = { pool: pl.map((x) => x.pan), dynamicIp: pl.some((x) => x.type === "one-to-one") };
          } else {
            const egress = di === "any" ? null : T(di); const egIf = ctx.interfaces.find((x) => x.name === di);
            if (!isData(egress)) natBad.push(`egress interface ${di} is not mapped`);
            snat = { iface: egress, ip: egIf && egIf.ip && egIf.mode !== "dhcp" ? tunnelCidr(egIf) : null };
            if (egIf && !egIf.ip && egIf.mode !== "dhcp" && egIf.mode !== "pppoe") natBad.push(`egress interface ${di} has no IP address to source-NAT to (FortiOS uses 0.0.0.0 there): use an IP pool`);
          }
          natRules.push({ name: ruleName(`${base}-snat${dsts.length > 1 ? `-${di}` : ""}`), from, to: di === "any" ? ["any"] : zonesOf([di]), source, destination, service: natSvc, snat, policyRef: p.id, natBad });
        }
        notes.push(`source NAT -> ${dsts.length} NAT rule(s)`);
      } else if (p.nat && central) notes.push("policy nat flag ignored: central NAT mode");
      bad.push(...natBad.map((x) => `NAT: ${x}`));
      const disabled = !p.enabled || bad.length > 0;
      for (const n of natRules.filter((x) => x.policyRef === p.id)) { n.disabled = disabled; n.description = [bad.length ? `FCT-REVIEW: ${bad.join("; ")}` : "", `${SRCL} policy ${p.id} NAT`].filter(Boolean).join(" | "); }
      const desc = [bad.length ? `FCT-REVIEW: ${bad.join("; ")}` : "", `${SRCL} policy ${p.id}`, p.comment].filter(Boolean).join(" | ").slice(0, 1024);
      const writeRule = (rn, application, service) => {
        const r = ["security", "rules", rn];
        put("rule", ci, [...r, "from"], from); put("rule", ci, [...r, "to"], to);
        put("rule", ci, [...r, "source"], source); put("rule", ci, [...r, "destination"], destination);
        put("rule", ci, [...r, "source-user"], nativeUsers || ["any"]); put("rule", ci, [...r, "category"], nativeUrl || ["any"]);
        put("rule", ci, [...r, "application"], application); put("rule", ci, [...r, "service"], service);
        put("rule", ci, [...r, "action"], action);
        if (p.sourceNegate) put("rule", ci, [...r, "negate-source"], "yes");
        if (p.destinationNegate) put("rule", ci, [...r, "negate-destination"], "yes");
        put("rule", ci, [...r, "log-end"], p.log === "disable" ? "no" : "yes");
        if (p.logStart) put("rule", ci, [...r, "log-start"], "yes");
        if (logFwd && p.log !== "disable") put("rule", ci, [...r, "log-setting"], logFwd);
        if (schedule) put("rule", ci, [...r, "schedule"], schedule);
        if (disabled) put("rule", ci, [...r, "disabled"], "yes");
        put("rule", ci, [...r, "description"], desc);
      };
      if (nativeApps) writeRule(name, nativeApps, sv.appDefault ? ["application-default"] : sv.any || !sv.ports.length ? ["any"] : sv.ports);
      else if (sv.appDefault) { writeRule(name, ["any"], ["application-default"]); }
      else if (sv.ports.length && sv.apps.length && !sv.any) {
        writeRule(name, ["any"], sv.ports);
        const n2 = ruleName(`${base}-apps`); writeRule(n2, sv.apps, ["application-default"]);
        notes.push(`split: ports in ${name}, ${sv.apps.join(",")} in ${n2}`); if (conf === C.EXACT) conf = C.APPROX;
      } else if (sv.apps.length && !sv.any) { writeRule(name, sv.apps, ["application-default"]); notes.push(`services -> applications ${sv.apps.join(",")}`); if (conf === C.EXACT) conf = C.APPROX; }
      else writeRule(name, ["any"], sv.any || !sv.ports.length ? ["any"] : sv.ports);
      if (bad.length) conf = C.MANUAL;
      if (!p.enabled) notes.push("disabled in source");
      record(report, "securityPolicies", p.id, conf, [bad.length ? `emitted DISABLED: ${bad.join("; ")}` : "", ...notes].filter(Boolean).join("; "));
    }
    for (const c of ctx.natPolicies.filter((x) => x.kind === "central-snat")) {
      const bad = []; const source = resolveAddrs(c.orig, bad); const destination = resolveAddrs(c.dst, bad);
      let snat = null;
      if (c.nat) {
        if (c.natIppool.length) { const pl = c.natIppool.map((x) => pools.get(x)).filter(Boolean); if (pl.length !== c.natIppool.length) bad.push("IP pool not found"); snat = { pool: pl.map((x) => x.pan) }; }
        else { const di = c.dstintf.find((x) => x !== "any"); const eg = di ? T(di) : null; const egIf = ctx.interfaces.find((x) => x.name === di); if (!isData(eg)) bad.push("egress interface not mapped"); if (egIf && !egIf.ip && egIf.mode !== "dhcp" && egIf.mode !== "pppoe") bad.push("egress interface has no IP address to source-NAT to"); snat = { iface: eg, ip: egIf && egIf.ip ? egIf.ip : null }; }
      }
      natRules.push({ name: ruleName(c.name), from: zonesOf(c.srcintf), to: zonesOf(c.dstintf), source, destination, service: "any", snat, disabled: !c.enabled || bad.length > 0, description: [bad.length ? `FCT-REVIEW: ${bad.join("; ")}` : "", `${SRCL} central-snat-map`].filter(Boolean).join(" | ") });
      record(report, "natPolicies", c.name, bad.length ? C.MANUAL : C.EXACT, bad.length ? bad.join("; ") : "central SNAT entry -> NAT rule (after VIP rules)");
    }
    // PAN-OS NAT rules take exactly one destination zone: split multi-zone rules per zone
    // PAN-OS NAT rules need a real destination zone ("any" is rejected): use the default-route zone and say so
    const defRoute = ctx.routes.find((r) => r.enabled && r.destination === "0.0.0.0/0" && r.interface && isData(T(r.interface)));
    const fallbackTo = defRoute ? zonesOf([defRoute.interface])[0] : null;
    for (const n of natRules) if (n.to.includes("any")) {
      if (fallbackTo) { n.to = [fallbackTo]; n.description = `FCT-REVIEW: destination zone ${fallbackTo} taken from the default route | ${n.description || ""}`.slice(0, 1024); }
      else { const z = zonesOf(ctx.interfaces.filter((i) => isData(T(i.name))).map((i) => i.name))[0]; if (z) n.to = [z]; n.disabled = true; n.description = `FCT-REVIEW: no destination zone could be derived; set 'to' | ${n.description || ""}`.slice(0, 1024); }
      report.notes.push({ severity: "warning", section: "natPolicies", context: ctx.name, ref: n.name, message: fallbackTo ? `NAT destination zone was any in the source; set to ${fallbackTo} (default-route zone): check it` : "NAT destination zone unknown: rule emitted disabled" });
    }
    const natFlat = natRules.flatMap((n) => (n.to.length > 1 ? n.to.map((z) => ({ ...n, name: ruleName(`${n.name}-${z}`), to: [z], split: n.to.length })) : [n]));
    for (const n of natRules) if (n.to.length > 1) report.notes.push({ severity: "info", section: "natPolicies", context: ctx.name, ref: n.name, message: `NAT rule split into ${n.to.length} rules, one per destination zone (PAN-OS allows one 'to' zone)` });
    const geoCodes = new Set([...addr.values()].filter((x) => x.geo).map((x) => x.pan));
    for (const n of natFlat) {
      const r = ["nat", "rules", n.name];
      for (const k of ["source", "destination"]) if (n[k].some((x) => geoCodes.has(x))) { // NAT rules reject region codes
        n[k] = n[k].filter((x) => !geoCodes.has(x)); if (!n[k].length) n[k] = ["any"];
        report.notes.push({ severity: "warning", section: "natPolicies", context: ctx.name, ref: n.name, message: `geography removed from NAT ${k}: the NAT rule matches more broadly; the security rule still filters` });
        n.description = `FCT-REVIEW: geography removed from NAT ${k} (PAN-OS NAT cannot match regions; the security rule still does) | ${n.description || ""}`.slice(0, 1024);
      }
      put("rule", ci, [...r, "from"], n.from); put("rule", ci, [...r, "to"], n.to);
      put("rule", ci, [...r, "source"], n.source); put("rule", ci, [...r, "destination"], n.destination);
      put("rule", ci, [...r, "service"], n.service);
      if (n.toInterface) put("rule", ci, [...r, "to-interface"], n.toInterface);
      if (n.dnat) { const dk = n.dnat.dynamic ? "dynamic-destination-translation" : "destination-translation"; put("rule", ci, [...r, dk, "translated-address"], n.dnat.address); if (n.dnat.port) put("rule", ci, [...r, dk, "translated-port"], String(n.dnat.port)); if (n.dnat.dynamic) put("rule", ci, [...r, dk, "distribution"], n.dnat.dynamic); }
      if (n.snat) {
        if (n.snat.staticIp) { put("rule", ci, [...r, "source-translation", "static-ip", "translated-address"], n.snat.staticIp); if (n.snat.bidirectional) put("rule", ci, [...r, "source-translation", "static-ip", "bi-directional"], "yes"); }
        else if (n.snat.pool) put("rule", ci, [...r, "source-translation", n.snat.dynamicIp ? "dynamic-ip" : "dynamic-ip-and-port", "translated-address"], n.snat.pool);
        else if (n.snat.iface) { put("rule", ci, [...r, "source-translation", "dynamic-ip-and-port", "interface-address", "interface"], n.snat.iface); if (n.snat.ip) put("rule", ci, [...r, "source-translation", "dynamic-ip-and-port", "interface-address", "ip"], n.snat.ip); }
      }
      if (n.disabled) put("rule", ci, [...r, "disabled"], "yes");
      put("rule", ci, [...r, "description"], String(n.description).slice(0, 1024));
    }
  }

  function emitRouting(ctx, ci) {
    const vr = ["virtual-router", ctxState[ci].vrName];
    const metricsByDst = new Map(); // PAN-OS: metric must be unique among static routes to one destination
    const uniqMetric = (dst, m) => { const used = metricsByDst.get(dst) || new Set(); metricsByDst.set(dst, used); let x = m; while (used.has(x)) x++; used.add(x); return x; };
    for (const r of ctx.routes) {
      const notes = []; let conf = C.EXACT;
      if (!r.enabled) { record(report, "routes", r.name, C.MANUAL, "disabled in source; PAN-OS static routes cannot be disabled, not emitted"); continue; }
      if (r.sdwan) { record(report, "routes", r.name, C.MANUAL, "SD-WAN route: rebuild with PAN-OS SD-WAN or PBF"); continue; }
      let dsts = [r.destination];
      if (r.dstaddr) { const sub = resolveSubnets(ctx, r.dstaddr); if (sub && sub.length) { dsts = sub; notes.push(`named destination ${r.dstaddr} -> ${sub.length} prefix(es)`); conf = C.APPROX; } else { record(report, "routes", r.name, C.MANUAL, `named destination ${r.dstaddr} is not a plain subnet/range/group (FQDN, geography, wildcard or exclusion): add the routes manually`); continue; } }
      const t = r.interface ? T(r.interface) : null;
      if (!r.blackhole && r.interface && !isData(t)) { record(report, "routes", r.name, C.MANUAL, `interface ${r.interface} is not mapped`); continue; }
      let ad = r.distance; if (ad < 10 || ad > 240) { notes.push(`distance ${ad} clamped to PAN-OS range 10-240`); ad = Math.min(240, Math.max(10, ad)); conf = C.APPROX; }
      dsts.forEach((dst, i) => {
      const p = [...vr, "routing-table", "ip", "static-route", namer(`route:${ci}`, dsts.length > 1 ? `${r.name}-${i + 1}` : r.name, 31)];
      put("net", ci, [...p, "destination"], dst);
      if (r.blackhole) put("net", ci, [...p, "nexthop", "discard"]);
      else { if (t) put("net", ci, [...p, "interface"], t); if (r.gateway && r.gateway !== "0.0.0.0") put("net", ci, [...p, "nexthop", "ip-address"], r.gateway); }
      put("net", ci, [...p, "admin-dist"], String(ad));
      const want = r.priority > 0 ? r.priority : 10; const met = uniqMetric(dst, want);
      if (met !== want) { notes.push(`metric ${want} -> ${met}: PAN-OS needs a unique metric per destination (FortiOS ECMP/priority tie)`); if (conf === C.EXACT) conf = C.APPROX; }
      put("net", ci, [...p, "metric"], String(met));
      });
      if (r.comment) notes.push(`comment "${r.comment}" not carried (PAN-OS static routes have no description)`);
      record(report, "routes", r.name, conf, notes.join("; "));
    }
    for (const d of ctx.dynamicRouting) {
      if (d.kind !== "bgp") { record(report, "dynamicRouting", d.name, C.MANUAL, `${d.name} not converted yet; rebuild on PAN-OS`); continue; }
      const bp = [...vr, "protocol", "bgp"]; const notes = []; let conf = C.EXACT;
      put("net", ci, [...bp, "enable"], "yes");
      if (d.routerId) put("net", ci, [...bp, "router-id"], d.routerId); else { notes.push("no router-id in source: set one"); conf = C.MANUAL; }
      put("net", ci, [...bp, "local-as"], String(d.as));
      put("net", ci, [...bp, "install-route"], "yes");
      if ([d.as, ...d.neighbors.map((n) => n.remoteAs)].some((a) => Number(a) > 65535)) { put("net", ci, [...bp, "routing-options", "as-format"], "4-byte"); notes.push("4-byte AS: as-format 4-byte"); }
      const pg = [...bp, "peer-group", "FCT-EBGP"]; const pgi = [...bp, "peer-group", "FCT-IBGP"]; let haveE = false, haveI = false;
      for (const n of d.neighbors) {
        const ibgp = String(n.remoteAs) === String(d.as); const g = ibgp ? pgi : pg; if (ibgp) haveI = true; else haveE = true;
        const pn = [...g, "peer", namer(`peer:${ci}`, `peer-${n.ip.replace(/\./g, "-")}`, 31)];
        put("net", ci, [...pn, "enable"], n.shutdown ? "no" : "yes");
        put("net", ci, [...pn, "peer-as"], String(n.remoteAs));
        put("net", ci, [...pn, "peer-address", "ip"], n.ip);
        let li = n.updateSource ? ctx.interfaces.find((i) => i.name === n.updateSource) : null;
        if (!li) li = ctx.interfaces.find((i) => i.ip && (inCidr(n.ip, tunnelCidr(i)) || (i.remoteIp && String(i.remoteIp).split(" ")[0] === n.ip)));
        const lt = li ? T(li.name) : null;
        if (li && isData(lt)) {
          put("net", ci, [...pn, "local-address", "interface"], lt);
          put("net", ci, [...pn, "local-address", "ip"], li.kind === "loopback" ? ipOnly(li.ip) : tunnelCidr(li));
        } else { notes.push(`neighbor ${n.ip}: local interface not found; set local-address`); conf = C.MANUAL; }
        if (n.multihop || n.ttl) put("net", ci, [...pn, "connection-options", "multihop"], String(n.ttl || 2));
        if (n.password) { notes.push(`neighbor ${n.ip}: MD5 password not migrated (create a BGP auth profile)`); conf = C.MANUAL; }
        if (n.routeMapIn || n.routeMapOut) { notes.push(`neighbor ${n.ip}: route-maps not converted (use import/export rules)`); if (conf !== C.MANUAL) conf = C.APPROX; }
      }
      if (haveE) { put("net", ci, [...pg, "enable"], "yes"); put("net", ci, [...pg, "type", "ebgp", "remove-private-as"], "no"); put("net", ci, [...pg, "type", "ebgp", "import-nexthop"], "original"); put("net", ci, [...pg, "type", "ebgp", "export-nexthop"], "resolve"); }
      if (haveI) { put("net", ci, [...pgi, "enable"], "yes"); put("net", ci, [...pgi, "type", "ibgp", "export-nexthop"], "original"); }
      if (d.networks.length) {
        const rp = [...vr, "protocol", "redist-profile", "FCT-BGP-NETWORKS"];
        put("net", ci, [...rp, "priority"], "10"); put("net", ci, [...rp, "filter", "type"], ["connect", "static"]);
        put("net", ci, [...rp, "filter", "destination"], d.networks); put("net", ci, [...rp, "action", "redist"]);
        put("net", ci, [...bp, "redist-rules", "FCT-BGP-NETWORKS", "enable"], "yes");
        put("net", ci, [...bp, "redist-rules", "FCT-BGP-NETWORKS", "address-family-identifier"], "ipv4");
        notes.push("network statements -> redistribution of matching connected/static routes"); if (conf === C.EXACT) conf = C.APPROX;
      }
      for (const rd of d.redistribute) { notes.push(`redistribute ${rd.source} not converted: add a redist-profile`); conf = C.MANUAL; }
      record(report, "dynamicRouting", d.name, conf, notes.join("; "));
    }
  }

  function emitVpn(ctx, ci) {
    for (const g of ctx.vpn.filter((v) => v.kind === "ike-gateway")) {
      const notes = []; let conf = C.APPROX;
      const stem = netNamer(`vpn:${ci}`, g.name, 27);
      if (stem !== g.name) notes.push(`gateway, crypto profiles and tunnel named ${stem} (PAN-OS network object names allow only letters, digits, . _ - and 27+4 chars)`);
      const p2s = ctx.vpn.filter((v) => v.kind === "ipsec-tunnel" && v.phase1 === g.name);
      const props = g.proposals.map(splitProposal);
      const badP = props.filter((p) => !p.enc || (!p.hash && !p.gcm)); if (badP.length) { notes.push(`IKE proposals ${badP.map((p) => p.raw).join(",")} not supported on PAN-OS`); conf = C.MANUAL; }
      const ok = props.filter((p) => p.enc && (p.hash || p.gcm));
      // PAN-OS needs hash non-auth whenever an IKE profile has AES-GCM. PA-440 lab validate: GCM-only [non-auth] and
      // mixed GCM+CBC with [non-auth, sha256] pass; mixed GCM+CBC with [sha256] fails ("aesgcm should choose hash value NON-AUTH").
      const ikeP = ["ike", "crypto-profiles", "ike-crypto-profiles", `${stem}-ike`];
      put("net", ci, [...ikeP, "encryption"], [...new Set(ok.map((p) => p.enc))]);
      put("net", ci, [...ikeP, "hash"], [...new Set(ok.map((p) => (p.gcm ? "non-auth" : p.hash || "sha256")))].sort((a, b) => (b === "non-auth") - (a === "non-auth")));
      put("net", ci, [...ikeP, "dh-group"], (g.dhGroups.length ? g.dhGroups : ["14"]).map((x) => `group${x}`));
      const il = life(g.lifetime); put("net", ci, [...ikeP, "lifetime", il[0]], String(il[1]));
      if (ok.length > 1) notes.push("several FortiOS proposals -> one PAN-OS profile listing all algorithms");
      const gw = ["ike", "gateway", stem];
      put("net", ci, [...gw, "authentication", "pre-shared-key", "key"], `<<SET-PSK:${g.name}>>`);
      if (g.authmethod !== "psk") { notes.push("certificate authentication: import certificates and switch the gateway to certificate auth"); conf = C.MANUAL; }
      const v2 = g.ikeVersion === "2"; const vk = v2 ? "ikev2" : "ikev1";
      put("net", ci, [...gw, "protocol", "version"], vk);
      put("net", ci, [...gw, "protocol", vk, "ike-crypto-profile"], `${stem}-ike`);
      if (!v2) put("net", ci, [...gw, "protocol", "ikev1", "exchange-mode"], g.mode === "aggressive" ? "aggressive" : "main");
      put("net", ci, [...gw, "protocol", vk, "dpd", "enable"], g.dpd === "disable" ? "no" : "yes");
      put("net", ci, [...gw, "protocol-common", "nat-traversal", "enable"], g.natTraversal === "disable" ? "no" : "yes");
      const und = ctx.interfaces.find((i) => i.name === g.interface); const ut = und ? T(und.name) : null;
      if (isData(ut)) {
        put("net", ci, [...gw, "local-address", "interface"], ut);
        const lip = g.localGw && und.ip ? `${g.localGw}/${und.ip.split("/")[1]}` : und.ip;
        if (lip && und.mode !== "dhcp") put("net", ci, [...gw, "local-address", "ip"], lip);
      } else { notes.push(`underlay interface ${g.interface} is not mapped`); conf = C.MANUAL; }
      if (g.type === "static" && g.remoteGw) put("net", ci, [...gw, "peer-address", "ip"], g.remoteGw);
      else { put("net", ci, [...gw, "peer-address", "dynamic"]); notes.push(`${g.type} peer -> dynamic peer address (review IDs and auth)`); conf = C.MANUAL; }
      const idType = (v) => (/^\d+\.\d+\.\d+\.\d+$/.test(v) ? "ipaddr" : /@/.test(v) ? "ufqdn" : "fqdn");
      if (g.localId) { put("net", ci, [...gw, "local-id", "type"], idType(g.localId)); put("net", ci, [...gw, "local-id", "id"], g.localId); }
      if (g.peerId) { put("net", ci, [...gw, "peer-id", "type"], idType(g.peerId)); put("net", ci, [...gw, "peer-id", "id"], g.peerId); }
      const tunIf = T(g.tunnelInterface && plan.byName[g.tunnelInterface] ? g.tunnelInterface : g.name); const p2 = p2s[0];
      if (p2) {
        const pp = p2.proposals.map(splitProposal).filter((p) => p.enc);
        const ipP = ["ike", "crypto-profiles", "ipsec-crypto-profiles", `${stem}-esp`];
        put("net", ci, [...ipP, "esp", "encryption"], [...new Set(pp.map((p) => p.enc))]);
        put("net", ci, [...ipP, "esp", "authentication"], [...new Set(pp.map((p) => (p.gcm ? "none" : p.hash || "sha256")))]);
        put("net", ci, [...ipP, "dh-group"], p2.pfs ? `group${p2.dhGroups[0] || g.dhGroups[0] || "14"}` : "no-pfs");
        const el = life(p2.lifetime); put("net", ci, [...ipP, "lifetime", el[0]], String(el[1]));
        if (p2s.some((x) => x.proposals.join() !== p2.proposals.join() || x.pfs !== p2.pfs)) { notes.push("phase-2 entries use different proposals; PAN-OS uses one IPsec crypto profile per tunnel (first one used)"); conf = C.MANUAL; }
      } else { notes.push("no phase2-interface for this phase1"); conf = C.MANUAL; }
      const tn = ["tunnel", "ipsec", stem];
      put("net", ci, [...tn, "auto-key", "ike-gateway", stem]);
      if (p2) put("net", ci, [...tn, "auto-key", "ipsec-crypto-profile"], `${stem}-esp`);
      if (isData(tunIf)) put("net", ci, [...tn, "tunnel-interface"], tunIf); else { notes.push("tunnel interface not mapped"); conf = C.MANUAL; }
      put("net", ci, [...tn, "anti-replay"], "yes");
      const sel = (x) => (typeof x === "string" ? (/-/.test(x) ? rangeToCidrs(x) : [x]) : resolveSubnets(ctx, x.name));
      const needPids = p2s.some((x) => !(x.local === "0.0.0.0/0" && x.remote === "0.0.0.0/0"));
      if (needPids) p2s.forEach((x) => {
        const l = sel(x.local), r = sel(x.remote);
        if (!l || !r) { notes.push(`phase2 ${x.name}: selector is not a plain subnet/range/group; add the proxy ID manually`); conf = C.MANUAL; return; }
        if (l.length * r.length > 1) { notes.push(`phase2 ${x.name}: ${l.length}x${r.length} selector prefixes -> ${l.length * r.length} proxy IDs`); if (conf === C.EXACT) conf = C.APPROX; }
        if (l.length * r.length > 250) { notes.push(`phase2 ${x.name}: too many proxy ID combinations; summarise manually`); conf = C.MANUAL; return; }
        let k = 0;
        for (const lo of l) for (const re of r) {
          k++; const pid = [...tn, "auto-key", "proxy-id", netNamer(`pid:${ci}:${stem}`, l.length * r.length > 1 ? `${x.name}-${k}` : x.name, 31)];
          put("net", ci, [...pid, "local"], lo); put("net", ci, [...pid, "remote"], re); put("net", ci, [...pid, "protocol", "any"]);
        }
      });
      if (needPids) notes.push(`phase-2 selectors -> proxy IDs (one per ${SRCL} selector)`);
      notes.push(`PSK placeholder <<SET-PSK:${g.name}>> must be replaced`);
      guide.push(`IPsec ${g.name}: replace <<SET-PSK:${g.name}>> on IKE gateway ${stem} with the pre-shared key (the source stores it encrypted; it is never migrated).`);
      record(report, "vpn", g.name, conf, notes.join("; "));
      for (const x of p2s) record(report, "vpn", x.name, C.EXACT, `merged into tunnel ${stem}`);
    }
    for (const x of ctx.vpn.filter((v) => v.kind === "ipsec-tunnel" && !ctx.vpn.find((g) => g.kind === "ike-gateway" && g.name === v.phase1))) record(report, "vpn", x.name, C.MANUAL, `phase1 ${x.phase1} not found`);
    for (const x of ctx.vpn.filter((v) => v.kind === "unsupported")) record(report, "vpn", x.name, C.MANUAL, `${x.reason}: rebuild as a route-based tunnel`);
  }

  function emitSystem(ctx, ci) {
    for (const s of ctx.system) {
      const ref = s.name || s.key;
      if (s.key === "hostname") { const h = s.value.replace(/[^A-Za-z0-9._-]/g, "-").slice(0, 31); put("dev", ci, ["system", "hostname"], h); record(report, "system", ref, h === s.value ? C.EXACT : C.APPROX, h === s.value ? "" : `sanitized to ${h}`); }
      else if (s.key === "dns") { if (s.servers[0]) put("dev", ci, ["system", "dns-setting", "servers", "primary"], s.servers[0]); if (s.servers[1]) put("dev", ci, ["system", "dns-setting", "servers", "secondary"], s.servers[1]); if (s.domain) put("dev", ci, ["system", "domain"], s.domain); record(report, "system", ref, s.servers.length ? C.EXACT : C.MANUAL, s.servers.length ? "" : "no DNS servers in source"); }
      else if (s.key === "ntp") {
        if (s.type === "custom" && s.servers.length) { put("dev", ci, ["system", "ntp-servers", "primary-ntp-server", "ntp-server-address"], s.servers[0]); if (s.servers[1]) put("dev", ci, ["system", "ntp-servers", "secondary-ntp-server", "ntp-server-address"], s.servers[1]); record(report, "system", ref, s.servers.length > 2 ? C.APPROX : C.EXACT, s.servers.length > 2 ? "PAN-OS takes two NTP servers" : ""); }
        else record(report, "system", ref, C.MANUAL, "FortiGuard NTP: set NTP servers in Device > Setup > Services");
      } else if (s.key === "timezone") {
        if (/\//.test(s.value)) { put("dev", ci, ["system", "timezone"], s.value); record(report, "system", ref, C.APPROX, "check the timezone name exists on PAN-OS"); }
        else record(report, "system", ref, C.MANUAL, SRC === "fortigate" ? `FortiOS timezone index ${s.value}: set the timezone on PAN-OS` : `timezone ${s.value}: set the matching PAN-OS timezone name`);
      } else if (s.key === "dhcp-server") {
        const t = T(s.interface);
        if (!isData(t)) { record(report, "system", ref, C.MANUAL, `DHCP server on unmapped interface ${s.interface}`); continue; }
        const sIf = ctx.interfaces.find((x) => x.name === s.interface);
        if (!sIf || !sIf.ip || sIf.mode === "dhcp") { record(report, "system", ref, C.MANUAL, `DHCP server on ${s.interface}, which has no static IP on the target: configure it after addressing the interface`); continue; }
        const d = ["dhcp", "interface", t, "server"]; const notes = [];
        put("net", ci, [...d, "mode"], "enabled");
        put("net", ci, [...d, "ip-pool"], s.ranges);
        if (s.gateway) put("net", ci, [...d, "option", "gateway"], s.gateway);
        if (s.netmask) put("net", ci, [...d, "option", "subnet-mask"], s.netmask);
        if (s.dns.length && s.dnsService === "specify") { put("net", ci, [...d, "option", "dns", "primary"], s.dns[0]); if (s.dns[1]) put("net", ci, [...d, "option", "dns", "secondary"], s.dns[1]); }
        else notes.push("FortiGate handed out itself / system DNS: set the DNS option (PAN-OS needs a DNS proxy for the same behavior)");
        if (s.domain) put("net", ci, [...d, "option", "dns-suffix"], s.domain);
        put("net", ci, [...d, "option", "lease", "timeout"], String(Math.max(1, Math.round(s.lease / 60))));
        s.reserved.forEach((r) => { if (r.ip && r.mac) put("net", ci, [...d, "reserved", r.ip, "mac"], r.mac); });
        record(report, "system", ref, notes.length ? C.APPROX : C.EXACT, notes.join("; "));
      } else if (s.key === "central-nat") record(report, "system", ref, C.APPROX, "central NAT mode: central-snat-map converted to NAT rules; VIPs as destination NAT");
      else if (s.key === "opmode") record(report, "system", ref, C.UNSUPPORTED, "transparent mode: rebuild as virtual-wire / layer2 on PAN-OS");
      else if (s.key === "ngfw-mode") record(report, "system", ref, C.MANUAL, "policy-based NGFW mode: policies with applications are disabled for review");
      else record(report, "system", ref, C.MANUAL, `${s.key} not converted`);
    }
    for (const m of ctx.management) {
      const ref = m.name ? `${m.key}:${m.name}` : m.key;
      if (m.key === "admin") { const th = m.trusthosts.filter((t) => !/^0\.0\.0\.0 0\.0\.0\.0$/.test(t)); record(report, "management", ref, C.MANUAL, `admin account (profile ${m.profile}): recreate; passwords are not migrated${th.length ? "; trusted hosts -> Permitted IP Addresses (set from console to avoid lock-out)" : ""}`); guide.push(`Admin ${m.name}: create the administrator on PAN-OS (role similar to FortiOS profile ${m.profile}).`); }
      else if (m.key.startsWith("snmp")) record(report, "management", ref, C.MANUAL, "SNMP: configure Device > Setup > Operations > SNMP Setup (community strings are not migrated)");
      else record(report, "management", ref, C.MANUAL, `${m.key}=${m.value}: PAN-OS management services are set on the MGT port`);
    }
    for (const l of ctx.logging) {
      if (l.key === "syslog") {
        const sp = ["log-settings", "syslog", "FCT-SYSLOG", "server", "syslog-1"];
        put("shared", ci, [...sp, "server"], l.server); put("shared", ci, [...sp, "transport"], l.mode === "reliable" ? "TCP" : "UDP");
        put("shared", ci, [...sp, "port"], String(l.port)); put("shared", ci, [...sp, "format"], "BSD"); put("shared", ci, [...sp, "facility"], /^(user|local[0-7])$/i.test(l.facility || "") ? `LOG_${String(l.facility).toUpperCase()}` : "LOG_USER");
        record(report, "logging", l.key, C.APPROX, "syslog server -> server profile FCT-SYSLOG + log forwarding profile FCT-LOGFWD on rules (traffic logs)");
      } else record(report, "logging", l.key, C.MANUAL, "not converted");
    }
    for (const h of ctx.ha) { record(report, "ha", h.key, C.MANUAL, `FortiGate HA ${h.mode}: build PAN-OS HA by hand after both units are converted`); guide.push(`HA: source runs FGCP ${h.mode}. Configure PAN-OS HA manually; it is never enabled automatically.`); }
  }

  for (const f of ir.findings) report.notes.push(f);
  guide.unshift("Review every rule whose description starts with FCT-REVIEW (they are emitted disabled).", "Paste into configure mode, run `validate full`, review `show config diff`, then commit.");
  const files = {};
  if (mode === "firewall" || mode === "both") files.firewall = render("firewall");
  if (mode === "panorama" || mode === "both") files.panorama = render("panorama");
  return { text: files.firewall || files.panorama, files, report, guide, plan };

  function render(target) {
    const out = [];
    if (target === "panorama") out.push(`set template ${q(tpl)} settings default-vsys vsys1`);
    for (const o of ops) {
      // Panorama's template schema has no vsys display-name (lab: "display-name unexpected here"); the VDOM->vsys map is in the report.
      if (target === "panorama" && o.scope === "vsys" && o.path[0] === "display-name") continue;
      const vs = vsysId(o.ci); let pre;
      if (target === "firewall") {
        if (o.scope === "vsys" && o.path[0] === "import" && !multi) continue; // single-vsys firewalls import interfaces implicitly
        pre = { dev: "set deviceconfig", net: "set network", vsys: multi ? `set vsys ${vs}` : "set", obj: multi ? `set vsys ${vs}` : "set", rule: multi ? `set vsys ${vs} rulebase` : "set rulebase", defrule: multi ? `set vsys ${vs} rulebase` : "set rulebase", shared: "set shared" }[o.scope];
      } else {
        const T0 = `set template ${q(tpl)} config`;
        pre = { dev: `${T0} devices localhost.localdomain deviceconfig`, net: `${T0} devices localhost.localdomain network`, vsys: `${T0} devices localhost.localdomain vsys ${vs}`, obj: `set device-group ${q(dgName(o.ci))}`,
          rule: `set device-group ${q(dgName(o.ci))} pre-rulebase`, defrule: `set device-group ${q(dgName(o.ci))} post-rulebase`, shared: `${T0} shared` }[o.scope];
      }
      out.push([pre, ...o.path.map(q), ...(o.value === undefined ? [] : [val(o.value)])].join(" "));
    }
    return out.join("\n") + (out.length ? "\n" : "");
  }
}
