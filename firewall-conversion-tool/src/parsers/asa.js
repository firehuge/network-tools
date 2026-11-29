// Cisco ASA (9.x, routed) running-config -> IR. Single context, or a multiple-context bundle (see splitContexts).
// ASA semantics that differ from zone firewalls and how they are modeled:
// - nameif = zone. Interface ACLs (access-group in) name only the ingress interface: the egress zone is derived from the
//   connected + static routes for the rule's destinations (approximate when it cannot be derived).
// - ACLs (8.3+) use real (untranslated) addresses. Rules to a static-NAT host on the NAT's mapped interface are rewritten to
//   the mapped address (pre-NAT, as PAN-OS rules and FortiOS VIPs expect).
// - Interfaces without an inbound ACL pass traffic to lower security levels: modeled as explicit allow rules.
// - Crypto-map (policy-based) VPNs become route-based: a tunnel interface, routes for the remote selectors and allow rules
//   for the selectors (sysopt connection permit-vpn lets decrypted traffic bypass the ACLs).
// - NAT order: manual NAT, then object NAT (static first, then smaller real address first), then after-auto manual NAT.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "asa";
export const label = "Cisco ASA (running-config, 9.x)";

export function detect(text) {
  const head = text.slice(0, 4000);
  if (/^NGFW Version \d/m.test(head) || /^access-list CSM_FW_ACL_ /m.test(text)) return false; // Firepower Threat Defense: parsers/ftd.js
  return /^ASA Version \d/m.test(head) || (/^\s*nameif \S+/m.test(text) && /^\s*security-level \d+/m.test(text) && /^access-list \S+ extended /m.test(text));
}

const PORTS = { aol: 5190, bgp: 179, chargen: 19, cifs: 3020, "citrix-ica": 1494, cmd: 514, ctiqbe: 2748, daytime: 13, discard: 9, domain: 53, echo: 7, exec: 512, finger: 79, ftp: 21, "ftp-data": 20,
  gopher: 70, h323: 1720, hostname: 101, http: 80, https: 443, ident: 113, imap4: 143, irc: 194, kerberos: 88, klogin: 543, kshell: 544, ldap: 389, ldaps: 636, login: 513, lotusnotes: 1352, lpd: 515,
  netbios: 139, "netbios-ssn": 139, "netbios-ns": 137, "netbios-dgm": 138, nfs: 2049, nntp: 119, ntp: 123, "pcanywhere-data": 5631, "pcanywhere-status": 5632, "pim-auto-rp": 496, pop2: 109, pop3: 110,
  pptp: 1723, radius: 1645, "radius-acct": 1646, rsh: 514, rtsp: 554, sip: 5060, smtp: 25, snmp: 161, snmptrap: 162, sqlnet: 1521, ssh: 22, sunrpc: 111, syslog: 514, tacacs: 49, talk: 517, telnet: 23,
  tftp: 69, uucp: 540, whois: 43, www: 80, xdmcp: 177, bootps: 67, bootpc: 68, isakmp: 500, "non500-isakmp": 4500, "mobile-ip": 434, "secureid-udp": 5510, vxlan: 4789, dnsix: 195, nameserver: 42,
  "kerberos-adm": 749, rip: 520, who: 513, biff: 512, "lpd-printer": 515 };
const ICMP = { "echo-reply": 0, unreachable: 3, "source-quench": 4, redirect: 5, "alternate-address": 6, echo: 8, "router-advertisement": 9, "router-solicitation": 10, "time-exceeded": 11,
  "parameter-problem": 12, "timestamp-request": 13, "timestamp-reply": 14, "information-request": 15, "information-reply": 16, "mask-request": 17, "mask-reply": 18, traceroute: 30, "conversion-error": 31, "mobile-redirect": 32 };
const PROTO = { ip: 0, icmp: 1, igmp: 2, tcp: 6, udp: 17, gre: 47, esp: 50, ah: 51, eigrp: 88, ospf: 89, pim: 103, sctp: 132, ipinip: 4, nos: 94, pcp: 108, snp: 109, "icmp6": 58, ipsec: 50, pptp: 47 };
const DAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
const portNum = (p) => (/^\d+$/.test(p) ? Number(p) : PORTS[String(p).toLowerCase()] ?? null);
const maskLen = (m) => { const n = A.ip2n(m); if (n === null) return null; const b = n.toString(2).padStart(32, "0"); return /^1*0*$/.test(b) ? b.indexOf("0") === -1 ? 32 : b.indexOf("0") : null; };
const isIp = (s) => A.ip2n(s) !== null;

// "block" config: top-level lines with indented children
function blocks(text) {
  const out = []; let cur = null;
  text.replace(/\r\n?/g, "\n").split("\n").forEach((raw, i) => {
    if (/^\s*(!|:)/.test(raw) || !raw.trim()) { if (/^!/.test(raw)) cur = null; return; }
    if (/^\s/.test(raw) && cur) { cur.kids.push({ line: raw.trim(), n: i + 1, depth: raw.match(/^\s*/)[0].length }); return; }
    cur = { line: raw.trim(), n: i + 1, kids: [] }; out.push(cur);
  });
  return out;
}

// Multiple-context mode: the system context holds only `context X` definitions; each context's policy lives in its own
// running-config. FCT reads one capture holding the system config first and then, per context, the `changeto context X`
// line followed by that context's `show running-config` (a terminal log of exactly those commands). Each part is parsed
// as one context (kind "context"); the system part only names the contexts.
export function splitContexts(text) {
  const marks = [...text.matchAll(/^(?:\S+[#>] ?)?changeto context (\S+)\s*$/gm)];
  if (!marks.length) return null;
  return marks.map((m, i) => ({ name: m[1], text: text.slice(m.index + m[0].length, i + 1 < marks.length ? marks[i + 1].index : text.length) }));
}

// opts.flavor "ftd": Firepower Threat Defense LINA running-config (same engine; FMC/FDM rules are an "advanced" global ACL)
export function parse(text, opts = {}) {
  const segs = opts.flavor === "ftd" ? null : splitContexts(text);
  if (!segs) return parseOne(text, opts);
  const sys = text.slice(0, text.search(/^(?:\S+[#>] ?)?changeto context /m));
  const declared = [...sys.matchAll(/^context (\S+)/gm)].map((m) => m[1]);
  const irs = segs.map((sg) => parseOne(sg.text, opts));
  const parts = irs.map((x) => ({ ctx: x.contexts[0], findings: x.findings }));
  const ir = irs[0]; ir.contexts = []; ir.findings = [];
  parts.forEach((x, i) => {
    const c = x.ctx; c.name = segs[i].name; c.kind = "context"; ir.contexts.push(c);
    ir.findings.push(...x.findings.map((f) => ({ ...f, context: segs[i].name, message: f.sourceLine ? `${f.message} (line ${f.sourceLine} of context ${segs[i].name})` : f.message, sourceLine: null })));
  });
  ir.source.version = ir.source.version || (sys.match(/^ASA Version (\S+)/m) || [])[1] || null;
  ir.source.hostname = (sys.match(/^hostname (\S+)/m) || [])[1] || ir.source.hostname;
  // VLAN tags of allocated subinterfaces are set in the system context only
  const sysVlan = new Map([...sys.matchAll(/^interface (\S+)\n((?:[ \t].*\n?)*)/gm)].map((m) => [m[1], Number((m[2].match(/^\s*vlan (\d+)/m) || [])[1])]).filter(([, v]) => v));
  for (const c of ir.contexts) for (const i of c.interfaces) if (i.kind === "vlan" && !i.vlanId && sysVlan.has(i.name)) i.vlanId = sysVlan.get(i.name);
  ir.findings.unshift({ severity: "info", section: "system", context: segs[0].name, ref: "multiple-context", message: `multiple-context bundle: ${segs.length} contexts (${segs.map((x) => x.name).join(", ")})`, sourceLine: null });
  const seen = new Map(); for (const c of ir.contexts) for (const i of c.interfaces) if (i.kind !== "tunnel") seen.set(i.name, [...(seen.get(i.name) || []), c.name]);
  for (const [n, cs] of seen) if (cs.length > 1) ir.findings.push({ severity: "warning", section: "interfaces", context: cs[0], ref: n, message: `shared interface ${n} in contexts ${cs.join(", ")}: one target port can belong to one vsys / VDOM; it is mapped once, map the other contexts by hand`, sourceLine: null });
  for (const d of declared.filter((d) => !segs.some((x) => x.name === d))) ir.findings.push({ severity: "warning", section: "system", context: d, ref: "multiple-context", message: `context ${d} is defined in the system config but its running-config is not in the bundle: not converted`, sourceLine: null });
  return ir;
}

function parseOne(text, opts) {
  const FTD = opts.flavor === "ftd";
  const B = blocks(text);
  const ver = (text.match(/^(?:ASA|NGFW) Version (\S+)/m) || [])[1] || null;
  const ir = emptyIR({ vendor: FTD ? "ftd" : "asa", format: "cli", version: ver });
  const ctx = emptyContext("system", "single"); ir.contexts.push(ctx);
  const finding = (section, ref, message, severity = "warning", line = null) => ir.findings.push({ severity, section, context: ctx.name, ref, message, sourceLine: line });
  const X = { asa: {} };
  if (/^mode multiple/m.test(text) || /^context \S+/m.test(text)) finding("system", "multiple-context", "multiple-context system config without context configs: capture `changeto context X` + `show running-config` for each context into the same file (see docs/ASA.md)", "error");
  if (/^firewall transparent/m.test(text)) finding("system", "transparent", "transparent (layer 2) firewall mode: not converted", "error");

  const names = new Map(); // name -> ip
  for (const b of B) { const m = b.line.match(/^name (\S+) (\S+)/); if (m && isIp(m[1])) names.set(m[2], m[1]); }
  const hostOf = (s) => (names.has(s) ? names.get(s) : s);

  // ---------- system ----------
  const top = (re) => B.filter((b) => re.test(b.line));
  const hn = top(/^hostname /)[0]; if (hn) { ctx.system.push({ key: "hostname", value: hn.line.split(" ")[1], vendorExt: X }); ir.source.hostname = hn.line.split(" ")[1]; }
  const dom = (top(/^domain-name /)[0] || { line: "" }).line.split(" ")[1] || null;
  const dnsSrv = top(/^dns server-group DefaultDNS/).flatMap((b) => b.kids.filter((k) => /^name-server /.test(k.line)).map((k) => hostOf(k.line.split(" ")[1])));
  if (dnsSrv.length || dom) ctx.system.push({ key: "dns", servers: dnsSrv, domain: dom, vendorExt: X });
  const ntp = top(/^ntp server /).map((b) => hostOf(b.line.split(" ")[2]));
  if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: X });
  const tz = top(/^clock timezone /)[0]; if (tz) ctx.system.push({ key: "timezone", value: tz.line.split(" ").slice(2).join(" "), vendorExt: X });
  const ban = top(/^banner (motd|login) /); if (ban.length) ctx.management.push({ key: "login-banner", value: ban.map((b) => b.line.replace(/^banner \S+ /, "")).join("\n"), vendorExt: X });
  for (const b of top(/^username /)) ctx.users.push({ kind: "local-user", name: b.line.split(" ")[1], vendorExt: X });
  if (top(/^failover$/).length || top(/^failover lan unit/).length) ctx.ha.push({ key: "ha", mode: "a-p", group: null, hbdev: [], monitor: [], vendorExt: X });
  for (const b of top(/^logging host /)) { const t = b.line.split(" "); ctx.logging.push({ key: "syslog", server: hostOf(t[3]), port: (b.line.match(/udp\/(\d+)|tcp\/(\d+)/) || [])[1] || "514", mode: /tcp\//.test(b.line) ? "tcp" : "udp", facility: "local4", vendorExt: { asa: { nameif: t[2] } } }); }

  // ---------- interfaces ----------
  const ifByNameif = new Map(); const level = new Map(); const mgmtOnly = new Set();
  for (const b of top(/^interface /)) {
    const name = b.line.slice(10).trim(); const kv = (re) => { const k = b.kids.find((x) => re.test(x.line)); return k ? k.line : null; };
    const nameif = (kv(/^nameif /) || "").split(" ")[1] || null;
    const ipl = kv(/^ip address /);
    const kind = /^Port-channel\d+$/i.test(name) ? "aggregate" : /^Tunnel\d+/i.test(name) ? "tunnel" : /\.\d+$/.test(name) ? "vlan" : /^(Loopback)/i.test(name) ? "loopback" : /^(BVI|Redundant)/i.test(name) ? "unsupported" : "physical";
    let ip = null, mode = "static";
    if (ipl) { const t = ipl.split(" "); if (t[2] === "dhcp") mode = "dhcp"; else if (t[2] === "pppoe") mode = "pppoe"; else if (isIp(t[2]) && maskLen(t[3]) !== null) ip = `${t[2]}/${maskLen(t[3])}`; }
    const it = { name, kind, alias: nameif || "", description: (kv(/^description /) || "").replace(/^description /, ""), status: kv(/^shutdown$/) ? "down" : "up", mode, ip, secondary: [], allowaccess: [],
      vlanId: kind === "vlan" ? Number((kv(/^vlan \d+/) || "vlan 0").split(" ")[1]) || null : null, parent: kind === "vlan" ? name.replace(/\.\d+$/, "") : null, members: [], mtu: null, remoteIp: null,
      vendorExt: { asa: { nameif, securityLevel: null } } };
    const sl = kv(/^security-level \d+/); if (nameif) { const lv = sl ? Number(sl.split(" ")[1]) : nameif === "inside" ? 100 : 0; level.set(nameif, lv); it.vendorExt.asa.securityLevel = lv; ifByNameif.set(nameif, it); }
    if (kv(/^management-only/)) { it.role = "mgmt"; if (nameif) mgmtOnly.add(nameif); }
    const cg = kv(/^channel-group \d+/); if (cg) it.vendorExt.asa.channelGroup = Number(cg.split(" ")[1]);
    if (kind === "tunnel") { it.vendorExt.asa.tunnel = { source: (kv(/^tunnel source interface /) || "").split(" ").pop(), destination: (kv(/^tunnel destination /) || "").split(" ").pop(), profile: (kv(/^tunnel protection ipsec profile /) || "").split(" ").pop() }; if (ip && ip.endsWith("/30")) { it.ip = ip; } }
    if (kind === "unsupported") it.unsupportedMode = `${name.replace(/\d.*/, "")} interface`;
    if (kind === "loopback") finding("interfaces", name, "ASA loopback interface (management use only on ASA)", "info");
    ctx.interfaces.push(it);
  }
  for (const it of ctx.interfaces.filter((i) => i.kind === "aggregate")) { const g = Number(it.name.replace(/\D+/g, "")); it.members = ctx.interfaces.filter((x) => x.vendorExt.asa.channelGroup === g).map((x) => x.name); }
  const ifOf = (nameif) => (ifByNameif.get(nameif) || {}).name || null;
  for (const [n, it] of ifByNameif) ctx.zones.push({ name: n, interfaces: [it.name], intrazone: /^same-security-traffic permit intra-interface/m.test(text) ? "allow" : "deny", description: `ASA nameif ${n}, security-level ${level.get(n)}`, mode: "layer3", vendorExt: { asa: { securityLevel: level.get(n) } } });
  // management access (http / ssh / telnet <net> <mask> <nameif>)
  for (const b of top(/^(http|ssh|telnet) \d+\.\d+\.\d+\.\d+ \S+ \S+$/)) {
    const [svc, , , nif] = b.line.split(" "); const it = ifByNameif.get(nif); if (!it) continue;
    const k = svc === "http" ? "https" : svc; if (!it.allowaccess.includes(k)) it.allowaccess.push(k);
  }
  for (const it of ctx.interfaces) if (it.allowaccess.length && !it.allowaccess.includes("ping")) it.allowaccess.unshift("ping");
  if (ctx.interfaces.some((i) => i.allowaccess.length)) ctx.management.push({ key: "admin-access", value: "ASA http/ssh access lists -> interface management access; the permitted source subnets are not carried over", vendorExt: X });

  // ---------- objects ----------
  const addrNames = new Set();
  const addAddr = (a) => { if (addrNames.has(a.name)) return a.name; addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: X, ...a }); return a.name; };
  const objNat = []; // { obj, line, kids... }
  for (const [n, ip] of names) addAddr({ name: n, type: "ip-netmask", value: `${ip}/32`, vendorExt: { asa: { origin: "name" } } });
  for (const b of top(/^object network /)) {
    const n = b.line.split(" ")[2]; const desc = (b.kids.find((k) => /^description /.test(k.line)) || { line: "" }).line.replace(/^description /, "");
    const d = b.kids.find((k) => /^(host|subnet|range|fqdn) /.test(k.line));
    if (!d) { if (!b.kids.some((k) => /^nat /.test(k.line))) finding("addresses", n, "object network without host/subnet/range/fqdn"); }
    else {
      const t = d.line.split(" ");
      if (t[0] === "host") addAddr({ name: n, type: t[1].includes(":") ? "unsupported" : "ip-netmask", value: `${t[1]}/32`, description: desc });
      else if (t[0] === "subnet") addAddr(t[1].includes(":") ? { name: n, type: "unsupported", value: t[1], description: desc } : { name: n, type: "ip-netmask", value: `${t[1]}/${maskLen(t[2])}`, description: desc });
      else if (t[0] === "range") addAddr({ name: n, type: "ip-range", value: `${t[1]}-${t[2]}`, description: desc });
      else addAddr({ name: n, type: "fqdn", value: t[t.length - 1], description: desc });
      if (/:/.test(t[1] || "")) finding("addresses", n, "IPv6 object: not converted yet");
    }
    for (const k of b.kids.filter((x) => /^nat /.test(x.line))) objNat.push({ obj: n, line: k.line, n: k.n });
  }
  const inlineAddr = (ip, mask) => { const p = mask ? maskLen(mask) : 32; const nm = p === 32 ? `H-${ip}` : `N-${ip}-${p}`; return addAddr({ name: nm, type: "ip-netmask", value: `${A.n2ip(A.ip2n(ip) & (p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0))}/${p}`, vendorExt: { asa: { derived: true } } }); };
  const groups = new Map(); // network groups
  for (const b of top(/^object-group network /)) {
    const n = b.line.split(" ")[2]; const members = [];
    for (const k of b.kids) {
      const t = k.line.split(" ");
      if (t[0] === "network-object" && t[1] === "object") members.push(t[2]);
      else if (t[0] === "network-object" && t[1] === "host") members.push(names.has(t[2]) ? t[2] : inlineAddr(t[2]));
      else if (t[0] === "network-object" && isIp(hostOf(t[1]))) members.push(inlineAddr(hostOf(t[1]), t[2]));
      else if (t[0] === "group-object") members.push(t[1]);
      else if (t[0] !== "description") finding("addressGroups", n, `member not converted: ${k.line}`);
    }
    groups.set(n, true);
    ctx.addressGroups.push({ name: n, members, exclude: [], description: (b.kids.find((k) => /^description /.test(k.line)) || { line: "" }).line.replace(/^description /, ""), vendorExt: X });
  }
  // services
  const svcNames = new Set(); const svcGroupNames = new Set();
  const addSvc = (s) => { if (svcNames.has(s.name)) return s.name; svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: X, ...s }); return s.name; };
  const portSpec = (t, i) => { // eq/lt/gt/neq/range at t[i] -> { spec, used }
    const op = t[i];
    if (op === "eq") return { spec: String(portNum(t[i + 1])), used: 2, ok: portNum(t[i + 1]) !== null };
    if (op === "range") return { spec: `${portNum(t[i + 1])}-${portNum(t[i + 2])}`, used: 3, ok: portNum(t[i + 1]) !== null && portNum(t[i + 2]) !== null };
    if (op === "lt") return { spec: `1-${portNum(t[i + 1]) - 1}`, used: 2, ok: portNum(t[i + 1]) !== null };
    if (op === "gt") return { spec: `${portNum(t[i + 1]) + 1}-65535`, used: 2, ok: portNum(t[i + 1]) !== null };
    if (op === "neq") { const p = portNum(t[i + 1]); return { spec: `1-${p - 1},${p + 1}-65535`, used: 2, ok: p !== null, neq: true }; }
    return null;
  };
  const svcFrom = (name, proto, src, dst, icmpType = null) => {
    if (proto === "tcp" || proto === "udp" || proto === "sctp" || proto === "tcp-udp") {
      const s = { name, protocol: "ports", tcp: [], udp: [], sctp: [] };
      const ent = (dst || "1-65535").split(",").map((d) => ({ dst: d, src: src || null }));
      if (proto === "tcp-udp") { s.tcp = ent; s.udp = ent.map((e) => ({ ...e })); } else s[proto] = ent;
      return s;
    }
    if (proto === "icmp" || proto === "icmp6") return { name, protocol: proto, icmpType, icmpCode: null };
    const num = /^\d+$/.test(proto) ? Number(proto) : PROTO[proto];
    return num === undefined ? { name, protocol: "unsupported", raw: proto } : { name, protocol: "ip", ipProtocol: num };
  };
  const synthName = (proto, src, dst, icmpType) => [proto.toUpperCase(), src ? `src${src}` : "", dst || "", icmpType !== null && icmpType !== undefined ? (Object.entries(ICMP).find(([, v]) => v === icmpType) || [String(icmpType)])[0] : ""].filter(Boolean).join("-").replace(/,/g, "_");
  const synthSvc = (proto, src, dst, icmpType = null) => { const n = synthName(proto, src, dst, icmpType); if (!svcNames.has(n)) addSvc({ ...svcFrom(n, proto, src, dst, icmpType), vendorExt: { asa: { derived: true } } }); return n; };
  for (const b of top(/^object service /)) {
    const n = b.line.split(" ")[2]; const d = b.kids.find((k) => /^service /.test(k.line)); const desc = (b.kids.find((k) => /^description /.test(k.line)) || { line: "" }).line.replace(/^description /, "");
    if (!d) { finding("services", n, "object service without a service line"); continue; }
    const t = d.line.split(" "); const proto = t[1]; let src = null, dst = null, icmpType = null; let i = 2;
    while (i < t.length) { if (t[i] === "source" || t[i] === "destination") { const ps = portSpec(t, i + 1); if (ps) { if (t[i] === "source") src = ps.spec; else dst = ps.spec; i += 1 + ps.used; continue; } } if ((proto === "icmp" || proto === "icmp6") && ICMP[t[i]] !== undefined) icmpType = ICMP[t[i]]; i++; }
    addSvc({ ...svcFrom(n, proto, src, dst, icmpType), description: desc });
  }
  const portGroups = new Map(); // port-object groups: name -> { protos, spec[] }
  for (const b of top(/^object-group service /)) {
    const t0 = b.line.split(" "); const n = t0[2]; const type = t0[3] || null;
    if (type) { // tcp | udp | tcp-udp port group
      const specs = b.kids.filter((k) => /^port-object /.test(k.line)).map((k) => portSpec(k.line.split(" "), 1)).filter((x) => x && x.ok).map((x) => x.spec);
      const s = svcFrom(n, type, null, specs.join(",")); addSvc(s); portGroups.set(n, { type, specs });
      for (const k of b.kids.filter((x) => /^group-object /.test(x.line))) finding("services", n, `nested port group ${k.line.split(" ")[1]}: flattened members only from this group`);
      continue;
    }
    const members = [];
    for (const k of b.kids) {
      const t = k.line.split(" ");
      if (t[0] === "service-object" && t[1] === "object") members.push(t[2]);
      else if (t[0] === "service-object") {
        const proto = t[1]; let src = null, dst = null, icmpType = null; let i = 2;
        while (i < t.length) { if (t[i] === "source" || t[i] === "destination") { const ps = portSpec(t, i + 1); if (ps) { if (t[i] === "source") src = ps.spec; else dst = ps.spec; i += 1 + ps.used; continue; } } else if (portSpec(t, i)) { dst = portSpec(t, i).spec; i += portSpec(t, i).used; continue; } if ((proto === "icmp" || proto === "icmp6") && ICMP[t[i]] !== undefined) icmpType = ICMP[t[i]]; i++; }
        members.push(synthSvc(proto, src, dst, icmpType));
      } else if (t[0] === "group-object") members.push(t[1]);
      else if (t[0] !== "description") finding("serviceGroups", n, `member not converted: ${k.line}`);
    }
    svcGroupNames.add(n); ctx.serviceGroups.push({ name: n, members, description: "", vendorExt: X });
  }
  const protoGroups = new Map();
  for (const b of top(/^object-group protocol /)) protoGroups.set(b.line.split(" ")[2], b.kids.filter((k) => /^protocol-object /.test(k.line)).map((k) => k.line.split(" ")[1]));
  const icmpGroups = new Map();
  for (const b of top(/^object-group icmp-type /)) icmpGroups.set(b.line.split(" ")[2], b.kids.filter((k) => /^icmp-object /.test(k.line)).map((k) => ICMP[k.line.split(" ")[1]] ?? Number(k.line.split(" ")[1])));
  for (const b of top(/^object-group (user|security|network-service) /)) finding("addressGroups", b.line.split(" ")[2], `object-group ${b.line.split(" ")[1]}: not converted`);

  // ---------- time ranges ----------
  for (const b of top(/^time-range /)) {
    const n = b.line.split(" ")[1]; const per = b.kids.filter((k) => /^periodic /.test(k.line)); const abs = b.kids.find((k) => /^absolute /.test(k.line));
    const hm = (s) => { const [h, m] = s.split(":"); return `${h.padStart(2, "0")}:${m}`; };
    if (abs && !per.length) {
      const m = abs.line.match(/start (\d+:\d+) (\d+) (\w+) (\d{4})(?: end (\d+:\d+) (\d+) (\w+) (\d{4}))?/);
      if (m && m[5]) { const d = (dd, mo, y) => `${y}/${String(MONTHS.indexOf(mo.toLowerCase()) + 1).padStart(2, "0")}/${dd.padStart(2, "0")}`; ctx.schedules.push({ name: n, type: "onetime", start: `${hm(m[1])} ${d(m[2], m[3], m[4])}`, end: `${hm(m[5])} ${d(m[6], m[7], m[8])}`, vendorExt: X }); }
      else { ctx.schedules.push({ name: n, type: "unsupported", vendorExt: X }); finding("schedules", n, "absolute time-range without an end: not converted"); }
      continue;
    }
    const wins = [];
    for (const p of per) {
      const m = p.line.match(/^periodic (.+?) (\d+:\d+) to (\d+:\d+)$/);
      if (!m) { finding("schedules", n, `periodic entry not converted: ${p.line}`); continue; }
      const dl = m[1].toLowerCase().split(" "); const days = dl.flatMap((x) => (x === "daily" ? DAYS : x === "weekdays" ? DAYS.slice(1, 6) : x === "weekend" ? ["saturday", "sunday"] : DAYS.includes(x) ? [x] : []));
      wins.push({ days, start: hm(m[2]), end: hm(m[3]) });
    }
    if (abs) finding("schedules", n, "time-range has both absolute and periodic parts: only the periodic part is used");
    if (wins.length === 1) ctx.schedules.push({ name: n, type: "recurring", days: wins[0].days, start: wins[0].start, end: wins[0].end, vendorExt: X });
    else if (wins.length > 1) { const subs = wins.map((w, i) => ({ name: `${n}-${i + 1}`, type: "recurring", days: w.days, start: w.start, end: w.end, derived: n, vendorExt: X })); ctx.schedules.push(...subs, { name: n, type: "group", members: subs.map((s) => s.name), vendorExt: X }); }
    else ctx.schedules.push({ name: n, type: "unsupported", vendorExt: X });
  }

  // ---------- routes ----------
  for (const b of top(/^route \S+ \d+\.\d+\.\d+\.\d+ \d+\.\d+\.\d+\.\d+/)) {
    const t = b.line.split(" "); const nif = t[1]; const pl = maskLen(t[3]); const dst = `${t[2]}/${pl}`;
    const isNull = /^null0$/i.test(nif);
    const gw = isNull ? null : hostOf(t[4]); const dist = Number((isNull ? t[4] : t[5]) || 1) || 1;
    ctx.routes.push({ name: `route-${ctx.routes.length + 1}`, vr: "default", destination: dst, gateway: gw, interface: isNull ? null : ifOf(nif), distance: dist, priority: 0, blackhole: isNull, enabled: true, comment: "",
      vendorExt: { asa: { nameif: nif, tunneled: /tunneled/.test(b.line) } } });
    if (/tunneled/.test(b.line)) finding("routes", dst, "tunneled default route (VPN clients): not converted");
  }
  const bgp = top(/^router bgp /)[0];
  if (bgp) {
    const b2 = { kind: "bgp", name: "bgp", as: bgp.line.split(" ")[2], routerId: null, neighbors: [], networks: [], redistribute: [], vendorExt: X };
    for (const k of bgp.kids) {
      let m;
      if ((m = k.line.match(/^neighbor (\S+) remote-as (\d+)/))) b2.neighbors.push({ ip: m[1], remoteAs: m[2], description: "", multihop: false, updateSource: null });
      else if ((m = k.line.match(/^network (\S+) mask (\S+)/))) b2.networks.push(`${m[1]}/${maskLen(m[2])}`);
      else if ((m = k.line.match(/^redistribute (\S+)/))) b2.redistribute.push({ source: m[1], routeMap: null });
      else if ((m = k.line.match(/^bgp router-id (\S+)/))) b2.routerId = m[1];
    }
    ctx.dynamicRouting.push(b2);
  }
  for (const b of top(/^router (ospf|eigrp|rip|isis)/)) ctx.dynamicRouting.push({ kind: b.line.split(" ")[1], name: b.line, unsupported: true, vendorExt: X });

  // ---------- route lookup (egress zone for interface ACLs) ----------
  const table = [];
  // management-only interfaces use their own routing table (ASA 9.5+): not part of the data-plane lookup
  for (const it of ctx.interfaces) { const nif = it.vendorExt.asa.nameif; if (nif && it.ip && !mgmtOnly.has(nif)) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), nif }); } }
  const routeNif = (r) => r.vendorExt.asa.nameif;
  const addRoute = (dst, nif) => { const r = A.cidrRange(dst); if (r) table.push({ r, len: Number(dst.split("/")[1]), nif }); };
  for (const r of ctx.routes) if (!r.blackhole && !mgmtOnly.has(routeNif(r))) addRoute(r.destination, routeNif(r));
  const lookup = (span) => { let best = null; for (const t of table) if (span[0] >= t.r[0] && span[1] <= t.r[1] && (!best || t.len > best.len)) best = t; return best ? best.nif : null; };
  const egress = (dstNames) => {
    const spans = A.expand(ctx, dstNames); if (!spans || A.isAny(spans)) return null;
    const out = new Set(); for (const s of spans) { const n = lookup(s); if (!n) return null; out.add(n); } return [...out];
  };

  // ---------- VPN ----------
  const ikePol = []; // {enc[], integ[], group[], prf, lifetime, ver}
  for (const b of top(/^crypto ikev2 policy /)) {
    const kv = (k) => b.kids.filter((x) => x.line.startsWith(`${k} `)).flatMap((x) => x.line.split(" ").slice(1));
    ikePol.push({ ver: "2", enc: kv("encryption"), integ: kv("integrity"), group: kv("group"), lifetime: Number((b.kids.find((x) => /^lifetime seconds/.test(x.line)) || { line: "lifetime seconds 86400" }).line.split(" ")[2]) });
  }
  for (const b of top(/^crypto ikev1 policy /)) {
    const kv = (k) => (b.kids.find((x) => x.line.startsWith(`${k} `)) || { line: "" }).line.split(" ").slice(1);
    ikePol.push({ ver: "1", enc: kv("encryption").length ? kv("encryption") : ["3des"], integ: kv("hash").length ? kv("hash") : ["sha"], group: kv("group").length ? kv("group") : ["2"], lifetime: Number(kv("lifetime")[0] || 86400) });
  }
  const ENC = { "aes-256": "aes256", "aes-192": "aes192", aes: "aes128", "aes-128": "aes128", "aes-gcm-256": "aes256gcm", "aes-gcm-192": "aes192gcm", "aes-gcm": "aes128gcm", "aes-gcm-128": "aes128gcm", "3des": "3des", des: "des" };
  const INT = { sha512: "sha512", sha384: "sha384", sha256: "sha256", sha: "sha1", sha1: "sha1", md5: "md5", "sha-512": "sha512", "sha-384": "sha384", "sha-256": "sha256", "sha-1": "sha1", "md5-hmac": "md5", null: null };
  const combo = (encs, ints) => { const out = []; for (const e of encs.map((x) => ENC[x] || x)) { if (/gcm/.test(e)) { out.push(e); continue; } for (const i of ints.map((x) => INT[x]).filter(Boolean)) out.push(`${e}-${i}`); } return [...new Set(out)]; };
  const ikeProps = (ver) => { const ps = ikePol.filter((p) => p.ver === ver); return { proposals: [...new Set(ps.flatMap((p) => combo(p.enc, p.integ)))], dh: [...new Set(ps.flatMap((p) => p.group))], life: ps.length ? ps[0].lifetime : 86400 }; };
  const espProps = new Map();
  for (const b of top(/^crypto ipsec ikev2 ipsec-proposal /)) {
    const n = b.line.split(" ")[4]; const enc = b.kids.filter((k) => /^protocol esp encryption /.test(k.line)).flatMap((k) => k.line.split(" ").slice(3)); const integ = b.kids.filter((k) => /^protocol esp integrity /.test(k.line)).flatMap((k) => k.line.split(" ").slice(3));
    espProps.set(`2:${n}`, combo(enc, integ.length ? integ : ["null"]));
  }
  const TS = { "esp-aes-256": "aes256", "esp-aes-192": "aes192", "esp-aes": "aes128", "esp-3des": "3des", "esp-des": "des", "esp-sha-hmac": "sha1", "esp-sha256-hmac": "sha256", "esp-sha384-hmac": "sha384", "esp-sha512-hmac": "sha512", "esp-md5-hmac": "md5" };
  for (const b of top(/^crypto ipsec ikev1 transform-set /)) { const t = b.line.split(" "); const e = t.slice(5).map((x) => TS[x]).filter(Boolean); const enc = e.filter((x) => /aes|des/.test(x)); const int = e.filter((x) => /sha|md5/.test(x)); espProps.set(`1:${t[4]}`, enc.flatMap((x) => int.map((y) => `${x}-${y}`))); }
  const ipsecProfiles = new Map();
  for (const b of top(/^crypto ipsec profile /)) { const n = b.line.split(" ")[3]; const g = (re) => (b.kids.find((k) => re.test(k.line)) || { line: "" }).line.split(" "); ipsecProfiles.set(n, { proposals: g(/^set ikev2 ipsec-proposal /).slice(3), ts: g(/^set ikev1 transform-set /).slice(3), pfs: g(/^set pfs/)[2] || null, life: Number(g(/^set security-association lifetime seconds/)[4] || 28800) }); }
  const tgroups = new Map();
  for (const b of top(/^tunnel-group \S+ (type|ipsec-attributes)/)) { const n = b.line.split(" ")[1]; const g = tgroups.get(n) || { type: null, psk: false, cert: false }; if (/ type /.test(b.line)) g.type = b.line.split(" ")[3]; for (const k of b.kids) { if (/pre-shared-key/.test(k.line)) g.psk = true; if (/certificate/.test(k.line)) g.cert = true; } tgroups.set(n, g); }
  const cryptoAcls = new Set();
  const maps = new Map(); // "MAP seq" -> settings
  for (const b of top(/^crypto map \S+ \d+ /)) { const t = b.line.split(" "); const k = `${t[2]} ${t[3]}`; const m = maps.get(k) || { map: t[2], seq: t[3] }; const rest = t.slice(4).join(" ");
    let x; if ((x = rest.match(/^match address (\S+)/))) { m.acl = x[1]; cryptoAcls.add(x[1]); } else if ((x = rest.match(/^set peer (.+)$/))) m.peers = x[1].split(" "); else if ((x = rest.match(/^set ikev2 ipsec-proposal (.+)$/))) m.p2 = x[1].split(" ");
    else if ((x = rest.match(/^set ikev1 transform-set (.+)$/))) m.ts = x[1].split(" "); else if ((x = rest.match(/^set pfs ?(\S*)/))) m.pfs = x[1] || "group2"; else if ((x = rest.match(/^set security-association lifetime seconds (\d+)/))) m.life = Number(x[1]);
    else if ((x = rest.match(/^set connection-type (\S+)/))) m.conn = x[1]; else if (/^set (nat-t-disable|reverse-route)/.test(rest)) m[rest.split(" ")[1]] = true; maps.set(k, m); }
  const mapIf = new Map(top(/^crypto map \S+ interface \S+/).map((b) => [b.line.split(" ")[2], b.line.split(" ")[4]]));
  // ACL lines by name (needed for crypto selectors and access-groups)
  const acls = new Map();
  for (const b of top(/^access-list \S+ /)) { const n = b.line.split(" ")[1]; if (!acls.has(n)) acls.set(n, []); acls.get(n).push(b); }

  const vpnZone = []; const vpnRemote = []; // remote crypto selectors per crypto-map interface
  // ---------- ACE parsing ----------
  function parseAce(line) {
    let t = line.split(" ").filter(Boolean); const res = { remark: null };
    t = t.slice(2); if (t[0] === "line") t = t.slice(2);
    if (t[0] === "remark") return { remark: line.replace(/^access-list \S+ (line \d+ )?remark ?/, "") };
    if (t[0] !== "extended" && t[0] !== "advanced") return { skip: t[0] };
    t = t.slice(1); res.action = t.shift();
    if (res.action === "trust") { res.trust = true; res.action = "permit"; } // FTD trust/fastpath: allowed without Snort inspection
    let protos = [], svcRef = null, svcGroupRef = null;
    const p = t.shift();
    if (p === "object-group") { const g = t.shift(); if (protoGroups.has(g)) protos = protoGroups.get(g); else if (svcGroupNames.has(g)) svcGroupRef = g; else if (svcNames.has(g)) svcRef = g; else return { error: `unknown object-group ${g}` }; }
    else if (p === "object") { const o = t.shift(); if (svcNames.has(o)) svcRef = o; else return { error: `unknown service object ${o}` }; }
    else protos = [p];
    const addrTok = () => {
      const a = t.shift();
      if (a === "any" || a === "any4") return "any";
      if (a === "any6") return { error: "IPv6 any6" };
      if (a === "host") { const h = t.shift(); return names.has(h) ? h : inlineAddr(hostOf(h)); }
      if (a === "object" || a === "object-group") return t.shift();
      if (a === "interface") { const nif = t.shift(); const it = ifByNameif.get(nif); return it && it.ip ? addAddr({ name: `IF-${nif}`, type: "ip-netmask", value: `${it.ip.split("/")[0]}/32`, vendorExt: { asa: { derived: true } } }) : { error: `interface ${nif} has no static IP` }; }
      if (a === "object-group-user" || a === "user" || a === "user-group" || a === "object-group-security" || a === "security-group") { t.shift(); return { user: true }; }
      if (isIp(hostOf(a)) && isIp(t[0])) return inlineAddr(hostOf(a), t.shift());
      return { error: `address ${a} not understood` };
    };
    const ports = () => { if (["eq", "lt", "gt", "neq", "range"].includes(t[0])) { const ps = portSpec(t, 0); t = t.slice(ps.used); return ps; } if (t[0] === "object-group" && portGroups.has(t[1])) { const g = t[1]; t = t.slice(2); return { group: g }; } return null; };
    const ifc = () => { if (t[0] === "ifc") { const n = t[1]; t = t.slice(2); return n; } if (t[0] === "any-ifc") { t = t.slice(1); } return null; };
    res.srcIf = ifc();
    let src = addrTok(); if (src && src.user) src = addrTok();
    const sp = (protos.length || svcRef) ? ports() : null;
    res.dstIf = ifc();
    let dst = addrTok(); if (dst && dst.user) dst = addrTok();
    const dp = ports();
    let icmpType = null, icmpGroup = null;
    if (protos.some((x) => x === "icmp" || x === "icmp6")) { if (t[0] && ICMP[t[0]] !== undefined) icmpType = ICMP[t.shift()]; else if (t[0] && /^\d+$/.test(t[0])) icmpType = Number(t.shift()); else if (t[0] === "object-group" && icmpGroups.has(t[1])) { icmpGroup = t[1]; t = t.slice(2); } }
    const ri = t.indexOf("rule-id"); res.ruleId = ri >= 0 ? t[ri + 1] : null;
    res.log = t.includes("log") || t.includes("event-log"); res.inactive = t.includes("inactive"); const tr = t.indexOf("time-range"); res.timeRange = tr >= 0 ? t[tr + 1] : null;
    for (const x of [src, dst]) if (x && x.error) return { error: x.error };
    res.src = src; res.dst = dst;
    // services
    const svcs = [];
    if (svcRef) svcs.push(svcRef); else if (svcGroupRef) svcs.push(svcGroupRef);
    else for (const pr of protos) {
      if (pr === "ip") { svcs.length = 0; svcs.push("any"); break; }
      if (pr === "tcp" || pr === "udp" || pr === "sctp") {
        if (dp && dp.group && !sp) { const g = portGroups.get(dp.group); if (g.type === pr || g.type === "tcp-udp") svcs.push(protos.length === 1 && g.type === pr ? dp.group : synthSvc(pr, null, g.specs.join(","))); continue; }
        if (sp && sp.group) return { error: "source port object-group not supported" };
        svcs.push(sp || dp ? synthSvc(pr, sp ? sp.spec : null, dp && !dp.group ? dp.spec : null) : synthSvc(pr, null, null));
      } else if (pr === "icmp" || pr === "icmp6") { if (icmpGroup) svcs.push(...icmpGroups.get(icmpGroup).map((ty) => synthSvc(pr, null, null, ty))); else svcs.push(synthSvc(pr, null, null, icmpType)); }
      else svcs.push(synthSvc(pr, null, null));
    }
    res.services = svcs.includes("any") ? ["any"] : [...new Set(svcs)];
    res.userMatch = !!(src && src.user);
    return res;
  }

  // crypto-map VPNs
  const sysoptVpn = !/^no sysopt connection permit-vpn/m.test(text);
  for (const [, m] of maps) {
    const nif = mapIf.get(m.map); if (!nif || !m.peers) { finding("vpn", `${m.map} ${m.seq}`, "crypto map entry without interface or peer (dynamic map?): not converted"); continue; }
    const peer = m.peers[0]; const tg = tgroups.get(peer) || {}; const ver = m.p2 ? "2" : "1"; const ik = ikeProps(ver);
    const name = `${m.map}-${m.seq}`.slice(0, 31); const tif = `vpn-${m.seq}-${peer}`;
    ctx.interfaces.push({ name: tif, kind: "tunnel", alias: "", description: `ASA crypto map ${m.map} ${m.seq} peer ${peer}`, status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, synthetic: true, vendorExt: { asa: { nameif: null, cryptoMap: name } } });
    vpnZone.push(tif);
    ctx.vpn.push({ kind: "ike-gateway", name, interface: ifOf(nif), localIp: null, remoteGw: peer, type: "static", ikeVersion: ver, ikeVersionRaw: `ikev${ver}`, mode: "main", proposals: ik.proposals, dhGroups: ik.dh, lifetime: ik.life,
      localId: null, peerId: null, authmethod: tg.cert ? "signature" : "psk", hasPsk: !!tg.psk, natTraversal: m["nat-t-disable"] ? "disable" : "enable", dpd: "on-idle", passive: m.conn === "answer-only", tunnelInterface: tif, profileName: null,
      vendorExt: { asa: { cryptoMap: `${m.map} ${m.seq}`, policyBased: true } } });
    const esp = (m.p2 || m.ts || []).flatMap((x) => espProps.get(`${ver}:${x}`) || []);
    const sel = [];
    for (const b of acls.get(m.acl) || []) { const a = parseAce(b.line); if (a.action !== "permit" || a.error) continue; const s = A.expand(ctx, [a.src].filter((x) => x !== "any")), d = A.expand(ctx, [a.dst].filter((x) => x !== "any")); sel.push({ src: a.src, dst: a.dst, s, d }); }
    const cidrs = (names) => { const out = []; for (const nm of names) { if (nm === "any") { out.push("0.0.0.0/0"); continue; } const a = ctx.addresses.find((x) => x.name === nm); if (a && a.type === "ip-netmask") out.push(a.value); else { const g = ctx.addressGroups.find((x) => x.name === nm); if (g) out.push(...cidrs(g.members)); else out.push(null); } } return out; };
    let k = 0;
    for (const s of sel) for (const l of cidrs([s.src])) for (const r of cidrs([s.dst])) {
      if (!l || !r) { finding("vpn", name, `crypto ACL ${m.acl} entry with a range or FQDN: selector not converted`); continue; }
      if (r !== "0.0.0.0/0") vpnRemote.push({ nif, range: A.cidrRange(r) });
      ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`, phase1: name, proposals: esp, pfs: !!m.pfs, dhGroups: m.pfs ? [m.pfs.replace(/^group/, "")] : [], lifetime: m.life || 28800, local: l, remote: r, protocol: null, autoNegotiate: true, tunnel: tif, vendorExt: X });
      if (r !== "0.0.0.0/0" && !ctx.routes.some((x) => x.synthetic && x.destination === r && x.interface === tif)) { ctx.routes.push({ name: `vpn-${name}-${k}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `crypto map ${m.map} ${m.seq} selector`, synthetic: true, vendorExt: { asa: { nameif: "vpn" } } }); addRoute(r, "vpn"); }
    }
    if (sysoptVpn && sel.length) {
      const remote = [...new Set(sel.map((s) => s.dst))], local = [...new Set(sel.map((s) => s.src))];
      ctx.securityPolicies.push(policy({ name: `${name}-vpn-in`, from: ["vpn"], to: egress(local) || [], sources: remote, destinations: local, services: ["any"], comment: "sysopt connection permit-vpn: decrypted traffic from the peer bypassed the ASA interface ACLs", derived: "vpn" }));
    }
  }
  if (vpnZone.length) ctx.zones.push({ name: "vpn", interfaces: vpnZone, intrazone: "deny", description: "FCT: tunnel interfaces for ASA crypto-map peers", mode: "layer3", synthetic: true, vendorExt: { asa: {} } });
  // VTI tunnels
  for (const it of ctx.interfaces.filter((i) => i.kind === "tunnel" && i.vendorExt.asa.tunnel)) {
    const tn = it.vendorExt.asa.tunnel; const pr = ipsecProfiles.get(tn.profile) || { proposals: [], ts: [], pfs: null, life: 28800 }; const ver = pr.proposals.length ? "2" : "1"; const ik = ikeProps(ver); const tg = tgroups.get(tn.destination) || {};
    const name = (it.vendorExt.asa.nameif || it.name).slice(0, 31);
    ctx.vpn.push({ kind: "ike-gateway", name, interface: ifOf(tn.source), localIp: null, remoteGw: tn.destination, type: "static", ikeVersion: ver, ikeVersionRaw: `ikev${ver}`, mode: "main", proposals: ik.proposals, dhGroups: ik.dh, lifetime: ik.life,
      localId: null, peerId: null, authmethod: tg.cert ? "signature" : "psk", hasPsk: !!tg.psk, natTraversal: "enable", dpd: "on-idle", passive: false, tunnelInterface: it.name, profileName: tn.profile, vendorExt: { asa: { vti: it.name } } });
    ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-p2`, phase1: name, proposals: (pr.proposals.length ? pr.proposals.map((x) => `2:${x}`) : pr.ts.map((x) => `1:${x}`)).flatMap((x) => espProps.get(x) || []), pfs: !!pr.pfs, dhGroups: pr.pfs ? [pr.pfs.replace(/^group/, "")] : [],
      lifetime: pr.life, local: "0.0.0.0/0", remote: "0.0.0.0/0", protocol: null, autoNegotiate: true, tunnel: it.name, vendorExt: X });
  }

  // ---------- NAT ----------
  const natRaw = [];
  const objNatRules = [];
  const nifs = (s) => { const m = s.match(/^nat \(([^,]+),([^)]+)\)/); return m ? [m[1], m[2]] : ["any", "any"]; };
  const mappedAddr = (tok, baseName) => { if (tok === "interface") return { iface: true }; if (isIp(hostOf(tok))) return { name: names.has(tok) ? tok : addAddr({ name: `${baseName}-mapped`, type: "ip-netmask", value: `${hostOf(tok)}/32`, vendorExt: { asa: { derived: true } } }) }; return { name: tok }; };
  for (const o of objNat) {
    const [ri, mi] = nifs(o.line); const t = o.line.replace(/^nat \([^)]*\)\s*/, "").split(" ");
    const kind = t[0]; const r = { section: 2, obj: o.obj, ri, mi, line: o.line, n: o.n };
    if (kind === "static") {
      const m = mappedAddr(t[1], o.obj); const si = t.indexOf("service");
      Object.assign(r, { type: "static", real: o.obj, mapped: m, svc: si >= 0 ? { proto: t[si + 1], real: portNum(t[si + 2]), mapped: portNum(t[si + 3]) } : null, uni: false });
    } else if (kind === "dynamic") {
      if (t[1] === "interface") Object.assign(r, { type: "dynamic", real: o.obj, mapped: { iface: true } });
      else if (t[1] === "pat-pool") Object.assign(r, { type: "dynamic", real: o.obj, mapped: { name: t[2] }, pat: true, fallback: t.includes("interface") });
      else Object.assign(r, { type: "dynamic", real: o.obj, mapped: mappedAddr(t[1], o.obj), fallback: t.slice(2).includes("interface") });
    } else { finding("natPolicies", o.obj, `object NAT not understood: ${o.line}`); continue; }
    objNatRules.push(r);
  }
  const size = (n) => { const s = A.expand(ctx, [n]); return s ? s.reduce((a, [x, y]) => a + (y - x + 1), 0) : 2 ** 32; };
  const first = (n) => { const s = A.expand(ctx, [n]); return s && s.length ? s[0][0] : 0; };
  objNatRules.sort((a, b) => (a.type === b.type ? 0 : a.type === "static" ? -1 : 1) || size(a.real) - size(b.real) || first(a.real) - first(b.real) || a.real.localeCompare(b.real));
  const manual = [], after = [];
  for (const b of top(/^nat \(/)) {
    const [ri, mi] = nifs(b.line); const t = b.line.replace(/^nat \([^)]*\)\s*/, "").split(" ");
    const r = { ri, mi, line: b.line, n: b.n, inactive: t.includes("inactive"), uni: t.includes("unidirectional") };
    let i = 0; if (t[0] === "after-auto") { r.section = 3; i = 1; } else r.section = 1; if (/^\d+$/.test(t[i])) i++;
    if (t[i] !== "source") { finding("natPolicies", `line ${b.n}`, `manual NAT not understood: ${b.line}`); continue; }
    r.type = t[i + 1]; r.real = t[i + 2];
    if (t[i + 3] === "pat-pool") { r.mapped = { name: t[i + 4] }; r.pat = true; i += 5; } else { r.mapped = mappedAddr(t[i + 3], `nat-${b.n}`); i += 4; }
    const di = t.indexOf("destination"); if (di >= 0) r.dst = { mapped: t[di + 2], real: t[di + 3] };
    const si = t.indexOf("service"); if (si >= 0) r.svcPair = { real: t[si + 1], mapped: t[si + 2] };
    const de = t.indexOf("description"); if (de >= 0) r.desc = t.slice(de + 1).join(" ");
    (r.section === 3 ? after : manual).push(r);
  }
  const ordered = [...manual, ...objNatRules, ...after];
  let natIdx = 0;
  const realIfName = (nif) => (nif === "any" ? null : ifOf(nif));
  const statics = []; // for ACL real->mapped rewrite: { real, mappedName, mi, svc }
  for (const r of ordered) {
    const name = r.obj ? `${r.obj}-nat` : `nat-${r.section === 3 ? "after" : "manual"}-${++natIdx}`;
    const from = [r.ri === "any" ? "any" : r.ri], to = [r.mi === "any" ? "any" : r.mi];
    const realName = r.real === "any" ? "any" : r.real;
    const base = { kind: "rule", name, enabled: !r.inactive, description: r.desc || `ASA ${r.section === 2 ? "object" : r.section === 3 ? "after-auto manual" : "manual"} NAT: ${r.line}`.slice(0, 250), toInterface: null, service: "any", natType: "ipv4", vendorExt: { asa: { section: r.section, line: r.n } } };
    if (r.type === "static") {
      if (r.mapped.iface) { finding("natPolicies", name, "static NAT to the interface address: converted as interface source NAT; inbound port forwards need review"); }
      if (r.svc) {
        // static PAT: inbound port forward on the mapped interface
        const mappedName = r.mapped.name; const svcName = synthSvc(r.svc.proto, null, String(r.svc.mapped));
        ctx.natPolicies.push({ ...base, from: [r.mi], to: [r.mi], sources: ["any"], destinations: [mappedName], service: svcName, snat: null, dnat: { address: realName, port: r.svc.real }, vendorExt: { asa: { section: r.section, line: r.n, staticPat: true } } });
        statics.push({ real: realName, mappedName, mi: r.mi, svc: { proto: r.svc.proto, real: r.svc.real, mappedSvc: svcName } });
        continue;
      }
      const same = !r.mapped.iface && r.mapped.name === realName;
      const d = r.dst; const dstSame = d && d.mapped === d.real;
      const snat = same ? null : r.mapped.iface ? { type: "interface", interface: realIfName(r.mi), ip: null } : { type: "static", address: r.mapped.name, bidirectional: !r.uni };
      const rule = { ...base, from, to, sources: [realName], destinations: d ? [d.mapped] : ["any"], snat, dnat: d && !dstSame ? { address: d.real, port: null } : null };
      if (r.svcPair) { rule.service = r.svcPair.mapped; if (r.svcPair.mapped !== r.svcPair.real) finding("natPolicies", name, "twice NAT with service translation: only the mapped service is matched; port translation not converted"); }
      ctx.natPolicies.push(rule);
      if (snat && snat.type === "static" && snat.bidirectional) statics.push({ real: realName, mappedName: r.mapped.name, mi: r.mi, svc: null });
    } else if (r.type === "dynamic") {
      let snat;
      if (r.mapped.iface) snat = { type: "interface", interface: realIfName(r.mi), ip: null };
      else { const sz = size(r.mapped.name); snat = { type: "pool", addresses: [r.mapped.name], pat: r.pat || sz === 1, fallback: !!r.fallback }; }
      const d = r.dst;
      ctx.natPolicies.push({ ...base, from, to, sources: [realName], destinations: d ? [d.mapped] : ["any"], snat, dnat: d && d.mapped !== d.real ? { address: d.real, port: null } : null, service: r.svcPair ? r.svcPair.mapped : "any" });
      if (r.mi === "any" && snat.type === "interface") finding("natPolicies", name, "dynamic interface PAT with mapped interface any: the target needs one rule per egress interface");
    }
  }

  // ---------- ACLs -> security policies ----------
  function policy(o) {
    return { id: o.name, name: o.name, uuid: null, enabled: o.enabled !== false, fromInterfaces: o.from, toInterfaces: o.to, sources: o.sources, destinations: o.destinations, sourceNegate: false, destinationNegate: false, serviceNegate: false,
      services: o.services, applications: [], appCategories: [], appGroups: [], urlCategories: [], action: o.action || "accept", sourceAction: o.action === "deny" ? "deny" : "permit", schedule: o.schedule || "always",
      users: o.users || [], fsso: [], internetService: false, internetServiceNames: [], log: "all", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: o.comment || "", ruleType: "universal",
      tags: [], vendorExt: { asa: { acl: o.acl || null, line: o.line || null, derived: o.derived || null, egress: o.egress || null } } };
  }
  const bound = new Map(); let globalAcl = null; const outAcls = new Map();
  for (const b of top(/^access-group /)) { const t = b.line.split(" "); if (t[2] === "global") globalAcl = t[1]; else if (t[2] === "in") bound.set(t[4], t[1]); else if (t[2] === "out") outAcls.set(t[4], t[1]); }
  const pol = []; const ftdRules = new Map(); let skipped9998 = 0;
  const aclToPolicies = (acl, fromNif, dir) => {
    let remark = []; let k = 0; const perRule = new Map();
    for (const b of acls.get(acl) || []) {
      const rid = (b.line.match(/ rule-id (\d+)/) || [])[1]; const rinfo = rid && ftdRules.get(rid);
      if (rid && !/ remark /.test(b.line) && (rid === "9998" || (rinfo && rinfo.policy && /Default Tunnel and Priority/i.test(rinfo.policy)))) { if (!skipped9998++) finding("securityPolicies", `rule-id ${rid}`, "FTD built-in prefilter rules (tunnel protocols sent to Snort): not converted", "info"); continue; }
      const a = parseAce(b.line);
      if (a.remark !== null && a.remark !== undefined) {
        // FMC/FDM: "rule-id N: L4 RULE: name", "rule-id N: L7 RULE: name", "rule-id N: PREFILTER POLICY: name", "rule-id N: DEFAULT ACTION RULE", "rule-id N: ACCESS POLICY: name"
        const m = a.remark.match(/^rule-id (\d+):\s*([A-Z0-9 ]+?)\s*(?::\s*(.*))?$/);
        if (m) { const r = ftdRules.get(m[1]) || { kinds: [] }; r.kinds.push(m[2]); if (/RULE$|^PREFILTER/.test(m[2]) && m[3] && m[2] !== "PREFILTER POLICY") r.name = m[3]; if (m[2] === "PREFILTER POLICY" && m[3]) r.policy = m[3]; ftdRules.set(m[1], r); continue; }
        remark.push(a.remark); continue;
      }
      if (a.skip) continue;
      let name;
      const fr = a.ruleId ? ftdRules.get(a.ruleId) || { kinds: [] } : null;
      k++;
      if (fr) {
        const base = fr.kinds.includes("DEFAULT ACTION RULE") ? "default-action" : (fr.name || `rule-${a.ruleId}`).replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 55);
        const n = (perRule.get(a.ruleId) || 0) + 1; perRule.set(a.ruleId, n); name = n === 1 ? base : `${base}-${n}`;
        remark.push(`FTD rule-id ${a.ruleId}${fr.kinds.length ? ` (${fr.kinds.filter((x) => x !== "ACCESS POLICY").join(", ")})` : ""}`);
        if (fr.kinds.includes("L7 RULE")) a.l7 = true;
      } else name = `${acl}-${k}`;
      const fnif = fromNif || a.srcIf || null;
      if (a.error) { pol.push(policy({ name, from: dir === "in" && fnif ? [fnif] : [], to: dir === "out" ? [fnif] : [], sources: ["any"], destinations: ["any"], services: ["any"], enabled: false, comment: `FCT-REVIEW: ${a.error} | ${b.line}`.slice(0, 1000), acl, line: b.n, action: a.action === "deny" ? "deny" : "accept" })); finding("securityPolicies", name, `${a.error}: emitted disabled`); remark = []; continue; }
      let dsts = [a.dst]; let services = a.services; const notes = [];
      // real -> mapped for static NAT reached through the NAT's mapped interface
      if (dir === "in" && fnif) {
        const st = statics.filter((s) => (s.mi === fnif || s.mi === "any") && s.real === a.dst);
        if (st.length) {
          const s0 = st[0];
          if (s0.svc) { const want = String(s0.svc.real); const svcHit = services.every((sv) => { const so = ctx.services.find((x) => x.name === sv); return so && so.protocol === "ports" && (so[s0.svc.proto] || []).length && so[s0.svc.proto].every((e) => e.dst === want); }); if (svcHit) { services = [s0.svc.mappedSvc]; notes.push(`port ${want} -> mapped port ${s0.svc.mappedSvc} (static PAT)`); } else notes.push("static PAT: service does not match the NAT port, kept as is"); }
          dsts = [s0.mappedName]; notes.push(`destination ${a.dst} -> NAT mapped ${s0.mappedName} (ASA ACLs use real addresses)`);
        }
      }
      const eg = a.dstIf ? [a.dstIf] : dir === "in" ? (a.dst === "any" ? null : egress([a.dst])) : null;
      let from = dir === "in" ? (fnif ? [fnif] : []) : []; const to0 = dir === "out" ? [fnif] : eg ? eg.filter((x) => x !== fnif || true) : [];
      let to = to0;
      // decrypted traffic enters on the crypto-map interface; on a route-based target it comes from the tunnel (vpn zone)
      if (dir === "in" && fnif && a.src !== "any" && vpnRemote.length) {
        const rr = A.expand(ctx, [a.src]); const rem = vpnRemote.filter((v) => v.nif === fnif).map((v) => v.range);
        if (rr && rem.length && A.covers(A.merge(rem), rr)) { from = ["vpn"]; notes.push(`source ${a.src} is a crypto-map remote network: from ${fnif} -> vpn (decrypted traffic)`); }
      }
      if (a.trust) notes.push("FTD trust (fastpath): allowed without Snort inspection");
      if (dir === "in" && a.dst !== "any" && !eg) notes.push("egress interface not derivable from routes: to-zone any");
      const sch = a.timeRange; if (sch && !ctx.schedules.find((s) => s.name === sch)) notes.push(`time-range ${sch} not defined`);
      pol.push(policy({ name, from, to, sources: [a.src], destinations: dsts, services, action: a.action === "deny" ? "deny" : "accept", enabled: !a.inactive && dir !== "out" && !a.userMatch && !a.l7, schedule: sch || "always",
        comment: [dir === "out" ? "FCT-REVIEW: outbound ACL (ASA checks it in addition to the inbound ACL)" : "", a.userMatch ? "FCT-REVIEW: identity (user) match not converted" : "", a.l7 ? "FCT-REVIEW: FTD L7 rule (applications, URLs, users or intrusion policy are enforced by Snort and are not in the LINA config): rebuild those conditions" : "", ...remark, ...notes].filter(Boolean).join(" | ").slice(0, 1000), acl, line: b.n, egress: eg }));
      remark = [];
    }
  };
  for (const [nif, acl] of bound) { if (!ifByNameif.has(nif)) { finding("securityPolicies", acl, `access-group on unknown interface ${nif}`); continue; } aclToPolicies(acl, nif, "in"); }
  for (const [nif, acl] of outAcls) { aclToPolicies(acl, nif, "out"); finding("securityPolicies", acl, `outbound ACL on ${nif}: emitted disabled for review (ASA checks it after the inbound ACL)`); }
  if (globalAcl) aclToPolicies(globalAcl, null, "in");
  // security-level implicit permit for interfaces without an inbound ACL (only when no global ACL is set)
  const interIf = /^same-security-traffic permit inter-interface/m.test(text);
  if (!globalAcl) for (const [nif, lv] of level) {
    if (bound.has(nif) || mgmtOnly.has(nif)) continue;
    const lower = [...level].filter(([n, l]) => n !== nif && !mgmtOnly.has(n) && (l < lv || (interIf && l === lv))).map(([n]) => n);
    // traffic into a crypto map leaves through the map's interface: the vpn zone inherits that interface's level
    if (vpnZone.length && [...mapIf.values()].some((m) => lower.includes(m))) lower.push("vpn");
    if (!lower.length) continue;
    pol.push(policy({ name: `seclevel-${nif}`, from: [nif], to: lower, sources: ["any"], destinations: ["any"], services: ["any"], comment: `ASA implicit permit: ${nif} (level ${lv}) has no inbound ACL, so it reaches lower${interIf ? " or equal" : ""} security levels`, derived: "security-level" }));
  }
  ctx.securityPolicies.push(...pol);
  for (const acl of acls.keys()) if (![...bound.values()].includes(acl) && acl !== globalAcl && ![...outAcls.values()].includes(acl) && !cryptoAcls.has(acl)) finding("securityPolicies", acl, "access-list not bound by access-group (used by NAT, routing, VPN filters or unused): not converted as rules", "info");

  // ---------- leftovers ----------
  for (const b of top(/^(policy-map|class-map|service-policy) /)) if (/^service-policy /.test(b.line)) finding("profiles", b.line, "Modular Policy Framework (inspection, QoS, connection limits): not converted; the target's own inspection/ALG settings apply", "info");
  for (const b of top(/^(webvpn|group-policy|ip local pool|aaa-server|crypto dynamic-map|threat-detection|dhcpd address|wccp|snmp-server host)/)) finding("system", b.line.split(" ").slice(0, 2).join(" "), `${b.line.split(" ").slice(0, 2).join(" ")}: not converted`, "info");
  return ir;
}
